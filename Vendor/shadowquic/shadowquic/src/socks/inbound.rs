use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;

use crate::config::{AuthUser, SocksServerCfg};
use crate::error::{SError, SResult};
use crate::msgs::socks5::{
    self, AddrOrDomain, AuthReq, CmdReq, PasswordAuthReply, PasswordAuthReq,
    SOCKS5_AUTH_METHOD_NONE, SOCKS5_AUTH_METHOD_NOT_ACCEPTABLE, SOCKS5_AUTH_METHOD_PASSWORD,
    SOCKS5_CMD_TCP_BIND, SOCKS5_CMD_TCP_CONNECT, SOCKS5_CMD_UDP_ASSOCIATE,
    SOCKS5_REPLY_COMMAND_NOT_SUPPORTED, SOCKS5_REPLY_GENERAL_FAILURE, SOCKS5_REPLY_SUCCEEDED,
    SOCKS5_VERSION,
};
use crate::msgs::{SDecode, SEncode};
use crate::observe::Observer;
use crate::utils::dual_socket::to_ipv4_mapped;
use crate::utils::log::{REQ_ID, fetch_add_req_cnt};
use crate::{AnyUdpRecv, AnyUdpSend, TcpTrait};
use crate::{Inbound, ProxyRequest, StatsContext, TcpSession, UdpSession, UserContext};
use async_trait::async_trait;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, UdpSocket};

use tokio::sync::mpsc::{Receiver, Sender, channel};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::{Instrument, error, info};

use super::UdpSocksWrap;

const SOCKS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const SOCKS_MAX_INFLIGHT_HANDSHAKES: usize = 64;

fn udp_associate_peer_filter(
    stream_src_addr: Option<SocketAddr>,
    bind_dst: &socks5::SocksAddr,
) -> Result<(Option<std::net::IpAddr>, Option<u16>), SError> {
    let client_ip = stream_src_addr.map(|addr| addr.ip().to_canonical());
    let requested_ip = match bind_dst.addr {
        AddrOrDomain::V4(ip) => {
            let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::from(ip));
            (!ip.is_unspecified()).then_some(ip)
        }
        AddrOrDomain::V6(ip) => {
            let ip = std::net::IpAddr::V6(std::net::Ipv6Addr::from(ip)).to_canonical();
            (!ip.is_unspecified()).then_some(ip)
        }
        AddrOrDomain::Domain(_) => None,
    };
    if let (Some(client), Some(req_ip)) = (client_ip, requested_ip)
        && client != req_ip
    {
        return Err(SError::SocksError(format!(
            "UDP ASSOCIATE client IP mismatch: control={client}, requested={req_ip}"
        )));
    }
    let expected_ip = client_ip.or(requested_ip);
    let expected_port = (bind_dst.port != 0).then_some(bind_dst.port);
    Ok((expected_ip, expected_port))
}

/// The address an association takes on to the outbound: none. The one in the client's request is its socket
/// towards this server (RFC 1928, section 4), of use to `udp_associate_peer_filter` only. A server further on
/// would take it for the one its own datagrams come from: a SOCKS server behind it drops all others.
fn onward_bind_addr() -> socks5::SocksAddr {
    socks5::SocksAddr {
        addr: AddrOrDomain::V4([0; 4]),
        port: 0,
    }
}

pub struct SocksServer {
    pub cfg: SocksServerCfg,
    /// Shared with the manager's observer map when registering this inbound.
    pub observer: Arc<Observer>,
    /// Elarni: the address the listener got, published by `init`. A program that
    /// embeds the client binds port 0 and reads the chosen port here.
    pub bound_addr: tokio::sync::watch::Sender<Option<SocketAddr>>,
    request_sender: Sender<ProxyRequest>,
    request_receiver: Receiver<ProxyRequest>,
}

impl SocksServer {
    pub async fn new(cfg: SocksServerCfg) -> Result<Self, SError> {
        let (s, r) = channel(20);
        Ok(Self {
            cfg,
            observer: Arc::new(Observer::new()),
            bound_addr: tokio::sync::watch::Sender::new(None),
            request_sender: s,
            request_receiver: r,
        })
    }

    pub async fn accept_stream_with_local_addr<S>(
        stream: S,
        local_addr: SocketAddr,
        users: &[AuthUser],
    ) -> Result<ProxyRequest, SError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static + TcpTrait,
    {
        let users_arc = Arc::new(users.to_vec());
        let (s, req, socket, username) = handle_socks(users_arc, stream, local_addr).await?;
        let src_addr = s.peer_addr().map(to_ipv4_mapped);
        let user_context = UserContext {
            stats: Some(StatsContext {
                username,
                ..Default::default()
            }),
            req_id: REQ_ID.try_with(|id| *id).unwrap_or(fetch_add_req_cnt()), // called by handle_connection, so REQ_ID is set
            ..Default::default()
        };
        match req.cmd {
            SOCKS5_CMD_TCP_CONNECT => Ok(ProxyRequest::Tcp(TcpSession {
                stream: Box::new(s),
                dst: req.dst,
                src_addr,
                user_context,
            })),
            SOCKS5_CMD_UDP_ASSOCIATE => {
                let socket = Arc::new(socket.ok_or(SError::ProtocolViolation)?);
                let (expected_ip, expected_port) = udp_associate_peer_filter(src_addr, &req.dst)?;
                let wrap = UdpSocksWrap::for_client(socket, expected_ip, expected_port);
                let session = UdpSession::<AnyUdpRecv, AnyUdpSend> {
                    recv: Box::new(wrap.clone()),
                    send: Arc::new(wrap),
                    stream: Some(Box::new(s)),
                    bind_addr: onward_bind_addr(),
                    dst: req.dst,
                    src_addr,
                    user_context,
                }
                .wait_first_packet()
                .await?;
                Ok(ProxyRequest::Udp(session))
            }
            _ => Err(SError::ProtocolViolation),
        }
    }
}

// Public authentication helper (standalone)
pub async fn authenticate<S>(users: Arc<Vec<AuthUser>>, stream: S) -> Result<S, SError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    authenticate_with_username(users, stream)
        .await
        .map(|(stream, _)| stream)
}

async fn authenticate_with_username<S>(
    users: Arc<Vec<AuthUser>>,
    mut stream: S,
) -> Result<(S, String), SError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let auth_req = AuthReq::decode(&mut stream).await?;
    if auth_req.version != SOCKS5_VERSION {
        return Err(SError::ProtocolViolation);
    }
    let methods = auth_req.methods;
    if methods.contents.is_empty() {
        return Err(SError::ProtocolViolation);
    }
    let method = if users.is_empty() {
        SOCKS5_AUTH_METHOD_NONE
    } else {
        SOCKS5_AUTH_METHOD_PASSWORD
    };
    if !methods.contents.contains(&method) {
        // Tell the client before closing (RFC 1928, section 3).
        let refusal = socks5::AuthReply {
            version: SOCKS5_VERSION,
            method: SOCKS5_AUTH_METHOD_NOT_ACCEPTABLE,
        };
        let _ = refusal.encode(&mut stream).await;
        return Err(SError::SocksError(format!(
            "authentication method not supported:{:?}",
            methods.contents
        )));
    }

    let reply = socks5::AuthReply {
        version: SOCKS5_VERSION,
        method,
    };
    reply.encode(&mut stream).await?;
    if users.is_empty() {
        return Ok((stream, String::new()));
    }
    let auth = PasswordAuthReq::decode(&mut stream).await?;
    let user = AuthUser {
        username: String::from_utf8(auth.username.contents)
            .map_err(|_| SError::SocksError("invalid UTF-8 in username".to_string()))?,
        password: String::from_utf8(auth.password.contents)
            .map_err(|_| SError::SocksError("invalid UTF-8 in password".to_string()))?,
    };
    if !users.contains(&user) {
        // Any status other than zero is a failure (RFC 1929, section 2).
        let refusal = PasswordAuthReply {
            version: 0x01,
            status: SOCKS5_REPLY_GENERAL_FAILURE,
        };
        let _ = refusal.encode(&mut stream).await;
        return Err(SError::SocksError("authentication failed".to_string()));
    }
    tracing::Span::current().record("user", tracing::field::display(&user.username));
    tracing::debug!(
        event = "security:authentication_succeeded",
        "socks authentication succeeded"
    );
    let reply = PasswordAuthReply {
        version: 0x01,
        status: SOCKS5_REPLY_SUCCEEDED,
    };
    reply.encode(&mut stream).await?;
    Ok((stream, user.username))
}

#[hotpath::measure]
async fn handle_socks<S>(
    users: Arc<Vec<AuthUser>>,
    s: S,
    local_addr: SocketAddr,
) -> Result<(S, CmdReq, Option<UdpSocket>, String), SError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let (mut s, username) = authenticate_with_username(users, s).await?;
    let mut req = socks5::CmdReq::decode(&mut s).await?;
    normalize_ip_domain(&mut req.dst);
    req.dst.canonicalize_ip();

    let addr = match req.dst.addr {
        AddrOrDomain::V4(_) | AddrOrDomain::Domain(_) => AddrOrDomain::V4([0u8, 0u8, 0u8, 0u8]),
        AddrOrDomain::V6(x) => AddrOrDomain::V6(x.map(|_| 0u8)),
    };

    let mut reply = socks5::CmdReply {
        version: SOCKS5_VERSION,
        rep: SOCKS5_REPLY_SUCCEEDED,
        rsv: 0u8,
        bind_addr: socks5::SocksAddr { addr, port: 0u16 },
    };
    let (reply, socket) = match req.cmd {
        SOCKS5_CMD_TCP_CONNECT => (reply, None),
        SOCKS5_CMD_UDP_ASSOCIATE => {
            let mut local_addr = local_addr;
            local_addr.set_port(0);
            let socket = UdpSocket::bind(local_addr).await?;
            let local_addr = socket.local_addr()?;
            reply.bind_addr = local_addr.into();
            (reply, Some(socket))
        }
        cmd => {
            // Tell the client before closing (RFC 1928, section 6).
            reply.rep = SOCKS5_REPLY_COMMAND_NOT_SUPPORTED;
            reply.bind_addr.addr = AddrOrDomain::V4([0u8; 4]);
            let _ = reply.encode(&mut s).await;
            return Err(if cmd == SOCKS5_CMD_TCP_BIND {
                SError::ProtocolUnimpl
            } else {
                SError::ProtocolViolation
            });
        }
    };

    reply.encode(&mut s).await?;
    Ok((s, req, socket, username))
}
/// SOCKS clients(like firefox) sometimes encode an IP literal using the domain address type.
/// Store it as the corresponding IP type so downstream protocols can use it
/// without performing DNS resolution.
fn normalize_ip_domain(addr: &mut socks5::SocksAddr) {
    let socks5::AddrOrDomain::Domain(domain) = &addr.addr else {
        return;
    };
    let Ok(domain) = std::str::from_utf8(&domain.contents) else {
        return;
    };
    let Ok(ip) = domain.parse::<std::net::IpAddr>() else {
        return;
    };
    addr.addr = match ip {
        std::net::IpAddr::V4(ip) => socks5::AddrOrDomain::V4(ip.octets()),
        std::net::IpAddr::V6(ip) => socks5::AddrOrDomain::V6(ip.octets()),
    };
}
// Handle a single TCP connection task (upstream style)
async fn handle_tcp(
    users: Arc<Vec<AuthUser>>,
    stream: TcpStream,
    sender: Sender<ProxyRequest>,
    handshake_permit: OwnedSemaphorePermit,
) -> SResult<()> {
    let local_addr = to_ipv4_mapped(stream.local_addr()?);

    let (s, req, socket, username) = tokio::time::timeout(
        SOCKS_HANDSHAKE_TIMEOUT,
        handle_socks(users, stream, local_addr).in_current_span(),
    )
    .await
    .map_err(|_| SError::SocksError("socks handshake timed out".into()))??;
    drop(handshake_permit);
    let stream_src_addr = s.peer_addr().ok().map(to_ipv4_mapped);
    let user_context = UserContext {
        stats: Some(StatsContext {
            username,
            ..Default::default()
        }),
        req_id: REQ_ID.try_with(|id| *id).unwrap_or(fetch_add_req_cnt()),
        ..Default::default()
    };
    let req = match req.cmd {
        SOCKS5_CMD_TCP_CONNECT => {
            info!(event = "socks:tcp_request_accepted", dst = %req.dst, "tcp connect request accepted");
            ProxyRequest::Tcp(TcpSession {
                stream: Box::new(s) as Box<dyn crate::TcpTrait>,
                dst: req.dst,
                src_addr: stream_src_addr,
                user_context,
            })
        }
        SOCKS5_CMD_UDP_ASSOCIATE => {
            info!(event = "socks:udp_associate_request_accepted", bind_dst = %req.dst, "udp associate request accepted");
            let socket = Arc::new(socket.ok_or(SError::ProtocolViolation)?);
            let (expected_ip, expected_port) =
                udp_associate_peer_filter(stream_src_addr, &req.dst)?;
            let wrap = UdpSocksWrap::for_client(socket, expected_ip, expected_port);
            ProxyRequest::Udp(
                UdpSession::<AnyUdpRecv, AnyUdpSend> {
                    recv: Box::new(wrap.clone()),
                    send: Arc::new(wrap),
                    stream: Some(Box::new(s)),
                    bind_addr: onward_bind_addr(),
                    dst: req.dst, // rewrite later
                    src_addr: stream_src_addr,
                    user_context,
                }
                .wait_first_packet()
                .await?,
            )
        }
        _ => {
            return Err(SError::ProtocolViolation);
        }
    };
    sender
        .send(req)
        .await
        .map_err(|_| SError::ChannelError("socks request channel closed".into()))
}

#[async_trait]
impl Inbound for SocksServer {
    async fn accept(&mut self) -> Result<ProxyRequest, SError> {
        let mut recv = self
            .request_receiver
            .recv()
            .await
            .ok_or(SError::InboundUnavailable)?;
        recv.user_context_mut().inbound_tag = self.cfg.tag.clone();
        recv.user_context_mut().preferred_outbound = self.cfg.default_outbound.clone();
        recv.user_context_mut().observer = Arc::downgrade(&self.observer);
        Ok(recv)
    }

    async fn init(&self) -> Result<(), SError> {
        let dual_stack = self.cfg.bind_addr.is_ipv6();
        let socket = Socket::new(
            if dual_stack {
                Domain::IPV6
            } else {
                Domain::IPV4
            },
            Type::STREAM,
            Some(Protocol::TCP),
        )?;
        if dual_stack {
            let _ = socket.set_only_v6(false).map_err(|e| {
                tracing::warn!(
                    event = "connectivity:dual_stack_failed",
                    "failed to set dual stack for socket: {}",
                    e
                )
            });
        };
        socket.set_reuse_address(true)?;
        socket.set_nonblocking(true)?;
        socket.bind(&self.cfg.bind_addr.into())?;
        socket.listen(256)?;
        let listener = TcpListener::from_std(socket.into())
            .map_err(|e| SError::SocksError(format!("failed to create TcpListener: {e}")))?;
        self.bound_addr.send_replace(Some(listener.local_addr()?));

        let req_send = self.request_sender.clone();
        let users = Arc::new(self.cfg.users.clone());
        let tag = self.cfg.tag.clone();
        let handshake_sem = Arc::new(Semaphore::new(SOCKS_MAX_INFLIGHT_HANDSHAKES));
        let fut = async move {
            loop {
                // Taken before the connection, so that a burst waits in the listen queue.
                let permit = tokio::select! {
                    biased;
                    _ = req_send.closed() => break,
                    permit = handshake_sem.clone().acquire_owned() => {
                        permit.expect("the semaphore is never closed")
                    }
                };
                let (stream, addr) = tokio::select! {
                    biased;
                    _ = req_send.closed() => break,
                    accepted = listener.accept() => match accepted {
                        Ok(connection) => connection,
                        Err(error) => {
                            error!(event = "socks:connection_accept_failed", %error, "failed to accept socks connection");
                            // Avoid spinning when resource exhaustion prevents accepting.
                            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                            continue;
                        }
                    }
                };
                let req_id = fetch_add_req_cnt();
                let span = tracing::info_span!("inbound",
                    tag = %tag,
                    src = %addr,
                    user = tracing::field::Empty,
                    id = tracing::field::Empty,
                    req_id = req_id,

                );
                // The SOCKS5 replies are written field by field (src/msgs/socks5.rs),
                // so with Nagle enabled every field after the first waits for the peer
                // to acknowledge the previous one. A peer that delays that
                // acknowledgement — Linux does, by up to 40ms — makes every handshake
                // cost that much. Measured on loopback: ~41ms without this line,
                // ~0.4ms with it.
                let _ = stream.set_nodelay(true);
                span.in_scope(|| {
                    tracing::info!(
                        event = "socks:connection_started",
                        "accepted socks connection"
                    );
                });

                let users = users.clone();
                let req_send = req_send.clone();
                tokio::spawn(
                    async move {
                        REQ_ID
                            .scope(req_id, handle_tcp(users, stream, req_send, permit))
                            .await
                            .map_err(|x| {
                                error!(
                                    event = "socks:connection_failed",
                                    "failed to handle socks connection: {}", x
                                )
                            })
                    }
                    .instrument(span),
                );
            }
        };
        tokio::spawn(fut.in_current_span());

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::UdpRecv;
    use crate::msgs::socks5::{SocksAddr, UdpReqHeader};
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn udp_associate_peer_filter_enforces_client_ip() {
        let control: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let mismatched = SocksAddr {
            addr: AddrOrDomain::V4([10, 0, 0, 2]),
            port: 5000,
        };
        assert!(udp_associate_peer_filter(Some(control), &mismatched).is_err());

        let matching = SocksAddr {
            addr: AddrOrDomain::V4([127, 0, 0, 1]),
            port: 5000,
        };
        assert_eq!(
            udp_associate_peer_filter(Some(control), &matching).unwrap(),
            (Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), Some(5000))
        );

        let unspecified = SocksAddr {
            addr: AddrOrDomain::V4([0, 0, 0, 0]),
            port: 0,
        };
        assert_eq!(
            udp_associate_peer_filter(Some(control), &unspecified).unwrap(),
            (Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), None)
        );
    }

    #[tokio::test]
    async fn udp_socks_wrap_drops_unauthorized_peer_and_accepts_expected_client() {
        let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let relay_addr = relay.local_addr().unwrap();

        let authorized = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let authorized_addr = authorized.local_addr().unwrap();
        let rogue = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let mut wrap = UdpSocksWrap::for_client(
            relay,
            Some(authorized_addr.ip()),
            Some(authorized_addr.port()),
        );

        async fn make_pkt(payload: &[u8]) -> Vec<u8> {
            let mut buf = Vec::new();
            UdpReqHeader {
                rsv: 0,
                frag: 0,
                dst: "1.1.1.1:53".parse().unwrap(),
            }
            .encode(&mut buf)
            .await
            .unwrap();
            buf.extend_from_slice(payload);
            buf
        }

        rogue
            .send_to(&make_pkt(b"spoofed").await, relay_addr)
            .await
            .unwrap();
        authorized
            .send_to(&make_pkt(b"legit").await, relay_addr)
            .await
            .unwrap();

        let (payload, dst) = tokio::time::timeout(Duration::from_secs(2), wrap.recv_from())
            .await
            .expect("recv_from timed out")
            .unwrap();
        assert_eq!(&payload[..], b"legit");
        assert_eq!(dst, "1.1.1.1:53".parse().unwrap());
    }

    #[tokio::test]
    async fn socks_server_accept_loop_exits_when_dropped() {
        let server = SocksServer::new(SocksServerCfg {
            tag: "test-socks".to_owned(),
            default_outbound: None,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            users: vec![],
        })
        .await
        .unwrap();
        server.init().await.unwrap();
        let bound = server.bound_addr.borrow().expect("bound addr published");
        drop(server);

        // Once dropped, `req_send.closed()` wakes the accept loop and drops the listener.
        let mut closed = false;
        for _ in 0..50 {
            if TcpStream::connect(bound).await.is_err() {
                closed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(closed, "listener stayed open after SocksServer was dropped");
    }
}
