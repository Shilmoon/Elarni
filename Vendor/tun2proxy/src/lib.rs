//! Elarni: only what the Apple packet bridge runs is kept: SOCKS5 sessions and DNS over TCP. The
//! command-line programs, the HTTP and SOCKS4 proxies, virtual DNS, the UDP gateway, socket
//! transfer between namespaces and the Android and Windows service entry points are removed.

use crate::{
    directions::{IncomingDataEvent, IncomingDirection, OutgoingDirection},
    session_info::{IpProtocol, SessionInfo},
};
use ipstack::{IpStackStream, IpStackTcpStream, IpStackUdpStream};
use proxy_handler::{ProxyHandler, ProxyHandlerManager};
use socks::SocksProxyManager;
pub use socks5_impl::protocol::UserKey;
use std::{
    collections::VecDeque,
    mem::MaybeUninit,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpStream, UdpSocket},
    sync::Mutex,
    task::JoinSet,
};
pub use tokio_util::sync::CancellationToken;

pub use {
    args::{ArgProxy, Args},
    error::{BoxError, Error, Result},
};

mod args;
mod directions;
mod dns;
mod error;
mod proxy_handler;
mod session_info;
mod socks;
mod udp_socket;

const DNS_PORT: u16 = 53;
/// Elarni: a DNS session still waiting for an answer ends after this long without traffic, as before the UDP timeout rose.
const DNS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// Elarni: UDP sessions past `udp_max_sessions` that only DNS may take. A burst of fresh UDP flows filled
/// the cap and refused every lookup with it; DNS sessions end with their answer, so this bounds lookups in flight.
const DNS_RESERVED_SESSIONS: usize = 128;

/// Elarni: `tproxy_config::is_private_ip` with std checks instead of nine regexes compiled per call,
/// which every IPv6 or public IPv4 DNS session paid.
fn is_private_ip(ip: IpAddr) -> bool {
    let private = |v4: std::net::Ipv4Addr| v4.is_private() || v4.is_loopback() || v4.is_link_local();
    match ip {
        IpAddr::V4(v4) => private(v4) || (v4.octets()[0] == 198 && v4.octets()[1] & 0xfe == 18),
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            v6.to_ipv4_mapped().is_some_and(private)
                || first & 0xfe00 == 0xfc00
                || first == 0xfe80
                || v6.is_loopback()
                || v6.is_unspecified()
        }
    }
}

async fn create_tcp_stream(peer: SocketAddr) -> std::io::Result<TcpStream> {
    let stream = TcpStream::connect(peer).await?;
    // Elarni: Nagle held a small write behind an unacknowledged one on the proxy leg.
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

async fn create_udp_stream(peer: SocketAddr) -> std::io::Result<UdpSocket> {
    let bind_addr = match peer {
        // Elarni: in an iOS packet tunnel, a socket bound to the unspecified address and
        // connected to a loopback relay fails every send with EADDRNOTAVAIL; one bound to
        // loopback reaches it, as TCP to the same relay does.
        _ if peer.ip().is_loopback() => SocketAddr::new(peer.ip(), 0),
        SocketAddr::V4(_) => SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0)),
    };
    let socket = UdpSocket::bind(bind_addr).await?;
    // Darwin's default send capacity rejects large UDP messages with EMSGSIZE.
    #[cfg(target_vendor = "apple")]
    nix::sys::socket::setsockopt(&socket, nix::sys::socket::sockopt::SndBuf, &(u16::MAX as usize))?;
    // udp-stream read replies into a 17 KiB buffer, losing (Windows) or truncating (Unix)
    // larger datagrams. A connected socket filters by peer and reads each one whole.
    socket.connect(peer).await?;
    Ok(socket)
}

#[derive(Debug, Default)]
pub struct SessionMetrics {
    pub active_tcp: std::sync::atomic::AtomicUsize,
    pub active_udp: std::sync::atomic::AtomicUsize,
    // New sessions refused at the limit; a log line alone hid stalled DNS.
    pub dropped_tcp: std::sync::atomic::AtomicUsize,
    pub dropped_udp: std::sync::atomic::AtomicUsize,
}

pub(crate) struct SessionGuard(Arc<SessionMetrics>, IpProtocol);

impl Drop for SessionGuard {
    fn drop(&mut self) {
        let count = match self.1 {
            IpProtocol::Tcp => &self.0.active_tcp,
            IpProtocol::Udp => &self.0.active_udp,
            _ => return,
        };
        let active = count.fetch_sub(1, std::sync::atomic::Ordering::Relaxed).saturating_sub(1);
        log::trace!("{:?} session count {active}", self.1);
    }
}

/// Run the proxy server
/// # Arguments
/// * `device` - The network device to use
/// * `mtu` - The MTU of the network device
/// * `args` - The arguments to use
/// * `shutdown_token` - The token to exit the server
/// # Returns
/// * The number of sessions while exiting
pub async fn run<D>(device: D, mtu: u16, args: Args, shutdown_token: CancellationToken) -> crate::Result<usize>
where
    D: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    log::info!("{} {} starting...", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
    log::info!("Proxy socks5 server: {}", args.proxy.addr);

    let server_addr = args.proxy.addr;
    let key = args.proxy.credentials.clone();
    let dns_addr = args.dns_addr;

    let mgr: Arc<dyn ProxyHandlerManager> = Arc::new(SocksProxyManager::new(server_addr, key));

    let mut ipstack_config = ipstack::IpStackConfig::default();
    ipstack_config.mtu(mtu)?;
    let mut tcp_cfg = ipstack::TcpConfig::default();
    tcp_cfg.timeout = std::time::Duration::from_secs(args.tcp_timeout);
    // Elarni: what the stack holds of a connection until the proxy takes it. Large packets fill the default of 64 KiB,
    // which grew a burst of 200 uploads by 5 MB; an iOS extension may use 52 MB in all.
    tcp_cfg.read_buffer_size = 32 * 1024;
    ipstack_config.with_tcp_config(tcp_cfg);
    ipstack_config.udp_timeout(std::time::Duration::from_secs(args.udp_timeout));

    let mut ip_stack = ipstack::IpStack::new(ipstack_config, device);

    let session_metrics = args.session_metrics.clone().unwrap_or_default();
    let mut session_tasks = JoinSet::new();
    let udp_sockets = udp_socket::UdpSockets::default();
    let udp_timeout = std::time::Duration::from_secs(args.udp_timeout);
    use std::sync::atomic::Ordering::Relaxed;

    loop {
        let tcp_metrics = session_metrics.clone();
        let udp_metrics = session_metrics.clone();
        let ip_stack_stream = tokio::select! {
            _ = shutdown_token.cancelled() => {
                log::info!("Shutdown received");
                break;
            }
            completed = session_tasks.join_next(), if !session_tasks.is_empty() => {
                if let Some(Err(error)) = completed {
                    log::error!("Session task failed: {error}");
                }
                continue;
            }
            ip_stack_stream = ip_stack.accept() => {
                ip_stack_stream?
            }
        };
        match ip_stack_stream {
            IpStackStream::Tcp(tcp) => {
                let max_sessions = args.tcp_max_sessions;
                if tcp_metrics.active_tcp.load(Relaxed) >= max_sessions {
                    log::warn!("Too many sessions that over {max_sessions}, dropping new session");
                    tcp_metrics.dropped_tcp.fetch_add(1, Relaxed);
                    continue;
                }
                let active = tcp_metrics.active_tcp.fetch_add(1, Relaxed).saturating_add(1);
                log::trace!("TCP session count {active}");
                let guard = SessionGuard(tcp_metrics, IpProtocol::Tcp);
                let info = SessionInfo::new(tcp.local_addr(), tcp.peer_addr(), IpProtocol::Tcp);
                let proxy_handler = mgr.new_proxy_handler(info, false).await?;
                session_tasks.spawn(async move {
                    let _session = guard;
                    if let Err(err) = handle_tcp_session(tcp, proxy_handler, mtu).await {
                        log::error!("{info} error \"{err}\"");
                    }
                });
            }
            IpStackStream::Udp(udp) => {
                let mut max_sessions = args.udp_max_sessions;
                if udp.peer_addr().port() == DNS_PORT {
                    max_sessions = max_sessions.saturating_add(DNS_RESERVED_SESSIONS);
                }
                if udp_metrics.active_udp.load(Relaxed) >= max_sessions {
                    log::warn!("Too many sessions that over {max_sessions}, dropping new session");
                    udp_metrics.dropped_udp.fetch_add(1, Relaxed);
                    continue;
                }
                let active = udp_metrics.active_udp.fetch_add(1, Relaxed).saturating_add(1);
                log::trace!("UDP session count {active}");
                let guard = SessionGuard(udp_metrics, IpProtocol::Udp);
                let mut info = SessionInfo::new(udp.local_addr(), udp.peer_addr(), IpProtocol::Udp);
                if info.dst.port() == DNS_PORT {
                    if is_private_ip(info.dst.ip()) {
                        info.dst.set_ip(dns_addr); // !!! Here we change the destination address to remote DNS server!!!
                    }
                    info.protocol = IpProtocol::Tcp;
                    let proxy_handler = mgr.new_proxy_handler(info, false).await?;
                    session_tasks.spawn(async move {
                        let _session = guard;
                        if let Err(err) = handle_dns_over_tcp_session(udp, proxy_handler).await {
                            log::error!("{info} error \"{err}\"");
                        }
                    });
                } else {
                    // Elarni: every other destination of the app socket shares its association.
                    // Share the guard with a newly opened association so receive-only sockets stay
                    // counted against `udp_max_sessions` until their association ends.
                    let guard = Arc::new(guard);
                    let association = udp_sockets.association(&udp, &mgr, udp_timeout, &guard, &mut session_tasks);
                    session_tasks.spawn(async move {
                        let _session = guard;
                        if let Err(err) = udp_socket::relay_stream(udp, association, info).await {
                            log::info!("Ending {info} with \"{err}\"");
                        }
                    });
                }
            }
            IpStackStream::UnknownTransport(u) => {
                // Elarni: a ping is answered here for every address, as the Xray TUN does on the
                // other platforms; SOCKS carries no ICMP, and a dropped ping reads as "offline".
                if let Some(reply) = echo_reply(u.ip_protocol().0, u.dst_addr(), u.src_addr(), u.payload()) {
                    if let Err(err) = u.send(reply) {
                        log::info!("#0 echo reply not sent: {err}");
                    }
                    continue;
                }
                let len = u.payload().len();
                log::info!("#0 unhandled transport - Ip Protocol {:?}, length {}", u.ip_protocol(), len);
                continue;
            }
            IpStackStream::UnknownNetwork(pkt) => {
                log::info!("#0 unknown transport - {} bytes", pkt.len());
                continue;
            }
        }
    }
    let remaining = session_metrics.active_tcp.load(Relaxed) + session_metrics.active_udp.load(Relaxed);
    shutdown_sessions(&mut session_tasks).await;
    Ok(remaining)
}

/// The longest echo message answered: what fits a 1280-byte packet, the smallest MTU of IPv6, after its header.
const ECHO_LIMIT: usize = 1240;

/// The echo reply to an ICMP or ICMPv6 echo request, sent from `from` (the pinged address) to `to`.
fn echo_reply(protocol: u8, from: IpAddr, to: IpAddr, request: &[u8]) -> Option<Vec<u8>> {
    let (echo, answer) = match protocol {
        1 => (8, 0),
        58 => (128, 129),
        _ => return None,
    };
    // A request that came in pieces is put together before it gets here, and its reply would be
    // sent as whole packets that are no fragments: only one that fits any tunnel's packet is answered.
    if request.len() < 8 || request.len() > ECHO_LIMIT || request[0] != echo || request[1] != 0 {
        return None;
    }
    // A group or broadcast address is nobody's source address: such a ping gets no reply here.
    if from.is_multicast() || from.is_unspecified() || matches!(from, IpAddr::V4(v4) if v4.is_broadcast()) {
        return None;
    }
    let mut reply = request.to_vec();
    (reply[0], reply[2], reply[3]) = (answer, 0, 0);
    let mut sum = 0_u32;
    let mut add = |bytes: &[u8]| {
        for pair in bytes.chunks(2) {
            sum += u32::from(pair[0]) << 8 | u32::from(*pair.get(1).unwrap_or(&0));
        }
    };
    // ICMPv6 also covers the addresses, the length and the protocol.
    if let (IpAddr::V6(from), IpAddr::V6(to)) = (from, to) {
        add(&from.octets());
        add(&to.octets());
        add(&u32::try_from(reply.len()).ok()?.to_be_bytes());
        add(&[0, 0, 0, protocol]);
    }
    add(&reply);
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    reply[2..4].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    Some(reply)
}

async fn shutdown_sessions(session_tasks: &mut JoinSet<()>) {
    session_tasks.abort_all();
    while session_tasks.join_next().await.is_some() {}
}

// A UDP read needs room for a whole datagram: ipstack and the relay socket
// truncate a larger one. Reading into spare capacity commits memory only for the
// bytes received, so an idle session does not hold zero-filled 64 KiB buffers.
fn datagram_buffer() -> Vec<u8> {
    Vec::with_capacity(u16::MAX as usize)
}

/// What one read of a TCP relay takes.
const COPY_BUFFER: usize = 8192;

/// Elarni: the reply direction reads whole segments of the app's connection. Each read becomes packets of its own,
/// so what 8 KiB leaves past the last full segment went out as a small packet, one in three at an MTU of 4,064.
fn reply_buffer(mtu: u16, app: IpAddr) -> usize {
    let segment = usize::from(mtu) - if app.is_ipv4() { 40 } else { 60 };
    (COPY_BUFFER / segment).max(1) * segment.min(COPY_BUFFER)
}

/// Unlike `tokio::io::copy`, which reads on while a write waits and drops what it holds when that read fails,
/// this passes on every byte it read before a cut. It reads up to `size` bytes, at most [`COPY_BUFFER`], into the stack and
/// keeps only what the writer does not take at once, so a waiting copy holds no buffer.
async fn copy<R, W>(reader: &mut R, writer: &mut W, size: usize) -> tokio::io::Result<u64>
where
    R: tokio::io::AsyncRead + Unpin + ?Sized,
    W: tokio::io::AsyncWrite + Unpin + ?Sized,
{
    let mut total = 0;
    loop {
        let (read, rest) = std::future::poll_fn(|cx| {
            let mut space = [MaybeUninit::uninit(); COPY_BUFFER];
            let mut buf = ReadBuf::uninit(&mut space[..size]);
            ready!(Pin::new(&mut *reader).poll_read(cx, &mut buf))?;
            let mut rest = buf.filled();
            while !rest.is_empty() {
                match Pin::new(&mut *writer).poll_write(cx, rest) {
                    Poll::Ready(Ok(0)) => return Poll::Ready(Err(std::io::ErrorKind::WriteZero.into())),
                    Poll::Ready(written) => rest = &rest[written?..],
                    Poll::Pending => break,
                }
            }
            Poll::Ready(std::io::Result::Ok((buf.filled().len(), rest.to_vec())))
        })
        .await?;
        if read == 0 {
            return Ok(total); // EOF
        }
        total += read as u64;
        writer.write_all(&rest).await?;
    }
}

async fn handle_tcp_session(mut tcp_stack: IpStackTcpStream, proxy_handler: Arc<Mutex<dyn ProxyHandler>>, mtu: u16) -> crate::Result<()> {
    let (session_info, server_addr) = {
        let handler = proxy_handler.lock().await;

        (handler.get_session_info(), handler.get_server_addr())
    };

    let mut server = create_tcp_stream(server_addr).await?;

    log::info!("Beginning {session_info}");

    if let Err(e) = handle_proxy_session(&mut server, proxy_handler.clone()).await {
        tcp_stack.shutdown().await?;
        return Err(e);
    }
    // Elarni: the handshake may have read the first bytes of the connection with the last reply.
    let early = {
        let mut handler = proxy_handler.lock().await;
        let data = handler.peek_data(OutgoingDirection::ToClient).buffer.to_vec();
        handler.consume_data(OutgoingDirection::ToClient, data.len());
        data
    };
    tcp_stack.write_all(&early).await?;

    let (t_rx, t_tx) = tokio::io::split(tcp_stack);
    let (s_rx, s_tx) = tokio::io::split(server);
    let res = relay(t_rx, t_tx, s_rx, s_tx, reply_buffer(mtu, session_info.src.ip())).await;
    log::info!("Ending {session_info} with {res:?}");

    Ok(())
}

/// Copies both ways between the app's stream and the proxy's. Elarni: a reply the proxy cut (it reset its
/// side: its outbound failed in the middle, a socket left on a gone network, a mux carrier that ended) is
/// not closed toward the app, whose stream the caller then drops unclosed: the app gets a RST, where a FIN
/// would pass the cut for the end of a reply without a length. The upload ends with it; the app may be
/// sending nothing while it awaits the rest of the reply. Returns the upload's result, None when it was cut.
async fn relay<TR, TW, SR, SW>(
    mut t_rx: TR,
    mut t_tx: TW,
    mut s_rx: SR,
    mut s_tx: SW,
    reply_buffer: usize,
) -> (Option<std::io::Result<u64>>, std::io::Result<u64>)
where
    TR: tokio::io::AsyncRead + Unpin,
    TW: tokio::io::AsyncWrite + Unpin,
    SR: tokio::io::AsyncRead + Unpin,
    SW: tokio::io::AsyncWrite + Unpin,
{
    let upload = async {
        let r = copy(&mut t_rx, &mut s_tx, COPY_BUFFER).await;
        if let Err(err) = s_tx.shutdown().await {
            log::trace!("s_tx shutdown error {err}");
        }
        r
    };
    let reply = async {
        let r = copy(&mut s_rx, &mut t_tx, reply_buffer).await;
        if r.is_ok()
            && let Err(err) = t_tx.shutdown().await
        {
            log::trace!("t_tx shutdown error {err}");
        }
        r
    };
    tokio::pin!(upload, reply);
    tokio::select! {
        r = &mut reply => match r {
            Ok(n) => (Some(upload.await), Ok(n)),
            Err(err) => (None, Err(err)),
        },
        u = &mut upload => (Some(u), reply.await),
    }
}

async fn handle_dns_over_tcp_session(mut udp_stack: IpStackUdpStream, proxy_handler: Arc<Mutex<dyn ProxyHandler>>) -> crate::Result<()> {
    let (session_info, server_addr) = {
        let handler = proxy_handler.lock().await;

        (handler.get_session_info(), handler.get_server_addr())
    };

    let mut server = create_tcp_stream(server_addr).await?;

    log::info!("Beginning {session_info}");

    let _ = handle_proxy_session(&mut server, proxy_handler).await?;

    let mut buf1 = datagram_buffer();
    let mut buf2 = [0_u8; 4096];
    let mut pending = Vec::new();
    // Elarni: the session ends with the answer to its last query; it held a proxy connection for the whole UDP timeout.
    let mut unanswered = 0_usize;
    let idle = tokio::time::sleep(DNS_TIMEOUT);
    tokio::pin!(idle);
    loop {
        buf1.clear();
        tokio::select! {
            _ = &mut idle => break,
            len = udp_stack.read_buf(&mut buf1) => {
                let len = len?;
                if len == 0 {
                    break;
                }
                let buf1 = &buf1[..len];

                _ = dns::parse_data_to_dns_message(buf1, false)?;

                // Insert the DNS message length in front of the payload
                let len = u16::try_from(buf1.len())?;
                let mut buf = Vec::with_capacity(std::mem::size_of::<u16>() + usize::from(len));
                buf.extend_from_slice(&len.to_be_bytes());
                buf.extend_from_slice(buf1);

                server.write_all(&buf).await?;
                unanswered += 1;
                idle.as_mut().reset(tokio::time::Instant::now() + DNS_TIMEOUT);
            }
            len = server.read(&mut buf2) => {
                let len = len?;
                if len == 0 {
                    break;
                }
                pending.extend_from_slice(&buf2[..len]);

                let mut to_send: VecDeque<Vec<u8>> = VecDeque::new();
                loop {
                    if pending.len() < 2 {
                        break;
                    }
                    let len = u16::from_be_bytes([pending[0], pending[1]]) as usize;
                    if pending.len() < len + 2 {
                        break;
                    }

                    // remove the length field
                    let data = pending[2..len + 2].to_vec();
                    pending.drain(..len + 2);

                    // Elarni: an answer is parsed only for the trace line, not to be rebuilt unchanged,
                    // which also ended the session on an answer the parser rejects.
                    if !log::log_enabled!(log::Level::Trace) {
                        to_send.push_back(data);
                        continue;
                    }
                    let message = dns::parse_data_to_dns_message(&data, false)?;

                    let name = dns::extract_domain_from_dns_message(&message)?;
                    let ip = dns::extract_ipaddr_from_dns_message(&message);
                    log::trace!("DNS over TCP query result: {name} -> {ip:?}");

                    to_send.push_back(message.to_vec()?);
                }

                while let Some(packet) = to_send.pop_front() {
                    udp_stack.write_all(&packet).await?;
                    unanswered = unanswered.saturating_sub(1);
                }
                if unanswered == 0 {
                    break;
                }
                idle.as_mut().reset(tokio::time::Instant::now() + DNS_TIMEOUT);
            }
        }
    }

    log::info!("Ending {session_info}");

    Ok(())
}

/// This function is used to handle the business logic of tun2proxy and SOCKS5 server.
/// When handling UDP proxy, the return value UDP associate IP address is the result of this business logic.
/// However, when handling TCP business logic, the return value Ok(None) is meaningless, just indicating that the operation was successful.
async fn handle_proxy_session(server: &mut TcpStream, proxy_handler: Arc<Mutex<dyn ProxyHandler>>) -> crate::Result<Option<SocketAddr>> {
    let mut launched = false;
    let mut proxy_handler = proxy_handler.lock().await;
    let dir = OutgoingDirection::ToServer;

    loop {
        if proxy_handler.connection_established() {
            break;
        }

        if !launched {
            let data = proxy_handler.peek_data(dir).buffer;
            let len = data.len();
            if len == 0 {
                return Err("proxy_handler launched went wrong".into());
            }
            server.write_all(data).await?;
            proxy_handler.consume_data(dir, len);

            launched = true;
        }

        // Elarni: on the heap; in the session's task the room stayed taken for as long as the session lived.
        let mut buf = vec![0_u8; 4096];
        let len = server.read(&mut buf).await?;
        if len == 0 {
            return Err("server closed accidentially".into());
        }
        let event = IncomingDataEvent {
            direction: IncomingDirection::FromServer,
            buffer: &buf[..len],
        };
        proxy_handler.push_data(event).await?;

        let data = proxy_handler.peek_data(dir).buffer;
        let len = data.len();
        if len > 0 {
            server.write_all(data).await?;
            proxy_handler.consume_data(dir, len);
        }
    }
    Ok(proxy_handler.get_udp_associate())
}

#[cfg(test)]
mod tests {
    use std::{
        pin::Pin,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        task::{Context, Poll},
        time::Duration,
    };
    use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};

    /// The app's side of a relay, noting whether the relay closed it (a FIN to the app).
    struct ShutdownProbe<W> {
        inner: W,
        shut: Arc<AtomicBool>,
    }

    impl<W: AsyncWrite + Unpin> AsyncWrite for ShutdownProbe<W> {
        fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            self.shut.store(true, Ordering::SeqCst);
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    /// Relays an app that sends nothing (it awaits the reply) to a proxy that sends "part" and then ends
    /// its connection, with a RST when `reset`. Returns whether the relay ended and closed the app's side.
    async fn relay_then_proxy_ends(reset: bool) -> (bool, bool) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = tokio::net::TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (proxy, _) = listener.accept().await.unwrap();
        let (mut app, stack) = tokio::io::duplex(1024);
        let (t_rx, t_tx) = tokio::io::split(stack);
        let shut = Arc::new(AtomicBool::new(false));
        let t_tx = ShutdownProbe {
            inner: t_tx,
            shut: shut.clone(),
        };
        let (s_rx, s_tx) = server.into_split();
        let relay = tokio::spawn(super::relay(t_rx, t_tx, s_rx, s_tx, super::COPY_BUFFER));
        let mut proxy = proxy;
        proxy.write_all(b"part").await.unwrap();
        let mut part = [0_u8; 4];
        app.read_exact(&mut part).await.unwrap();
        assert_eq!(&part, b"part");
        if reset {
            proxy.set_zero_linger().unwrap();
        }
        drop(proxy);
        if !reset {
            // the app reads the end of the reply, then closes its own side
            let mut rest = Vec::new();
            app.read_to_end(&mut rest).await.unwrap();
            assert!(rest.is_empty());
            drop(app);
        }
        let ended = tokio::time::timeout(Duration::from_secs(2), relay).await.is_ok();
        (ended, shut.load(Ordering::SeqCst))
    }

    // Elarni: a proxy that resets its side (its outbound failed in the middle of the reply: a socket left
    // on a gone network, a mux carrier that ended) must reset the app too. A FIN would pass the cut for the
    // end of a reply without a length; the stream dropped unclosed sends the app a RST.
    #[tokio::test]
    async fn a_proxy_reset_is_not_passed_on_as_the_end_of_the_reply() {
        let (ended, closed) = relay_then_proxy_ends(true).await;
        assert!(ended, "the relay waited for an app that awaits the rest of the reply");
        assert!(!closed, "the app got a FIN for a cut reply");
    }

    // A reply that ended keeps its FIN.
    #[tokio::test]
    async fn a_finished_reply_ends_with_a_fin() {
        let (ended, closed) = relay_then_proxy_ends(false).await;
        assert!(ended && closed, "ended {ended}, closed {closed}");
    }

    /// The app's side of a relay, noting the size of each write, which becomes packets of its own.
    struct WriteSizes(Arc<std::sync::Mutex<Vec<usize>>>);

    impl AsyncWrite for WriteSizes {
        fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
            self.0.lock().unwrap().push(buf.len());
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    // Elarni: 8 KiB at a time left a small packet behind every two full ones at the Apple tunnels' MTU of 4,064.
    #[tokio::test]
    async fn a_waiting_reply_goes_on_in_full_segments() {
        for (mtu, app, segment) in [
            (4064, "10.0.0.2", 4024),
            (4064, "2001:db8::2", 4004),
            (1500, "10.0.0.2", 1460),
            (1280, "2001:db8::2", 1220),
        ] {
            let (s_rx, mut proxy) = tokio::io::duplex(1 << 17);
            proxy.write_all(&vec![1; 100_000]).await.unwrap();
            drop(proxy);
            let sizes = Arc::default();
            let size = super::reply_buffer(mtu, app.parse().unwrap());
            let (_, sent) = super::relay(tokio::io::empty(), WriteSizes(Arc::clone(&sizes)), s_rx, tokio::io::sink(), size).await;
            assert_eq!(sent.unwrap(), 100_000);
            let sizes = sizes.lock().unwrap();
            let (last, full) = sizes.split_last().unwrap();
            assert!(
                *last <= 8192 && full.iter().all(|size| size % segment == 0 && *size > 8192 - segment),
                "MTU {mtu}, app {app}: {sizes:?}"
            );
        }
        // A segment larger than the buffer does not make the buffer larger: each session holds one.
        assert_eq!(super::reply_buffer(9000, "10.0.0.2".parse().unwrap()), super::COPY_BUFFER);
    }

    // Elarni: when the proxy answers early (e.g. HTTP 413) and sends a FIN (CloseWrite) while the app
    // is still uploading a large body, the bridge delivers the full reply and shuts down the app side
    // with a FIN instead of resetting it.
    #[tokio::test]
    async fn an_early_reply_with_fin_during_upload_ends_with_fin() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = tokio::net::TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (mut proxy, _) = listener.accept().await.unwrap();
        let (mut app, stack) = tokio::io::duplex(64 * 1024);
        let (t_rx, t_tx) = tokio::io::split(stack);
        let shut = Arc::new(AtomicBool::new(false));
        let t_tx = ShutdownProbe {
            inner: t_tx,
            shut: shut.clone(),
        };
        let (s_rx, s_tx) = server.into_split();
        let relay = tokio::spawn(super::relay(t_rx, t_tx, s_rx, s_tx, super::COPY_BUFFER));

        let body = vec![b'x'; 32 * 1024];
        app.write_all(&body).await.unwrap();
        let early = b"HTTP/1.1 413 Payload Too Large\r\n\r\n";
        proxy.write_all(early).await.unwrap();
        proxy.shutdown().await.unwrap();

        let mut got = Vec::new();
        app.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, early);
        drop(app);
        drop(proxy);

        let ended = tokio::time::timeout(Duration::from_secs(2), relay).await.is_ok();
        assert!(ended, "relay did not finish after early reply");
        assert!(shut.load(Ordering::SeqCst), "app side did not get a FIN after early reply");
    }

    // Counts what this thread holds, for the test of an idle session's memory.
    struct Counting;
    thread_local!(static HELD: std::cell::Cell<isize> = const { std::cell::Cell::new(0) });
    unsafe impl std::alloc::GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
            _ = HELD.try_with(|held| held.set(held.get() + layout.size() as isize));
            unsafe { std::alloc::System.alloc(layout) }
        }
        unsafe fn dealloc(&self, block: *mut u8, layout: std::alloc::Layout) {
            _ = HELD.try_with(|held| held.set(held.get() - layout.size() as isize));
            unsafe { std::alloc::System.dealloc(block, layout) }
        }
    }
    #[global_allocator]
    static COUNTING: Counting = Counting;

    async fn tcp_pair() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let near = tokio::net::TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        (near, listener.accept().await.unwrap().0)
    }

    // Elarni: iOS ends the extension at 52 MB, and most of the connections it holds are idle.
    #[tokio::test]
    async fn an_idle_session_holds_no_copy_buffers() {
        let ((mut app, stack), (server, mut proxy)) = (tcp_pair().await, tcp_pair().await);
        let ((t_rx, t_tx), (s_rx, s_tx)) = (stack.into_split(), server.into_split());
        let before = HELD.get();
        let relay = tokio::spawn(super::relay(t_rx, t_tx, s_rx, s_tx, super::COPY_BUFFER));
        for _ in 0..3 {
            let mut part = [0_u8; 4];
            app.write_all(b"ping").await.unwrap();
            proxy.read_exact(&mut part).await.unwrap();
            proxy.write_all(b"pong").await.unwrap();
            app.read_exact(&mut part).await.unwrap();
            assert_eq!(&part, b"pong");
        }
        let held = HELD.get() - before;
        assert!(held < 4096, "an idle session holds {held} bytes");
        drop((app, proxy));
        _ = relay.await.unwrap();

        let (mut server, _proxy) = tcp_pair().await;
        let address = "127.0.0.1:1".parse().unwrap();
        let info = super::SessionInfo::new(address, address, super::IpProtocol::Tcp);
        let handler = super::SocksProxyManager::new(address, None);
        let handler = super::ProxyHandlerManager::new_proxy_handler(&handler, info, false).await.unwrap();
        // Part of the session's task, which keeps this room for as long as the session lives.
        let handshake = std::mem::size_of_val(&super::handle_proxy_session(&mut server, handler));
        assert!(
            handshake < 2048,
            "the SOCKS handshake takes {handshake} bytes of the session's task"
        );
    }

    // Elarni: a slow writer gets every byte in order, also those read just before the reader's side is cut.
    #[tokio::test]
    async fn copy_passes_on_what_it_read_before_a_cut() {
        struct Cut(Vec<u8>);
        impl tokio::io::AsyncRead for Cut {
            fn poll_read(mut self: Pin<&mut Self>, _: &mut Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> Poll<std::io::Result<()>> {
                if self.0.is_empty() {
                    return Poll::Ready(Err(std::io::ErrorKind::ConnectionReset.into()));
                }
                let n = self.0.len().min(buf.remaining());
                buf.put_slice(&self.0.drain(..n).collect::<Vec<_>>());
                Poll::Ready(Ok(()))
            }
        }
        let sent: Vec<u8> = (0..100_000_u32).map(|i| (i % 251) as u8).collect();
        let (mut writer, mut slow) = tokio::io::duplex(1000);
        let mut reader = Cut(sent.clone());
        let mut got = Vec::new();
        let (result, _) = tokio::join!(
            async {
                let result = super::copy(&mut reader, &mut writer, super::COPY_BUFFER).await;
                drop(writer);
                result
            },
            slow.read_to_end(&mut got)
        );
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::ConnectionReset);
        assert!(got == sent, "{} of {} bytes arrived", got.len(), sent.len());
    }

    // Elarni: the replies a real stack gives; the checksums are those of the packets below.
    #[test]
    fn echo_requests_are_answered() {
        use std::net::IpAddr;
        let v4 = |text: &str| text.parse::<IpAddr>().unwrap();
        // id 0x1234, sequence 1, payload "ping!" (odd length)
        let request = [8, 0, 0, 0, 0x12, 0x34, 0, 1, b'p', b'i', b'n', b'g', b'!'];
        let reply = super::echo_reply(1, v4("8.8.8.8"), v4("10.0.0.2"), &request).unwrap();
        assert_eq!(reply[..2], [0, 0]);
        assert_eq!(reply[4..], request[4..]);
        // A message with a right checksum sums to 0xffff.
        let sum = |parts: &[&[u8]]| {
            let mut sum = 0_u32;
            for part in parts {
                for pair in part.chunks(2) {
                    sum += u32::from(pair[0]) << 8 | u32::from(*pair.get(1).unwrap_or(&0));
                }
            }
            while sum > 0xffff {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            sum
        };
        assert_eq!(sum(&[&reply]), 0xffff);
        let (from, to) = (
            "2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap(),
            "fd00::2".parse::<std::net::Ipv6Addr>().unwrap(),
        );
        let request = [128, 0, 0, 0, 0x12, 0x34, 0, 1, 1, 2, 3, 4];
        let reply = super::echo_reply(58, from.into(), to.into(), &request).unwrap();
        assert_eq!(reply[..2], [129, 0]);
        assert_eq!(sum(&[&from.octets(), &to.octets(), &[0, 0, 0, 12, 0, 0, 0, 58], &reply]), 0xffff);
        // Anything else is not answered: a reply, an error, another protocol, a short message.
        assert!(super::echo_reply(1, v4("8.8.8.8"), v4("10.0.0.2"), &[0, 0, 0, 0, 0, 0, 0, 0]).is_none());
        assert!(super::echo_reply(1, v4("8.8.8.8"), v4("10.0.0.2"), &[3, 1, 0, 0, 0, 0, 0, 0]).is_none());
        assert!(super::echo_reply(47, v4("8.8.8.8"), v4("10.0.0.2"), &request).is_none());
        let mut long = vec![0_u8; super::ECHO_LIMIT + 1];
        long[0] = 8;
        assert!(super::echo_reply(1, v4("8.8.8.8"), v4("10.0.0.2"), &long).is_none());
        assert!(super::echo_reply(1, v4("8.8.8.8"), v4("10.0.0.2"), &long[..super::ECHO_LIMIT]).is_some());
        for group in ["224.0.0.1", "255.255.255.255", "0.0.0.0"] {
            assert!(
                super::echo_reply(1, v4(group), v4("10.0.0.2"), &[8, 0, 0, 0, 0, 1, 0, 1]).is_none(),
                "{group}"
            );
        }
        let all_nodes: std::net::Ipv6Addr = "ff02::1".parse().unwrap();
        assert!(super::echo_reply(58, all_nodes.into(), to.into(), &[128, 0, 0, 0, 0, 1, 0, 1]).is_none());
        assert!(super::echo_reply(1, v4("8.8.8.8"), v4("10.0.0.2"), &[8, 0, 0]).is_none());
    }

    // The std checks answer like tproxy-config's regexes for every kind of address a DNS query can target.
    #[test]
    fn private_ip_matches_tproxy_config() {
        for ip in [
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "172.32.0.1",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.1.1",
            "198.18.0.1",
            "198.19.255.255",
            "198.20.0.1",
            "8.8.8.8",
            "1.1.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "::",
            "::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "fe80:1::1",
            "fec0::1",
            "fbff::1",
            "2001:2::1",
            "2001:db8::1",
            "2606:4700::1111",
            "::ffff:10.0.0.1",
            "::ffff:192.168.0.1",
            "::ffff:172.20.0.1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.0.1",
            "::ffff:198.18.0.1",
            "::ffff:8.8.8.8",
            "::10.0.0.1",
            "64:ff9b::a00:1",
        ] {
            let ip: std::net::IpAddr = ip.parse().unwrap();
            assert_eq!(super::is_private_ip(ip), tproxy_config::is_private_ip(ip), "{ip}");
        }
    }
}
