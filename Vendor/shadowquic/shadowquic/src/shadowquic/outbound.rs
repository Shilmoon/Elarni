use async_trait::async_trait;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::sync::{Mutex, SetOnce, watch};
use tracing::{Instrument, instrument};

use super::carrier::{ClientConnection, Request};
use super::quinn_wrapper::{EndClient, gen_client_cfg, var_int};
use tracing::{error, info};

use crate::{
    Outbound,
    config::{AuthUser, ShadowQuicClientCfg},
    dns::ResolverManager,
    error::SError,
    msgs::squic::{SQExtError, UserStats},
    quic::{ClientEndpoint, QuicConnection, doubt::Pace},
    squic::{inbound::UserManager, outbound},
    utils::socket_opt::{SocketFactory, UdpSocketFactory},
};

use crate::squic::{SQConn, handle_udp_packet_recv};

pub type ShadowQuicConn = SQConn<ClientConnection>;

/// Limits the DNS lookup and the handshake together. Matches Quinn's default `max_idle_timeout`
/// (30 s) so slow or lossy censored links get the full QUIC handshake window.
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Elarni: limits the connection that takes over from a frozen one. Requests wait for it, and go
/// on the frozen one if it fails.
const REPLACE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
enum ConnectState {
    Pending,
    Ready(ShadowQuicConn),
    Failed(String),
}

/// The attempt that requests share.
#[derive(Default)]
struct Dial {
    in_flight: Option<watch::Receiver<ConnectState>>,
    replacements: Pace,
}

pub struct ShadowQuicClient {
    pub quic_conn: Arc<Mutex<Option<ShadowQuicConn>>>,
    dial: Arc<Mutex<Dial>>,
    pub config: ShadowQuicClientCfg,
    /// Shared by all endpoints, with the session tickets in it.
    quinn_cfg: Arc<OnceLock<quinn::ClientConfig>>,
    pub quic_end: Arc<ClientEndpoint<EndClient>>,
    pub addr_resolver: Arc<dyn crate::dns::DnsService>,
    pub socket_factory: Arc<dyn SocketFactory>,
}
impl ShadowQuicClient {
    pub fn new(cfg: ShadowQuicClientCfg, resolver_manager: Arc<ResolverManager>) -> Self {
        #[cfg(feature = "dns-server")]
        let tag = cfg
            .addr_resolver
            .clone()
            .unwrap_or(crate::dns::DEFAULT_SYSTEM_DNS_TAG.to_string());
        #[cfg(not(feature = "dns-server"))]
        let tag = String::new();
        let addr_resolver = resolver_manager
            .resolver(&tag)
            .unwrap_or_else(|| panic!("dns resolver not found: {}", tag));
        Self {
            quic_conn: Arc::new(Mutex::new(None)),
            dial: Default::default(),
            quinn_cfg: Default::default(),
            quic_end: Arc::new(ClientEndpoint::default()),
            socket_factory: Arc::new(UdpSocketFactory {
                addr: cfg.addr.clone(),
                interface: cfg.socket_opt.bind_interface.clone(),
                fw_mark: cfg.socket_opt.fw_mark,
                protect_path: cfg.protect_path.clone(),
                try_dual_stack: true,
                resolver: addr_resolver.clone(),
            }),
            addr_resolver,
            config: cfg,
        }
    }
    pub async fn init_endpoint(&self) -> Result<EndClient, SError> {
        self.connector().endpoint().await
    }

    fn connector(&self) -> Connector {
        Connector {
            config: self.config.clone(),
            quinn_cfg: self.quinn_cfg.clone(),
            quic_end: self.quic_end.clone(),
            addr_resolver: self.addr_resolver.clone(),
            socket_factory: self.socket_factory.clone(),
        }
    }

    pub async fn get_conn(&self) -> Result<ShadowQuicConn, SError> {
        self.connector().connect().await
    }

    /// The open connection, with a request counted on it.
    async fn current(&self) -> Option<(ShadowQuicConn, Request)> {
        let mut quic_conn = self.quic_conn.lock().await;
        quic_conn.take_if(|conn| {
            conn.close_reason().is_some_and(|reason| {
                info!(
                    event = "quic:connection_closed",
                    "quic connection closed due to {}", reason
                );
                if conn.conn.timed_out() {
                    self.quic_end.leave_socket();
                }
                true
            })
        });
        quic_conn
            .as_ref()
            .map(|conn| (conn.clone(), conn.conn.request()))
    }

    #[hotpath::measure(impl_type = "ShadowQuicClient")]
    async fn prepare_conn(&self) -> Result<(ShadowQuicConn, Request), SError> {
        // Fast path: reuse an already open connection without contending with single-flight setup.
        if let Some((conn, request)) = self.current().await {
            if !conn.conn.is_frozen() {
                return Ok((conn, request));
            }
            drop(request);
            if let Some(mut attempt) = self.replace().await {
                tokio::select! {
                    _ = attempt.wait_for(|state| !matches!(state, ConnectState::Pending)) => {}
                    _ = conn.conn.heard() => {}
                }
            }
            // Without a new one, the request fares on the frozen connection as it did before.
            if let Some(current) = self.current().await {
                return Ok(current);
            }
        }

        // Single-flight connect: decoupled from any individual caller's timeout so a timed-out
        // waiter never cancels an in-progress handshake for other queued requests.
        let mut attempt = {
            let mut dial = self.dial.lock().await;
            if let Some(current) = self.current().await {
                return Ok(current);
            }
            self.attempt(&mut dial, false)
        };

        let final_state = attempt
            .wait_for(|state| !matches!(state, ConnectState::Pending))
            .await
            .map_err(|_| SError::Io(std::io::Error::other("connection attempt aborted")))?
            .clone();
        match final_state {
            ConnectState::Ready(conn) => {
                let request = conn.conn.request();
                Ok((conn, request))
            }
            ConnectState::Failed(msg) => Err(SError::Io(std::io::Error::other(msg))),
            ConnectState::Pending => unreachable!("wait_for exited on non-pending"),
        }
    }

    /// The attempt to take over from the frozen connection; None if it is no longer the one in use,
    /// or if it is too early for another attempt.
    async fn replace(&self) -> Option<watch::Receiver<ConnectState>> {
        let mut dial = self.dial.lock().await;
        let frozen = |conn: &ShadowQuicConn| conn.conn.is_frozen();
        if !self.quic_conn.lock().await.as_ref().is_some_and(frozen) {
            return None;
        }
        let running = dial.in_flight.is_some();
        (running || dial.replacements.begin()).then(|| self.attempt(&mut dial, true))
    }

    /// The attempt that runs, or a new one.
    fn attempt(&self, dial: &mut Dial, replaces: bool) -> watch::Receiver<ConnectState> {
        if let Some(existing) = dial.in_flight.as_ref()
            && matches!(*existing.borrow(), ConnectState::Pending)
        {
            return existing.clone();
        }
        let (tx, rx) = watch::channel(ConnectState::Pending);
        dial.in_flight = Some(rx.clone());
        let connector = self.connector();
        let quic_conn = self.quic_conn.clone();
        let dial = self.dial.clone();
        tokio::spawn(
            async move {
                let result = if replaces {
                    connector.connect_beside().await
                } else {
                    tokio::time::timeout(DEFAULT_CONNECT_TIMEOUT, connector.connect())
                        .await
                        .unwrap_or_else(|_| Err(timed_out()))
                };
                let state = match result {
                    Ok(conn) => {
                        info!(
                            event = "quic:connection_ready",
                            replaces, "new requests go to a new quic connection"
                        );
                        if let Some(old) = quic_conn.lock().await.replace(conn.clone()) {
                            old.conn.replaced();
                        }
                        ConnectState::Ready(conn)
                    }
                    Err(err) => {
                        connector.quic_end.leave_socket();
                        ConnectState::Failed(err.to_string())
                    }
                };
                let mut dial = dial.lock().await;
                dial.in_flight = None;
                if replaces && matches!(state, ConnectState::Failed(_)) {
                    dial.replacements.failed();
                }
                drop(dial);
                let _ = tx.send(state);
            }
            .in_current_span(),
        );
        rx
    }
}

fn timed_out() -> SError {
    SError::Io(std::io::Error::other("quic connection attempt timed out"))
}

/// What a connection attempt needs, on a task of its own.
struct Connector {
    config: ShadowQuicClientCfg,
    quinn_cfg: Arc<OnceLock<quinn::ClientConfig>>,
    quic_end: Arc<ClientEndpoint<EndClient>>,
    addr_resolver: Arc<dyn crate::dns::DnsService>,
    socket_factory: Arc<dyn SocketFactory>,
}

impl Connector {
    async fn endpoint(&self) -> Result<EndClient, SError> {
        let quinn_cfg = self.quinn_cfg.get_or_init(|| gen_client_cfg(&self.config));
        EndClient::with_quinn_config(
            quinn_cfg.clone(),
            self.config.zero_rtt,
            self.socket_factory.clone(),
        )
        .await
    }

    async fn connect(&self) -> Result<ShadowQuicConn, SError> {
        let addrs =
            crate::dns::resolve_all(&*self.addr_resolver, &self.config.addr.parse()?).await?;
        let conn = self
            .quic_end
            .connect(&addrs, &self.config.server_name, || self.endpoint())
            .await?;
        // Quinn's own default is no limit.
        let receive_window = self
            .config
            .receive_window
            .map_or(quinn::VarInt::MAX, var_int);
        let conn = ClientConnection::new(conn, receive_window);

        let conn = SQConn::new(
            conn,
            SetOnce::new_with(Some(Ok(self.config.username.clone()))),
        );
        let conn_clone = conn.clone();
        tokio::spawn(
            async move {
                let _ = handle_udp_packet_recv(conn_clone).await.map_err(|x| {
                    error!(
                        event = "shadowquic:datagram_receive_failed",
                        "handle udp packet recv error: {}", x
                    )
                });
            }
            .in_current_span(),
        );
        Ok(conn)
    }

    /// A connection to use instead of a frozen one: on another port, and only once the server has
    /// answered. A 0-RTT connection would be ready at once, also to a dead server.
    async fn connect_beside(&self) -> Result<ShadowQuicConn, SError> {
        let deadline = tokio::time::Instant::now() + REPLACE_TIMEOUT;
        self.quic_end.leave_socket();
        let conn = tokio::time::timeout_at(deadline, self.connect())
            .await
            .unwrap_or_else(|_| Err(timed_out()))?;
        match tokio::time::timeout_at(deadline, conn.conn.authenticated()).await {
            Ok(Ok(())) => Ok(conn),
            failed => {
                conn.close(0, b"");
                Err(failed.map_or_else(|_| timed_out(), |error| error.unwrap_err().into()))
            }
        }
    }
}

#[async_trait]
impl UserManager for ShadowQuicClient {
    async fn add_user(&self, user: AuthUser) -> Result<(), SQExtError> {
        let conn = self
            .get_conn()
            .await
            .map_err(|error| SQExtError::Other(error.to_string()))?;
        outbound::add_user(&conn, &user.username, &user.password)
            .await
            .map_err(|error| SQExtError::Other(error.to_string()))?
    }

    async fn remove_user(&self, username: &str) -> Result<(), SQExtError> {
        let conn = self
            .get_conn()
            .await
            .map_err(|error| SQExtError::Other(error.to_string()))?;
        outbound::remove_user(&conn, username)
            .await
            .map_err(|error| SQExtError::Other(error.to_string()))?
    }

    async fn list_users(&self) -> Result<Vec<String>, SQExtError> {
        let conn = self
            .get_conn()
            .await
            .map_err(|error| SQExtError::Other(error.to_string()))?;
        outbound::list_users(&conn)
            .await
            .map_err(|error| SQExtError::Other(error.to_string()))?
    }

    async fn get_user_stats(&self, username: &str) -> Result<UserStats, SQExtError> {
        let conn = self
            .get_conn()
            .await
            .map_err(|error| SQExtError::Other(error.to_string()))?;
        outbound::get_user_stats(&conn, username)
            .await
            .map_err(|error| SQExtError::Other(error.to_string()))?
    }

    async fn get_all_stats(&self) -> Result<Vec<UserStats>, SQExtError> {
        let conn = self
            .get_conn()
            .await
            .map_err(|error| SQExtError::Other(error.to_string()))?;
        outbound::get_all_stats(&conn)
            .await
            .map_err(|error| SQExtError::Other(error.to_string()))?
    }

    async fn kill_user_conns(&self, username: &str) -> Result<(), SQExtError> {
        let conn = self
            .get_conn()
            .await
            .map_err(|error| SQExtError::Other(error.to_string()))?;
        outbound::kill_user_conns(&conn, username)
            .await
            .map_err(|error| SQExtError::Other(error.to_string()))?
    }

    async fn clear_user_stats(&self, username: &str) -> Result<(), SQExtError> {
        let conn = self
            .get_conn()
            .await
            .map_err(|error| SQExtError::Other(error.to_string()))?;
        outbound::clear_user_stats(&conn, username)
            .await
            .map_err(|error| SQExtError::Other(error.to_string()))?
    }

    async fn clear_all_stats(&self) -> Result<(), SQExtError> {
        let conn = self
            .get_conn()
            .await
            .map_err(|error| SQExtError::Other(error.to_string()))?;
        outbound::clear_all_stats(&conn)
            .await
            .map_err(|error| SQExtError::Other(error.to_string()))?
    }
}

#[async_trait]
impl Outbound for ShadowQuicClient {
    #[instrument(name = "outbound", skip_all, fields(tag = %self.config.tag))]
    async fn handle(&self, req: crate::ProxyRequest) -> Result<(), crate::error::SError> {
        let (conn, _request) = tokio::time::timeout(DEFAULT_CONNECT_TIMEOUT, self.prepare_conn())
            .await
            .map_err(std::io::Error::from)??;

        let over_stream = self.config.over_stream;
        outbound::handle_request(req, conn, over_stream, self.config.half_close_timeout).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    struct BlockingSocketFactory {
        calls: Arc<AtomicUsize>,
        started: Arc<Notify>,
        release: Arc<Notify>,
    }

    #[async_trait]
    impl SocketFactory for BlockingSocketFactory {
        async fn create_socket(&self) -> std::io::Result<socket2::Socket> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.started.notify_one();
            self.release.notified().await;
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "sentinel-socket-error",
            ))
        }
    }

    #[tokio::test]
    async fn prepare_conn_single_flight_decouples_waiter_timeout() {
        let calls = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());

        let mut client = ShadowQuicClient::new(
            ShadowQuicClientCfg {
                addr: "127.0.0.1:443".to_owned(),
                server_name: "localhost".to_owned(),
                ..Default::default()
            },
            Arc::new(ResolverManager::new()),
        );
        client.socket_factory = Arc::new(BlockingSocketFactory {
            calls: calls.clone(),
            started: started.clone(),
            release: release.clone(),
        });
        let client = Arc::new(client);

        let c1 = client.clone();
        let waiter1 = tokio::spawn(async move {
            tokio::time::timeout(Duration::from_millis(50), c1.prepare_conn()).await
        });

        // Wait until single-flight connect is inside `create_socket`.
        started.notified().await;

        let c2 = client.clone();
        let waiter2 = tokio::spawn(async move { c2.prepare_conn().await });

        // Waiter 1 times out and drops its future; the shared connect must keep running.
        assert!(waiter1.await.unwrap().is_err());
        tokio::task::yield_now().await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Release the shared connect; waiter 2 must observe the shared attempt's exact result.
        release.notify_one();
        let err = match waiter2.await.unwrap() {
            Ok(_) => panic!("expected waiter2 to receive sentinel error"),
            Err(err) => err,
        };
        assert!(
            err.to_string().contains("sentinel-socket-error"),
            "waiter2 got unexpected error: {err}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Once finished, `in_flight` is cleared so a new caller starts a fresh attempt.
        release.notify_one();
        let err2 = match client.prepare_conn().await {
            Ok(_) => panic!("expected fresh prepare_conn to receive sentinel error"),
            Err(err) => err,
        };
        assert!(err2.to_string().contains("sentinel-socket-error"));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }
}
