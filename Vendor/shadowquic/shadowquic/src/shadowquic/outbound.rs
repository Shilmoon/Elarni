use async_trait::async_trait;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, SetOnce, watch};
use tracing::{Instrument, instrument};

use super::quinn_wrapper::EndClient;
use tracing::{error, info};

use crate::{
    Outbound,
    config::{AuthUser, ShadowQuicClientCfg},
    dns::ResolverManager,
    error::SError,
    msgs::squic::{SQExtError, UserStats},
    quic::{ClientEndpoint, QuicClient},
    squic::{inbound::UserManager, outbound},
    utils::socket_opt::{SocketFactory, UdpSocketFactory},
};

use crate::squic::{SQConn, handle_udp_packet_recv};

pub type ShadowQuicConn = SQConn<<EndClient as QuicClient>::C>;

/// Matches Quinn's default `max_idle_timeout` (30 s) so slow or lossy censored links
/// get the full QUIC handshake window when `connect_timeout` is not explicitly configured.
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

fn connect_timeout_for(cfg: &ShadowQuicClientCfg) -> Duration {
    match cfg.connect_timeout {
        Some(ms) if ms > 0 => Duration::from_millis(ms),
        _ => DEFAULT_CONNECT_TIMEOUT.max(Duration::from_millis(u64::from(cfg.keep_alive_interval))),
    }
}

#[derive(Clone)]
enum ConnectState {
    Pending,
    Ready(ShadowQuicConn),
    Failed(String),
}

pub struct ShadowQuicClient {
    pub quic_conn: Arc<Mutex<Option<ShadowQuicConn>>>,
    connect_in_flight: Arc<Mutex<Option<watch::Receiver<ConnectState>>>>,
    pub config: ShadowQuicClientCfg,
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
            connect_in_flight: Arc::new(Mutex::new(None)),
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
        EndClient::new_with_socket_factory(&self.config, self.socket_factory.clone()).await
    }

    async fn connect_once(
        config: ShadowQuicClientCfg,
        quic_end: Arc<ClientEndpoint<EndClient>>,
        addr_resolver: Arc<dyn crate::dns::DnsService>,
        socket_factory: Arc<dyn SocketFactory>,
    ) -> Result<ShadowQuicConn, SError> {
        let addrs = crate::dns::resolve_all(&*addr_resolver, &config.addr.parse()?).await?;
        let conn = quic_end
            .connect(&addrs, &config.server_name, || {
                EndClient::new_with_socket_factory(&config, socket_factory.clone())
            })
            .await?;

        let conn = SQConn::new(conn, SetOnce::new_with(Some(Ok(config.username.clone()))));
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

    pub async fn get_conn(&self) -> Result<ShadowQuicConn, SError> {
        Self::connect_once(
            self.config.clone(),
            self.quic_end.clone(),
            self.addr_resolver.clone(),
            self.socket_factory.clone(),
        )
        .await
    }

    #[hotpath::measure(impl_type = "ShadowQuicClient")]
    async fn prepare_conn(&self) -> Result<ShadowQuicConn, SError> {
        // Fast path: reuse an already open connection without contending with single-flight setup.
        {
            let mut quic_conn = self.quic_conn.lock().await;
            quic_conn.take_if(|x| {
                x.close_reason().is_some_and(|x| {
                    info!(
                        event = "quic:connection_closed",
                        "quic connection closed due to {}", x
                    );
                    true
                })
            });
            if let Some(conn) = quic_conn.as_ref() {
                return Ok(conn.clone());
            }
        }

        // Single-flight connect: decoupled from any individual caller's timeout so a timed-out
        // waiter never cancels an in-progress handshake for other queued requests.
        let mut rx = {
            let mut in_flight = self.connect_in_flight.lock().await;
            {
                let mut quic_conn = self.quic_conn.lock().await;
                quic_conn.take_if(|x| x.close_reason().is_some());
                if let Some(conn) = quic_conn.as_ref() {
                    return Ok(conn.clone());
                }
            }
            if let Some(existing) = in_flight.as_ref()
                && matches!(*existing.borrow(), ConnectState::Pending)
            {
                existing.clone()
            } else {
                let (tx, rx) = watch::channel(ConnectState::Pending);
                *in_flight = Some(rx.clone());
                let config = self.config.clone();
                let connect_timeout = connect_timeout_for(&config);
                let quic_end = self.quic_end.clone();
                let addr_resolver = self.addr_resolver.clone();
                let socket_factory = self.socket_factory.clone();
                let quic_conn_slot = self.quic_conn.clone();
                let in_flight_slot = self.connect_in_flight.clone();
                tokio::spawn(
                    async move {
                        let result = tokio::time::timeout(
                            connect_timeout,
                            Self::connect_once(config, quic_end, addr_resolver, socket_factory),
                        )
                        .await;
                        let state = match result {
                            Ok(Ok(conn)) => {
                                *quic_conn_slot.lock().await = Some(conn.clone());
                                ConnectState::Ready(conn)
                            }
                            Ok(Err(err)) => ConnectState::Failed(err.to_string()),
                            Err(_) => {
                                ConnectState::Failed("quic connection attempt timed out".into())
                            }
                        };
                        *in_flight_slot.lock().await = None;
                        let _ = tx.send(state);
                    }
                    .in_current_span(),
                );
                rx
            }
        };

        let final_state = rx
            .wait_for(|state| !matches!(state, ConnectState::Pending))
            .await
            .map_err(|_| SError::Io(std::io::Error::other("connection attempt aborted")))?
            .clone();
        match final_state {
            ConnectState::Ready(conn) => Ok(conn),
            ConnectState::Failed(msg) => Err(SError::Io(std::io::Error::other(msg))),
            ConnectState::Pending => unreachable!("wait_for exited on non-pending"),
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
        let conn = tokio::time::timeout(connect_timeout_for(&self.config), self.prepare_conn())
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

        // Once finished, `connect_in_flight` is cleared so a new caller starts a fresh attempt.
        release.notify_one();
        let err2 = match client.prepare_conn().await {
            Ok(_) => panic!("expected fresh prepare_conn to receive sentinel error"),
            Err(err) => err,
        };
        assert!(err2.to_string().contains("sentinel-socket-error"));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn connect_timeout_derives_from_transport_and_honors_config_override() {
        let default_cfg = ShadowQuicClientCfg::default();
        assert_eq!(connect_timeout_for(&default_cfg), Duration::from_secs(30));

        let keep_alive_cfg = ShadowQuicClientCfg {
            keep_alive_interval: 45_000,
            ..Default::default()
        };
        assert_eq!(
            connect_timeout_for(&keep_alive_cfg),
            Duration::from_secs(45)
        );

        let override_cfg = ShadowQuicClientCfg {
            connect_timeout: Some(12_500),
            keep_alive_interval: 45_000,
            ..Default::default()
        };
        assert_eq!(
            connect_timeout_for(&override_cfg),
            Duration::from_millis(12_500)
        );

        let zero_override_cfg = ShadowQuicClientCfg {
            connect_timeout: Some(0),
            ..Default::default()
        };
        assert_eq!(
            connect_timeout_for(&zero_override_cfg),
            Duration::from_secs(30)
        );
    }

    #[tokio::test]
    async fn prepare_conn_respects_configured_connect_timeout() {
        let calls = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());

        let mut client = ShadowQuicClient::new(
            ShadowQuicClientCfg {
                addr: "127.0.0.1:443".to_owned(),
                server_name: "localhost".to_owned(),
                connect_timeout: Some(50),
                ..Default::default()
            },
            Arc::new(ResolverManager::new()),
        );
        client.socket_factory = Arc::new(BlockingSocketFactory {
            calls,
            started,
            release,
        });

        let start = std::time::Instant::now();
        let err = match client.prepare_conn().await {
            Ok(_) => panic!("expected configured connect_timeout to abort stalled handshake"),
            Err(err) => err,
        };
        assert!(
            err.to_string().contains("timed out"),
            "unexpected error: {err}"
        );
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}
