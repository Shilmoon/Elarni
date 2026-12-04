use bytes::Bytes;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc::{Receiver, Sender, channel};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::Instrument;
use tracing::{debug, error, info, trace};

use crate::config::AuthUser;
use crate::error::SResult;
use crate::msgs::squic::{
    ConnStats, ExtOpcodeConn, ExtOpcodeUser, SQExtError, SQExtOpcode, UserStats,
};
use crate::{
    AnyTcp, AnyUdpRecv, AnyUdpSend, ProxyRequest,
    error::SError,
    msgs::{SDecode, SEncode, socks5::SocksAddr, squic::SQReq},
    quic::{EarlyDataOutcome, QuicConnection},
    squic::{handle_udp_recv_ctrl, handle_udp_send},
    utils::{copy::copy_bidirectional, poll_now},
};

use super::{
    SQConn, SQConnStats,
    early::{RecordedRead, RecordedUdpRecv, TcpRecord, UdpRecord},
    inbound::Unsplit,
};

/// Handling a proxy request and starting proxy task with given squic connection
#[hotpath::measure]
pub async fn handle_request<C: QuicConnection>(
    req: ProxyRequest,
    conn: SQConn<C>,
    over_stream: bool,
    half_close_timeout: u64,
) -> Result<(), SError> {
    let (send, recv, _id) = QuicConnection::open_bi(&conn.conn).await?;
    let early = conn.conn.early_data_outcome(&send);
    let conn_clone = conn.clone();
    tokio::spawn(
        async move {
            let _ = print_stats(&conn_clone).await;
        }
        .in_current_span(),
    );
    match req {
        crate::ProxyRequest::Tcp(mut tcp_session) => {
            info!(event = "squic:bidirectional_stream_opened", dst = %tcp_session.dst, "bistream opened for tcp");
            let header = SQReq::SQConnect(tcp_session.dst.clone());
            let u = relay_tcp(
                &conn,
                (send, recv),
                early,
                &header,
                &mut tcp_session.stream,
                half_close_timeout,
            )
            .await?;

            info!(
                upload = %format!("{} bytes", u.1),
                download = %format!("{} bytes", u.0),
                event = "squic:tcp_request_completed",
                "request finished",

            );
        }

        crate::ProxyRequest::Udp(udp_session) => {
            info!(event = "squic:bidirectional_stream_opened", bind_addr = %udp_session.bind_addr, "bistream opened for udp association");
            let header = if over_stream {
                SQReq::SQAssociatOverStream(udp_session.bind_addr.clone())
            } else {
                SQReq::SQAssociatOverDatagram(udp_session.bind_addr.clone())
            };
            let relay = relay_udp(
                &conn,
                (send, recv),
                early,
                &header,
                udp_session.recv,
                udp_session.send.clone(),
                over_stream,
            );

            let control = async {
                if udp_session.stream.is_none() {
                    return Ok(());
                }
                let mut buf = [0u8];
                udp_session
                    .stream
                    .unwrap()
                    .read_exact(&mut buf)
                    .await
                    .map_err(|x| SError::UDPSessionClosed(x.to_string()))?;
                error!(
                    event = "squic:unexpected_control_data",
                    "unexpected data received from socks control stream"
                );
                Err(SError::UDPSessionClosed(
                    "unexpected data received from socks control stream".into(),
                )) as Result<(), SError>
            };

            tokio::try_join!(relay, control)?;
            info!(
                event = "squic:udp_association_closed",
                "udp association to {} ended",
                udp_session.bind_addr.clone()
            );
        }
    }
    Ok(())
}

/// Waits for the first of the two: the early data outcome, or the end of the
/// request that was started as early data.
///
/// Never publishes a successful 0-RTT result or transitions into 1-RTT without
/// first observing a successful authentication verdict from `outcome`.
async fn early_data_rejected<T>(
    outcome: &mut EarlyDataOutcome,
    request: &mut (impl Future<Output = Result<T, SError>> + Unpin),
) -> Result<Result<bool, T>, SError> {
    tokio::select! {
        biased;
        rejected = &mut *outcome => Ok(Ok(rejected?)),
        ended = &mut *request => match ended {
            Ok(done) => {
                // Enforce the authentication / JLS verdict before publishing any
                // result that arrived while the 0-RTT handshake was still pending.
                let rejected = (&mut *outcome).await?;
                if rejected {
                    Ok(Ok(true))
                } else {
                    Ok(Err(done))
                }
            }
            // A rejected stream fails as soon as the handshake finishes, which
            // can be seen here before the outcome was polled again.
            Err(error) => match poll_now(&mut *outcome) {
                Some(Ok(true)) => Ok(Ok(true)),
                Some(Err(auth_err)) => Err(auth_err.into()),
                Some(Ok(false)) => Err(error),
                None => match (&mut *outcome).await {
                    Ok(true) => Ok(Ok(true)),
                    Err(auth_err) => Err(auth_err.into()),
                    Ok(false) => Err(error),
                },
            },
        },
    }
}

/// Sends `header` and relays `local` over the stream. A request sent as early
/// data that the server rejected is sent again on a new stream, together with
/// what was read from `local` so far.
async fn relay_tcp<C: QuicConnection>(
    conn: &SQConn<C>,
    (mut send, recv): (C::SendStream, C::RecvStream),
    early: Option<EarlyDataOutcome>,
    header: &SQReq,
    local: &mut AnyTcp,
    half_close_timeout: u64,
) -> Result<(u64, u64), SError> {
    const BUFFER: usize = 8 * 1024;
    let Some(mut outcome) = early else {
        header.encode(&mut send).await?;
        trace!(
            event = "squic:tcp_request_sent",
            "tcp connect req header sent"
        );
        let mut remote = Unsplit { s: send, r: recv };
        return Ok(
            copy_bidirectional(&mut remote, local, BUFFER, BUFFER, half_close_timeout).await?,
        );
    };
    let record = TcpRecord::new();
    let mut first = Box::pin(async {
        header.encode(&mut send).await?;
        let mut remote = Unsplit { s: send, r: recv };
        let mut local = RecordedRead {
            inner: &mut *local,
            record: record.clone(),
        };
        Ok(copy_bidirectional(&mut remote, &mut local, BUFFER, BUFFER, half_close_timeout).await?)
    });
    match early_data_rejected(&mut outcome, &mut first).await? {
        Err(done) => return Ok(done),
        Ok(false) => {
            record.stop();
            return first.await;
        }
        Ok(true) => drop(first),
    }
    debug!(
        event = "squic:early_data_rejected",
        "0-RTT rejected, sending the tcp request again"
    );
    let (mut send, recv, _id) = QuicConnection::open_bi(&conn.conn).await?;
    header.encode(&mut send).await?;
    send.write_all(&record.take()).await?;
    let mut remote = Unsplit { s: send, r: recv };
    Ok(copy_bidirectional(&mut remote, local, BUFFER, BUFFER, half_close_timeout).await?)
}

/// Sends `header` and runs the udp association over the stream. An
/// association started as early data that the server rejected is started
/// again on a new stream, beginning with the datagrams received so far.
async fn relay_udp<C: QuicConnection>(
    conn: &SQConn<C>,
    (mut send, recv): (C::SendStream, C::RecvStream),
    early: Option<EarlyDataOutcome>,
    header: &SQReq,
    udp_recv: AnyUdpRecv,
    udp_send: AnyUdpSend,
    over_stream: bool,
) -> Result<(), SError> {
    let Some(mut outcome) = early else {
        header.encode(&mut send).await?;
        trace!(
            event = "squic:udp_associate_request_sent",
            "udp associate req header sent"
        );
        tokio::try_join!(
            handle_udp_send(send, udp_recv, conn.clone(), over_stream),
            handle_udp_recv_ctrl(recv, udp_send, conn.clone()),
        )?;
        return Ok(());
    };
    let udp_recv = Arc::new(tokio::sync::Mutex::new(udp_recv));
    let record = UdpRecord::new();
    let recorded: AnyUdpRecv = Box::new(RecordedUdpRecv {
        inner: udp_recv.clone(),
        record: record.clone(),
        backlog: Default::default(),
    });
    let first_udp_send = udp_send.clone();
    let mut first = Box::pin(async {
        header.encode(&mut send).await?;
        tokio::try_join!(
            handle_udp_send(send, recorded, conn.clone(), over_stream),
            handle_udp_recv_ctrl(recv, first_udp_send, conn.clone()),
        )?;
        Ok(())
    });
    match early_data_rejected(&mut outcome, &mut first).await? {
        Err(()) => return Ok(()),
        Ok(false) => {
            record.stop();
            return first.await;
        }
        Ok(true) => drop(first),
    }
    debug!(
        event = "squic:early_data_rejected",
        "0-RTT rejected, starting the udp association again"
    );
    let (mut send, recv, _id) = QuicConnection::open_bi(&conn.conn).await?;
    header.encode(&mut send).await?;
    let backlog = record.take();
    let replayed: AnyUdpRecv = Box::new(RecordedUdpRecv {
        inner: udp_recv,
        record,
        backlog,
    });
    tokio::try_join!(
        handle_udp_send(send, replayed, conn.clone(), over_stream),
        handle_udp_recv_ctrl(recv, udp_send, conn.clone()),
    )?;
    Ok(())
}

/// Sends `req` on a new stream and decodes the reply. A request sent as early
/// data that the server rejected is sent once more. Never returns a 0-RTT reply
/// before the handshake and JLS authentication verdict succeed.
async fn request_reply<C: QuicConnection, R: SDecode>(
    sq_conn: &SQConn<C>,
    req: &SQReq,
) -> SResult<R> {
    let (mut send, mut recv, _id) = sq_conn.open_bi().await?;
    let Some(mut outcome) = sq_conn.conn.early_data_outcome(&send) else {
        req.encode(&mut send).await?;
        return R::decode(&mut recv).await;
    };
    let mut first = Box::pin(async {
        req.encode(&mut send).await?;
        R::decode(&mut recv).await
    });
    match early_data_rejected(&mut outcome, &mut first).await? {
        Err(reply) => return Ok(reply),
        Ok(false) => return first.await,
        Ok(true) => drop(first),
    }
    let (mut send, mut recv, _id) = sq_conn.open_bi().await?;
    req.encode(&mut send).await?;
    R::decode(&mut recv).await
}

/// Helper function to create new stream for proxy dstination
#[allow(dead_code)]
pub async fn connect_tcp<C: QuicConnection>(
    sq_conn: &SQConn<C>,
    dst: SocksAddr,
) -> Result<Unsplit<C::SendStream, C::RecvStream>, crate::error::SError> {
    let conn = sq_conn;

    let (mut send, recv, _id) = conn.open_bi().await?;

    info!(event = "squic:bidirectional_stream_opened", dst = %dst, "bistream opened for tcp");
    let req = SQReq::SQConnect(dst.clone());
    req.encode(&mut send).await?;
    trace!(
        event = "proxy:tcp_request_sent",
        "tcp connect req header sent"
    );

    Ok(Unsplit { s: send, r: recv })
}

pub async fn get_peer_conn_stats<C: QuicConnection>(
    sq_conn: &SQConn<C>,
) -> SResult<Result<ConnStats, SQExtError>> {
    let req = SQReq::SQExtension(SQExtOpcode::Conn(ExtOpcodeConn::GetConnStats));
    request_reply(sq_conn, &req).await
}

pub async fn add_user<C: QuicConnection>(
    sq_conn: &SQConn<C>,
    username: &str,
    password: &str,
) -> SResult<Result<(), SQExtError>> {
    send_user_extension(
        sq_conn,
        ExtOpcodeUser::AddUser(AuthUser {
            username: username.to_owned(),
            password: password.to_owned(),
        }),
    )
    .await
}

pub async fn remove_user<C: QuicConnection>(
    sq_conn: &SQConn<C>,
    username: &str,
) -> SResult<Result<(), SQExtError>> {
    send_user_extension(sq_conn, ExtOpcodeUser::RemoveUser(username.to_owned())).await
}

pub async fn list_users<C: QuicConnection>(
    sq_conn: &SQConn<C>,
) -> SResult<Result<Vec<String>, SQExtError>> {
    send_user_extension(sq_conn, ExtOpcodeUser::ListUsers).await
}

pub async fn get_user_stats<C: QuicConnection>(
    sq_conn: &SQConn<C>,
    username: &str,
) -> SResult<Result<UserStats, SQExtError>> {
    send_user_extension(sq_conn, ExtOpcodeUser::GetUserStats(username.to_owned())).await
}

pub async fn get_all_stats<C: QuicConnection>(
    sq_conn: &SQConn<C>,
) -> SResult<Result<Vec<UserStats>, SQExtError>> {
    send_user_extension(sq_conn, ExtOpcodeUser::GetAllStats).await
}

pub async fn kill_user_conns<C: QuicConnection>(
    sq_conn: &SQConn<C>,
    username: &str,
) -> SResult<Result<(), SQExtError>> {
    send_user_extension(sq_conn, ExtOpcodeUser::KillUserConn(username.to_owned())).await
}

pub async fn clear_user_stats<C: QuicConnection>(
    sq_conn: &SQConn<C>,
    username: &str,
) -> SResult<Result<(), SQExtError>> {
    send_user_extension(sq_conn, ExtOpcodeUser::ClearUserStats(username.to_owned())).await
}

pub async fn clear_all_stats<C: QuicConnection>(
    sq_conn: &SQConn<C>,
) -> SResult<Result<(), SQExtError>> {
    send_user_extension(sq_conn, ExtOpcodeUser::ClearAllStats).await
}

async fn send_user_extension<C: QuicConnection, R: SDecode>(
    sq_conn: &SQConn<C>,
    opcode: ExtOpcodeUser,
) -> SResult<Result<R, SQExtError>> {
    let req = SQReq::SQExtension(SQExtOpcode::User(opcode));
    request_reply(sq_conn, &req).await
}

const STATS_TRANSIENT_FAILURE_BACKOFF: Duration = Duration::from_secs(60);

async fn print_stats<C: QuicConnection>(sq_conn: &SQConn<C>) -> SResult<()> {
    let Ok(_refresh) = sq_conn.stats_refresh.try_lock() else {
        return Ok(()); // if we can't get the lock, it means another task is already printing stats, so we skip this one.
    };
    if sq_conn
        .stats_unsupported
        .load(std::sync::atomic::Ordering::Relaxed)
    {
        return Ok(());
    }
    if sq_conn
        .stats_retry_after
        .lock()
        .await
        .is_some_and(|retry_at| Instant::now() < retry_at)
    {
        return Ok(());
    }
    if sq_conn
        .stats
        .lock()
        .await
        .as_ref()
        .is_some_and(|stats| stats.time.elapsed() < Duration::from_secs(10))
    {
        return Ok(());
    }

    let uplink = sq_conn.get_conn_stats().ok_or(SError::ProtocolUnimpl)?;
    log_conn_stats(&uplink, "uplink");

    let downlink = match tokio::time::timeout(Duration::from_secs(10), get_peer_conn_stats(sq_conn))
        .await
    {
        Ok(Ok(Ok(stats))) => stats,
        Ok(Ok(Err(_))) => {
            sq_conn
                .stats_unsupported
                .store(true, std::sync::atomic::Ordering::Relaxed);
            trace!(
                event = "recovery:peer_metrics_unavailable",
                "peer rejected conn stats extension; disabling further stats queries on this connection"
            );
            return Err(SError::ProtocolUnimpl);
        }
        Ok(Err(_)) => {
            sq_conn
                .stats_unsupported
                .store(true, std::sync::atomic::Ordering::Relaxed);
            trace!(
                event = "recovery:peer_metrics_unavailable",
                "failed to get peer conn stats. Api may not be implemented"
            );
            return Err(SError::ProtocolUnimpl);
        }
        Err(_) => {
            *sq_conn.stats_retry_after.lock().await =
                Some(Instant::now() + STATS_TRANSIENT_FAILURE_BACKOFF);
            trace!(
                event = "recovery:peer_metrics_unavailable",
                "timed out getting peer conn stats; backing off"
            );
            return Err(SError::ProtocolUnimpl);
        }
    };
    log_conn_stats(&downlink, "downlink");

    *sq_conn.stats_retry_after.lock().await = None;
    *sq_conn.stats.lock().await = Some(SQConnStats {
        uplink,
        downlink,
        time: Instant::now(),
        birth_time: sq_conn.birth_time,
    });
    Ok(())
}

fn log_conn_stats(stats: &ConnStats, direction: &'static str) {
    info!(event = "recovery:metrics_updated",
        packet_loss_rate=%format!("{:.2}%", stats.lost_packets as f32 / (stats.sent_packets + 1) as f32 * 100.0),
        rtt = %format!("{:.1}ms", stats.rtt),
        mtu = stats.current_mtu,
        "{} connection stats",
        direction
    );
}

/// associate a udp socket in the remote server
/// return a socket-like send, recv handle.
#[allow(dead_code)]
pub async fn associate_udp<C: QuicConnection>(
    sq_conn: &SQConn<C>,
    dst: SocksAddr,
    over_stream: bool,
) -> Result<(Sender<(Bytes, SocksAddr)>, Receiver<(Bytes, SocksAddr)>), SError> {
    let conn = sq_conn;

    let (mut send, recv, _id) = conn.open_bi().await?;

    info!(event = "squic:bidirectional_stream_opened", bind_addr = %dst, "bistream opened for udp association");

    let req = if over_stream {
        SQReq::SQAssociatOverStream(dst.clone())
    } else {
        SQReq::SQAssociatOverDatagram(dst.clone())
    };
    req.encode(&mut send).await?;
    let (local_send, udp_recv) = channel::<(Bytes, SocksAddr)>(10);
    let (udp_send, local_recv) = channel::<(Bytes, SocksAddr)>(10);
    let local_send = Arc::new(local_send);
    let fut2 = handle_udp_recv_ctrl(recv, local_send, conn.clone());
    let fut1 = handle_udp_send(send, Box::new(local_recv), conn.clone(), over_stream);

    tokio::spawn(
        async {
            match tokio::try_join!(fut1, fut2) {
                Err(e) => error!(
                    event = "squic:udp_association_failed",
                    "udp association ended due to {}", e
                ),
                Ok(_) => trace!(
                    event = "squic:udp_association_closed",
                    "udp association ended"
                ),
            }
        }
        .in_current_span(),
    );

    Ok((udp_send, udp_recv))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quic::QuicErrorRepr;
    use async_trait::async_trait;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::SetOnce;

    #[derive(Clone)]
    struct MockOutboundConn {
        open_bi_calls: Arc<AtomicUsize>,
        early_outcome: Arc<dyn Fn() -> Option<EarlyDataOutcome> + Send + Sync>,
    }

    #[async_trait]
    impl QuicConnection for MockOutboundConn {
        type SendStream = tokio::io::DuplexStream;
        type RecvStream = tokio::io::DuplexStream;

        async fn open_bi(
            &self,
        ) -> Result<(Self::SendStream, Self::RecvStream, u64), QuicErrorRepr> {
            self.open_bi_calls.fetch_add(1, Ordering::SeqCst);
            let (send, _peer_recv) = tokio::io::duplex(256);
            let (_peer_send, recv) = tokio::io::duplex(256);
            Ok((send, recv, 0))
        }

        async fn accept_bi(
            &self,
        ) -> Result<(Self::SendStream, Self::RecvStream, u64), QuicErrorRepr> {
            std::future::pending().await
        }

        async fn open_uni(&self) -> Result<(Self::SendStream, u64), QuicErrorRepr> {
            std::future::pending().await
        }

        async fn accept_uni(&self) -> Result<(Self::RecvStream, u64), QuicErrorRepr> {
            std::future::pending().await
        }

        async fn read_datagram(&self) -> Result<Bytes, QuicErrorRepr> {
            std::future::pending().await
        }

        async fn send_datagram(&self, _bytes: Bytes) -> Result<(), QuicErrorRepr> {
            Ok(())
        }

        fn close(&self, _error_code: u64, _reason: &[u8]) {}

        fn close_reason(&self) -> Option<QuicErrorRepr> {
            None
        }

        fn remote_address(&self) -> SocketAddr {
            "127.0.0.1:443".parse().unwrap()
        }

        fn peer_id(&self) -> u64 {
            0
        }

        fn early_data_outcome(&self, _stream: &Self::SendStream) -> Option<EarlyDataOutcome> {
            (self.early_outcome)()
        }

        fn get_conn_stats(&self) -> Option<ConnStats> {
            Some(ConnStats {
                lost_packets: 0,
                sent_packets: 1,
                rtt: 1.0,
                current_mtu: 1300,
            })
        }
    }

    #[tokio::test]
    async fn early_data_jls_auth_failure_does_not_replay_request() {
        let open_bi_calls = Arc::new(AtomicUsize::new(0));
        let mock = MockOutboundConn {
            open_bi_calls: open_bi_calls.clone(),
            early_outcome: Arc::new(|| {
                Some(Box::pin(std::future::ready(Err(
                    QuicErrorRepr::JlsAuthFailed,
                ))))
            }),
        };
        let sq_conn = SQConn::new(mock, SetOnce::new_with(Some(Ok("user".into()))));
        let req = SQReq::SQExtension(SQExtOpcode::Conn(ExtOpcodeConn::GetConnStats));
        let err = match request_reply::<_, Result<ConnStats, SQExtError>>(&sq_conn, &req).await {
            Ok(_) => panic!("expected JlsAuthFailed"),
            Err(err) => err,
        };
        assert!(matches!(
            err,
            SError::QuicError(QuicErrorRepr::JlsAuthFailed)
        ));
        assert_eq!(
            open_bi_calls.load(Ordering::SeqCst),
            1,
            "JLS auth failure must not open a second replay stream"
        );

        let mut outcome: EarlyDataOutcome =
            Box::pin(std::future::ready(Err(QuicErrorRepr::JlsAuthFailed)));
        let mut req_fut = Box::pin(async {
            Err::<(), SError>(SError::Io(std::io::Error::other("stream reset")))
        });
        let err = early_data_rejected(&mut outcome, &mut req_fut)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SError::QuicError(QuicErrorRepr::JlsAuthFailed)
        ));
    }

    #[tokio::test]
    async fn print_stats_caches_peer_unsupported_error() {
        let open_bi_calls = Arc::new(AtomicUsize::new(0));
        let mock = MockOutboundConn {
            open_bi_calls: open_bi_calls.clone(),
            early_outcome: Arc::new(|| None),
        };
        let sq_conn = SQConn::new(mock, SetOnce::new_with(Some(Ok("user".into()))));

        assert!(print_stats(&sq_conn).await.is_err());
        assert_eq!(open_bi_calls.load(Ordering::SeqCst), 1);

        // Subsequent calls must short-circuit without opening more stats streams.
        assert!(print_stats(&sq_conn).await.is_ok());
        assert!(print_stats(&sq_conn).await.is_ok());
        assert_eq!(open_bi_calls.load(Ordering::SeqCst), 1);
    }

    #[derive(Clone)]
    struct ReplyMockConn {
        reply_bytes: Bytes,
        early_outcome: Arc<tokio::sync::Mutex<Option<EarlyDataOutcome>>>,
    }

    #[async_trait]
    impl QuicConnection for ReplyMockConn {
        type SendStream = tokio::io::DuplexStream;
        type RecvStream = tokio::io::DuplexStream;

        async fn open_bi(
            &self,
        ) -> Result<(Self::SendStream, Self::RecvStream, u64), QuicErrorRepr> {
            let (send, mut peer_recv) = tokio::io::duplex(256);
            let (mut peer_send, recv) = tokio::io::duplex(256);
            let reply = self.reply_bytes.clone();
            tokio::spawn(async move {
                let mut sink = [0u8; 64];
                let _ = peer_recv.read(&mut sink).await;
                let _ = peer_send.write_all(&reply).await;
                let _ = peer_send.shutdown().await;
            });
            Ok((send, recv, 0))
        }

        async fn accept_bi(
            &self,
        ) -> Result<(Self::SendStream, Self::RecvStream, u64), QuicErrorRepr> {
            std::future::pending().await
        }
        async fn open_uni(&self) -> Result<(Self::SendStream, u64), QuicErrorRepr> {
            std::future::pending().await
        }
        async fn accept_uni(&self) -> Result<(Self::RecvStream, u64), QuicErrorRepr> {
            std::future::pending().await
        }
        async fn read_datagram(&self) -> Result<Bytes, QuicErrorRepr> {
            std::future::pending().await
        }
        async fn send_datagram(&self, _bytes: Bytes) -> Result<(), QuicErrorRepr> {
            Ok(())
        }
        fn close(&self, _error_code: u64, _reason: &[u8]) {}
        fn close_reason(&self) -> Option<QuicErrorRepr> {
            None
        }
        fn remote_address(&self) -> SocketAddr {
            "127.0.0.1:443".parse().unwrap()
        }
        fn peer_id(&self) -> u64 {
            0
        }
        fn early_data_outcome(&self, _stream: &Self::SendStream) -> Option<EarlyDataOutcome> {
            self.early_outcome
                .try_lock()
                .ok()
                .and_then(|mut g| g.take())
        }
    }

    #[tokio::test]
    async fn request_reply_enforces_jls_verdict_before_returning_early_reply() {
        let mut wire = Vec::new();
        let reply: Result<ConnStats, SQExtError> = Ok(ConnStats {
            lost_packets: 0,
            sent_packets: 1,
            rtt: 1.0,
            current_mtu: 1300,
        });
        reply.encode(&mut wire).await.unwrap();

        let (tx, rx) = tokio::sync::oneshot::channel::<Result<bool, QuicErrorRepr>>();
        let outcome: EarlyDataOutcome =
            Box::pin(async move { rx.await.unwrap_or(Err(QuicErrorRepr::JlsAuthFailed)) });
        let mock = ReplyMockConn {
            reply_bytes: Bytes::from(wire),
            early_outcome: Arc::new(tokio::sync::Mutex::new(Some(outcome))),
        };
        let sq_conn = SQConn::new(mock, SetOnce::new_with(Some(Ok("user".into()))));
        let req = SQReq::SQExtension(SQExtOpcode::Conn(ExtOpcodeConn::GetConnStats));

        let mut fut = Box::pin(request_reply::<_, Result<ConnStats, SQExtError>>(
            &sq_conn, &req,
        ));
        // Even though the peer sends a complete reply immediately, request_reply MUST NOT
        // return Ok(reply) while the 0-RTT JLS verdict is still pending.
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut fut)
                .await
                .is_err(),
            "request_reply published a 0-RTT reply before the JLS verdict arrived"
        );

        let _ = tx.send(Err(QuicErrorRepr::JlsAuthFailed));
        let err = match fut.await {
            Ok(_) => panic!("request_reply returned Ok despite JlsAuthFailed"),
            Err(err) => err,
        };
        assert!(matches!(
            err,
            SError::QuicError(QuicErrorRepr::JlsAuthFailed)
        ));
    }

    #[tokio::test]
    async fn early_data_rejected_blocks_early_success_and_aborts_open_stream_on_jls_failure() {
        // 1. Request completes Ok before outcome resolves -> must wait and fail on JlsAuthFailed.
        let (tx, rx) = tokio::sync::oneshot::channel::<Result<bool, QuicErrorRepr>>();
        let mut outcome: EarlyDataOutcome = Box::pin(async move { rx.await.unwrap() });
        let mut fast_ok = Box::pin(async { Ok::<u32, SError>(42) });
        let handle =
            tokio::spawn(async move { early_data_rejected(&mut outcome, &mut fast_ok).await });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            !handle.is_finished(),
            "must not return Ok before JLS verdict"
        );
        tx.send(Err(QuicErrorRepr::JlsAuthFailed)).unwrap();
        let err = handle.await.unwrap().unwrap_err();
        assert!(matches!(
            err,
            SError::QuicError(QuicErrorRepr::JlsAuthFailed)
        ));

        // 2. Open stream still pending when outcome fails -> aborts immediately without 1-RTT transition.
        let (tx2, rx2) = tokio::sync::oneshot::channel::<Result<bool, QuicErrorRepr>>();
        let mut outcome2: EarlyDataOutcome = Box::pin(async move { rx2.await.unwrap() });
        let mut stalled = Box::pin(std::future::pending::<Result<u32, SError>>());
        let handle2 =
            tokio::spawn(async move { early_data_rejected(&mut outcome2, &mut stalled).await });
        tx2.send(Err(QuicErrorRepr::JlsAuthFailed)).unwrap();
        let err2 = tokio::time::timeout(Duration::from_secs(1), handle2)
            .await
            .expect("open stream must abort promptly on JLS failure")
            .unwrap()
            .unwrap_err();
        assert!(matches!(
            err2,
            SError::QuicError(QuicErrorRepr::JlsAuthFailed)
        ));
    }
}
