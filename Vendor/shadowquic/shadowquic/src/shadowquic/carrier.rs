//! Elarni: the client's connection to the server, with a watch for silence
//! ([`crate::quic::doubt`]) and a count of its requests, so that another connection can take
//! over while this one carries the requests it has to their end.

use std::{
    future::poll_fn,
    io,
    net::SocketAddr,
    pin::{Pin, pin},
    sync::{Arc, Mutex, MutexGuard},
    task::{Context, Poll},
    time::Duration,
};

use async_trait::async_trait;
use bytes::Bytes;
use quinn::{ConnectionError, VarInt};
use tokio::io::AsyncWrite;

use super::{Connection, quinn_wrapper::var_int};
use crate::{
    msgs::squic::ConnStats,
    quic::{
        EarlyDataOutcome, QuicConnection, QuicErrorRepr,
        doubt::{Carrier, Doubt},
    },
};

/// How long a replaced connection stays after its last request, for what that sent last.
const LINGER: Duration = Duration::from_secs(3);

/// The questions of a [`Doubt`] to a Quinn connection.
struct Watched {
    conn: Connection,
    receive_window: VarInt,
}

impl Carrier for Watched {
    /// Counts frames, which only a decrypted packet has. A restarted server answers with resets it
    /// cannot sign, and those count as datagrams.
    fn received(&self) -> u64 {
        let frames = self.conn.stats().frame_rx;
        frames.acks + frames.stream + frames.datagram + frames.crypto + frames.ping
    }

    /// Quinn has no call for a PING. Growing the receive window sends a MAX_DATA frame, which the
    /// server acknowledges like one; shrinking it first leaves the window as it was.
    fn probe(&self) {
        let less = var_int(self.receive_window.into_inner().saturating_sub(1));
        self.conn.set_receive_window(less);
        self.conn.set_receive_window(self.receive_window);
    }

    fn rtt(&self) -> Duration {
        self.conn.rtt()
    }

    fn is_closed(&self) -> bool {
        self.conn.close_reason().is_some()
    }
}

#[derive(Default)]
struct Requests {
    open: usize,
    replaced: bool,
}

struct Inner {
    conn: Connection,
    doubt: Doubt<Watched>,
    requests: Mutex<Requests>,
}

impl Inner {
    fn requests(&self) -> MutexGuard<'_, Requests> {
        self.requests.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[derive(Clone)]
pub struct ClientConnection(Arc<Inner>);

impl ClientConnection {
    /// `receive_window` is the one `conn` was made with.
    pub(super) fn new(conn: Connection, receive_window: VarInt) -> Self {
        let watched = Watched {
            conn: conn.clone(),
            receive_window,
        };
        Self(Arc::new(Inner {
            conn,
            doubt: Doubt::new(watched),
            requests: Default::default(),
        }))
    }

    /// Resolves once the server has proven itself.
    pub(super) async fn authenticated(&self) -> Result<(), QuicErrorRepr> {
        Ok(self.0.conn.authenticated().await?)
    }

    pub(super) fn is_frozen(&self) -> bool {
        self.0.doubt.is_frozen()
    }

    /// Returns when the connection is not frozen, or closed.
    pub(super) async fn heard(&self) {
        self.0.doubt.heard().await
    }

    pub(super) fn timed_out(&self) -> bool {
        matches!(self.0.conn.close_reason(), Some(ConnectionError::TimedOut))
    }

    /// Counts a request on the connection until the result is dropped.
    pub(super) fn request(&self) -> Request {
        self.0.requests().open += 1;
        Request(self.clone())
    }

    /// New requests have another connection: this one closes after its last request.
    pub(super) fn replaced(&self) {
        let mut requests = self.0.requests();
        requests.replaced = true;
        if requests.open == 0 {
            self.close_unused();
        }
    }

    fn close_unused(&self) {
        let conn = self.clone();
        // None while the client stops, which ends the connection too.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                tokio::time::sleep(LINGER).await;
                if conn.0.requests().open == 0 {
                    QuicConnection::close(&conn, 0, b"");
                }
            });
        }
    }
}

pub(super) struct Request(ClientConnection);

impl Drop for Request {
    fn drop(&mut self) {
        let mut requests = self.0.0.requests();
        requests.open -= 1;
        if requests.open == 0 && requests.replaced {
            self.0.close_unused();
        }
    }
}

/// A send stream that tells the watch of its connection what it sends.
pub struct SendStream {
    inner: quinn::SendStream,
    doubt: Doubt<Watched>,
    /// The latest write waits for the server's leave to send.
    waits: bool,
}

impl AsyncWrite for SendStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = AsyncWrite::poll_write(Pin::new(&mut self.inner), cx, buf);
        let waited = std::mem::replace(&mut self.waits, written.is_pending());
        if matches!(written, Poll::Ready(Ok(length)) if length > 0) || self.waits && !waited {
            self.doubt.sent();
        }
        written
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.inner), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.inner), cx)
    }
}

#[async_trait]
impl QuicConnection for ClientConnection {
    type SendStream = SendStream;
    type RecvStream = quinn::RecvStream;

    async fn open_bi(&self) -> Result<(Self::SendStream, Self::RecvStream, u64), QuicErrorRepr> {
        let (send, recv, id) = self.opened(QuicConnection::open_bi(&self.0.conn)).await?;
        Ok((self.watch(send), recv, id))
    }

    async fn accept_bi(&self) -> Result<(Self::SendStream, Self::RecvStream, u64), QuicErrorRepr> {
        let (send, recv, id) = QuicConnection::accept_bi(&self.0.conn).await?;
        Ok((self.watch(send), recv, id))
    }

    async fn open_uni(&self) -> Result<(Self::SendStream, u64), QuicErrorRepr> {
        let (send, id) = self.opened(QuicConnection::open_uni(&self.0.conn)).await?;
        Ok((self.watch(send), id))
    }

    async fn accept_uni(&self) -> Result<(Self::RecvStream, u64), QuicErrorRepr> {
        QuicConnection::accept_uni(&self.0.conn).await
    }

    async fn read_datagram(&self) -> Result<Bytes, QuicErrorRepr> {
        QuicConnection::read_datagram(&self.0.conn).await
    }

    async fn send_datagram(&self, bytes: Bytes) -> Result<(), QuicErrorRepr> {
        QuicConnection::send_datagram(&self.0.conn, bytes).await?;
        self.0.doubt.sent();
        Ok(())
    }

    fn close(&self, error_code: u64, reason: &[u8]) {
        QuicConnection::close(&self.0.conn, error_code, reason)
    }

    fn close_reason(&self) -> Option<QuicErrorRepr> {
        QuicConnection::close_reason(&self.0.conn)
    }

    fn remote_address(&self) -> SocketAddr {
        QuicConnection::remote_address(&self.0.conn)
    }

    fn peer_id(&self) -> u64 {
        QuicConnection::peer_id(&self.0.conn)
    }

    fn get_conn_stats(&self) -> Option<ConnStats> {
        self.0.conn.get_conn_stats()
    }

    fn early_data_outcome(&self, stream: &Self::SendStream) -> Option<EarlyDataOutcome> {
        self.0.conn.early_data_outcome(&stream.inner)
    }
}

impl ClientConnection {
    fn watch(&self, inner: quinn::SendStream) -> SendStream {
        SendStream {
            inner,
            doubt: self.0.doubt.clone(),
            waits: false,
        }
    }

    /// Opens a stream. One that has to wait until the server allows another tells the watch.
    async fn opened<T>(&self, open: impl Future<Output = T>) -> T {
        let mut open = pin!(open);
        match poll_fn(|cx| Poll::Ready(open.as_mut().poll(cx))).await {
            Poll::Ready(opened) => opened,
            Poll::Pending => {
                self.0.doubt.sent();
                open.await
            }
        }
    }
}
