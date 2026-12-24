use std::{
    future::{Future, poll_fn},
    io,
    pin::Pin,
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// How long a stream that takes no more may be silent before the copy ends.
const REFUSED_IDLE: Duration = Duration::from_secs(1);

/// Copy until both directions finish, or a half-closed stream becomes idle.
/// The caller must drop both streams on return, including on timeout.
///
/// A server that refuses an upload answers and closes without reading the rest. So a stream that takes no more is
/// still read, to its end or until it is silent for `REFUSED_IDLE`, and what the other one sends is dropped: a
/// socket closed with unread bytes is reset, and its peer can lose the end of the answer. The result is the error
/// of that first write.
#[hotpath::measure]
pub(crate) async fn copy_bidirectional<A, B>(
    a: &mut A,
    b: &mut B,
    a_buffer: usize,
    b_buffer: usize,
    half_close_timeout: u64,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let eof = AtomicBool::new(false);
    let activity = AtomicBool::new(false);
    let refused = OnceLock::new();
    let mut a = Tracked {
        inner: a,
        eof: &eof,
        activity: &activity,
        refused: &refused,
        stopped: false,
        dropped: false,
    };
    let mut b = Tracked {
        inner: b,
        eof: &eof,
        activity: &activity,
        refused: &refused,
        stopped: false,
        dropped: false,
    };
    let copy = tokio::io::copy_bidirectional_with_sizes(&mut a, &mut b, a_buffer, b_buffer);
    tokio::pin!(copy);
    let duration = Duration::from_millis(half_close_timeout);
    let timer = tokio::time::sleep(duration);
    tokio::pin!(timer);
    let mut started = false;
    let mut refusing = false;
    poll_fn(|cx| {
        let result = copy.as_mut().poll(cx);
        let active = activity.swap(false, Relaxed);
        if let Some((kind, message)) = refused.get() {
            if !refusing || active {
                timer
                    .as_mut()
                    .reset(tokio::time::Instant::now() + REFUSED_IDLE);
                refusing = true;
            }
            if result.is_ready() || timer.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(io::Error::new(*kind, message.clone())));
            }
            return Poll::Pending;
        }
        if result.is_ready() {
            return result;
        }
        if half_close_timeout != 0 && eof.load(Relaxed) {
            if !started || active {
                timer.as_mut().reset(tokio::time::Instant::now() + duration);
                started = true;
            }
            if timer.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "half-closed stream inactivity timeout",
                )));
            }
        }
        Poll::Pending
    })
    .await
}

// Atomics keep the copy future Send without locking on every read/write.
struct Tracked<'a, T: ?Sized> {
    inner: &'a mut T,
    eof: &'a AtomicBool,
    activity: &'a AtomicBool,
    /// How the first write failed, on either stream.
    refused: &'a OnceLock<(io::ErrorKind, String)>,
    /// This stream takes no more.
    stopped: bool,
    /// Bytes for it were dropped in this poll.
    dropped: bool,
}

impl<T: AsyncRead + Unpin + ?Sized> AsyncRead for Tracked<'_, T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let remaining = buf.remaining();
        let result = Pin::new(&mut *self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &result {
            if buf.filled().len() > before {
                // Only what comes from the stream that takes no more is activity then, not the bytes for it.
                if self.stopped || self.refused.get().is_none() {
                    self.activity.store(true, Relaxed);
                }
            } else if remaining > 0 {
                self.eof.store(true, Relaxed);
            }
        }
        result
    }
}

impl<T: AsyncWrite + Unpin + ?Sized> AsyncWrite for Tracked<'_, T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.stopped {
            // One buffer in each poll. An app that uploads without a pause would use up the task's budget here, and
            // leave none to read the answer or to see the timer.
            self.dropped = !self.dropped;
            if self.dropped {
                return Poll::Ready(Ok(buf.len()));
            }
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let result = Pin::new(&mut *self.inner).poll_write(cx, buf);
        match &result {
            Poll::Ready(Ok(n)) if *n > 0 => self.activity.store(true, Relaxed),
            Poll::Ready(Err(error)) if error.kind() != io::ErrorKind::Interrupted => {
                // With the other stream refused, too, nothing is left to copy.
                if self.refused.set((error.kind(), error.to_string())).is_ok() {
                    self.stopped = true;
                    return Poll::Ready(Ok(buf.len()));
                }
            }
            _ => {}
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.stopped {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.stopped {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

    fn relay(
        timeout: u64,
    ) -> (
        DuplexStream,
        DuplexStream,
        tokio::task::JoinHandle<io::Result<(u64, u64)>>,
    ) {
        let (client, mut a) = duplex(64);
        let (mut b, server) = duplex(64);
        let task =
            tokio::spawn(async move { copy_bidirectional(&mut a, &mut b, 16, 16, timeout).await });
        (client, server, task)
    }

    async fn advance(ms: u64) {
        tokio::time::advance(Duration::from_millis(ms)).await;
        tokio::task::yield_now().await;
    }

    #[tokio::test(start_paused = true)]
    async fn half_close_times_out_in_either_direction() {
        for reverse in [false, true] {
            let (mut client, mut server, task) = relay(100);
            if reverse {
                std::mem::swap(&mut client, &mut server);
            }
            client.shutdown().await.unwrap();
            assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
            advance(99).await;
            assert!(!task.is_finished());
            advance(1).await;
            assert_eq!(
                task.await.unwrap().unwrap_err().kind(),
                io::ErrorKind::TimedOut
            );
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            assert!(server.write_all(b"closed").await.is_err());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn open_idle_stream_does_not_time_out() {
        let (mut client, mut server, task) = relay(100);
        tokio::task::yield_now().await;
        advance(1000).await;
        assert!(!task.is_finished());
        client.write_all(b"hello").await.unwrap();
        let mut buf = [0; 5];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        client.shutdown().await.unwrap();
        server.shutdown().await.unwrap();
        assert_eq!(task.await.unwrap().unwrap(), (5, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn response_activity_resets_timeout_and_preserves_counts() {
        for reverse in [false, true] {
            let (mut client, mut server, task) = relay(100);
            if reverse {
                std::mem::swap(&mut client, &mut server);
            }
            client.write_all(b"request").await.unwrap();
            client.shutdown().await.unwrap();
            let mut request = Vec::new();
            server.read_to_end(&mut request).await.unwrap();
            assert_eq!(request, b"request");
            for _ in 0..4 {
                advance(75).await;
                server.write_all(b"reply").await.unwrap();
                let mut buf = [0; 5];
                client.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"reply");
                assert!(!task.is_finished());
            }
            server.shutdown().await.unwrap();
            let expected = if reverse { (20, 7) } else { (7, 20) };
            assert_eq!(task.await.unwrap().unwrap(), expected);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn timeout_restarts_after_response_activity_stops() {
        let (mut client, mut server, task) = relay(100);
        client.shutdown().await.unwrap();
        assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
        advance(75).await;
        server.write_all(b"x").await.unwrap();
        client.read_exact(&mut [0]).await.unwrap();
        advance(99).await;
        assert!(!task.is_finished());
        advance(1).await;
        assert_eq!(
            task.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[tokio::test(start_paused = true)]
    async fn eof_starts_timeout_even_when_shutdown_is_pending() {
        struct PendingShutdown(DuplexStream);
        impl AsyncRead for PendingShutdown {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.0).poll_read(cx, buf)
            }
        }
        impl AsyncWrite for PendingShutdown {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Pin::new(&mut self.0).poll_write(cx, buf)
            }
            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.0).poll_flush(cx)
            }
            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }
        let (mut client, mut a) = duplex(64);
        let (b, _server) = duplex(64);
        let mut b = PendingShutdown(b);
        client.shutdown().await.unwrap();
        let task =
            tokio::spawn(async move { copy_bidirectional(&mut a, &mut b, 16, 16, 100).await });
        tokio::task::yield_now().await;
        advance(100).await;
        assert_eq!(
            task.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[tokio::test(start_paused = true)]
    async fn zero_disables_half_close_timeout() {
        let (mut client, mut server, task) = relay(0);
        client.shutdown().await.unwrap();
        assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
        advance(1_000_000).await;
        assert!(!task.is_finished());
        server.shutdown().await.unwrap();
        assert_eq!(task.await.unwrap().unwrap(), (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn half_close_times_out_with_backpressured_response() {
        let (mut client, mut server, task) = relay(100);
        client.shutdown().await.unwrap();
        assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
        let writer = tokio::spawn(async move { server.write_all(&[1; 1024]).await });
        tokio::task::yield_now().await;
        advance(100).await;
        assert_eq!(
            task.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert!(writer.await.unwrap().is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn an_interrupted_write_is_made_again() {
        /// Interrupts its first write.
        struct Interrupts(DuplexStream, bool);
        impl AsyncRead for Interrupts {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.0).poll_read(cx, buf)
            }
        }
        impl AsyncWrite for Interrupts {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                if !std::mem::replace(&mut self.1, true) {
                    return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
                }
                Pin::new(&mut self.0).poll_write(cx, buf)
            }
            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.0).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.0).poll_shutdown(cx)
            }
        }
        let (mut client, a) = duplex(64);
        let (b, mut server) = duplex(64);
        let task = tokio::spawn(async move {
            let (mut a, mut b) = (Interrupts(a, false), Interrupts(b, false));
            copy_bidirectional(&mut a, &mut b, 16, 16, 100).await
        });
        client.write_all(b"request").await.unwrap();
        server.write_all(b"the reply").await.unwrap();
        client.shutdown().await.unwrap();
        server.shutdown().await.unwrap();
        let (mut request, mut reply) = (Vec::new(), Vec::new());
        server.read_to_end(&mut request).await.unwrap();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(
            (&request[..], &reply[..]),
            (&b"request"[..], &b"the reply"[..])
        );
        assert_eq!(task.await.unwrap().unwrap(), (7, 9));
    }

    /// A stream that refuses to be written, like one whose server answered and closed.
    struct Refuses(DuplexStream);
    impl AsyncRead for Refuses {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }
    impl AsyncWrite for Refuses {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::ErrorKind::NotConnected.into()))
        }
    }

    /// The app, the server that refuses its upload, and the copy, in either order and with or without a half-close
    /// timeout. The app uploads until it is stopped.
    fn refused(
        reverse: bool,
        timeout: u64,
    ) -> (
        tokio::io::ReadHalf<DuplexStream>,
        tokio::task::JoinHandle<()>,
        DuplexStream,
        tokio::task::JoinHandle<io::Result<(u64, u64)>>,
    ) {
        let (app, mut a) = duplex(64);
        let (b, server) = duplex(64);
        let mut b = Refuses(b);
        let task = tokio::spawn(async move {
            if reverse {
                copy_bidirectional(&mut b, &mut a, 16, 16, timeout).await
            } else {
                copy_bidirectional(&mut a, &mut b, 16, 16, timeout).await
            }
        });
        let (reads, mut writes) = tokio::io::split(app);
        let upload = tokio::spawn(async move {
            while writes.write_all(&[1; 16]).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        (reads, upload, server, task)
    }

    #[tokio::test(start_paused = true)]
    async fn the_answer_to_a_refused_upload_is_read_to_its_end() {
        for (reverse, timeout) in [(false, 0), (true, 0), (false, 100), (true, 100)] {
            let (mut app, upload, mut server, task) = refused(reverse, timeout);
            for _ in 0..3 {
                advance(900).await;
                server.write_all(b"part").await.unwrap();
                let mut part = [0; 4];
                app.read_exact(&mut part).await.unwrap();
                assert_eq!(&part, b"part");
            }
            server.shutdown().await.unwrap();
            assert_eq!(app.read(&mut [0]).await.unwrap(), 0);
            assert!(
                !task.is_finished(),
                "a reset now could reach the app before the answer"
            );
            upload.abort();
            let _ = upload.await;
            drop(app);
            let ended = tokio::time::Instant::now();
            assert_eq!(
                task.await.unwrap().unwrap_err().kind(),
                io::ErrorKind::BrokenPipe
            );
            assert_eq!(ended.elapsed(), Duration::ZERO);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_upload_does_not_keep_a_silent_server() {
        for (reverse, timeout) in [(false, 0), (true, 0), (false, 100), (true, 100)] {
            let (_app, _upload, _server, task) = refused(reverse, timeout);
            let began = tokio::time::Instant::now();
            assert_eq!(
                task.await.unwrap().unwrap_err().kind(),
                io::ErrorKind::BrokenPipe
            );
            assert_eq!(began.elapsed(), REFUSED_IDLE);
        }
    }

    /// An upload without a pause leaves the task no budget for the timer.
    #[tokio::test(start_paused = true)]
    async fn an_upload_without_a_pause_does_not_keep_a_silent_server() {
        for reverse in [false, true] {
            let (b, _server) = duplex(64);
            let mut b = Refuses(b);
            let mut app = tokio::io::join(tokio::io::repeat(1), tokio::io::sink());
            let task = tokio::spawn(async move {
                if reverse {
                    copy_bidirectional(&mut b, &mut app, 16, 16, 0).await
                } else {
                    copy_bidirectional(&mut app, &mut b, 16, 16, 0).await
                }
            });
            tokio::task::yield_now().await;
            advance(999).await;
            // The clock's own work waits for its turn behind a task that is always ready.
            for _ in 0..1000 {
                tokio::task::yield_now().await;
            }
            assert!(!task.is_finished());
            advance(1).await;
            for _ in 0..1000 {
                tokio::task::yield_now().await;
            }
            assert!(task.is_finished(), "the upload keeps the copy");
            assert_eq!(
                task.await.unwrap().unwrap_err().kind(),
                io::ErrorKind::BrokenPipe
            );
        }
    }

    /// Nor does it keep the answer that waits: the other direction has its turn in every poll.
    #[tokio::test(start_paused = true)]
    async fn an_upload_without_a_pause_leaves_the_answer_its_turn() {
        for reverse in [false, true] {
            let (mut app, a) = duplex(64);
            let (b, mut server) = duplex(64);
            let mut a = tokio::io::join(tokio::io::repeat(1), a);
            let mut b = Refuses(b);
            server.write_all(&[2; 48]).await.unwrap();
            server.shutdown().await.unwrap();
            let task = tokio::spawn(async move {
                if reverse {
                    copy_bidirectional(&mut b, &mut a, 16, 16, 0).await
                } else {
                    copy_bidirectional(&mut a, &mut b, 16, 16, 0).await
                }
            });
            for _ in 0..1000 {
                tokio::task::yield_now().await;
            }
            assert!(!task.is_finished());
            advance(1000).await;
            for _ in 0..1000 {
                tokio::task::yield_now().await;
            }
            assert!(task.is_finished(), "the upload keeps the copy");
            assert_eq!(
                task.await.unwrap().unwrap_err().kind(),
                io::ErrorKind::BrokenPipe
            );
            let mut answer = Vec::new();
            app.read_to_end(&mut answer).await.unwrap();
            assert_eq!(answer, [2; 48]);
        }
    }
}
