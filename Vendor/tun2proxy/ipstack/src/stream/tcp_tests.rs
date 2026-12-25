// Elarni: the TCP behaviour a TUN client needs from this stack, driven with raw packets.
use crate::{
    IpStack, IpStackConfig, IpStackStream, IpStackTcpStream, TcpConfig,
    packet::{NetworkPacket, TransportHeader},
};
use etherparse::{PacketBuilder, SlicedPacket, TcpOptionElement, TransportSlice};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

struct Device {
    input: UnboundedReceiver<Vec<u8>>,
    output: UnboundedSender<Vec<u8>>,
}

impl AsyncRead for Device {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        match self.input.poll_recv(cx) {
            Poll::Ready(Some(packet)) => {
                buf.put_slice(&packet);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for Device {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        let _ = self.output.send(buf.to_vec());
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

const CLIENT: [u8; 4] = [10, 7, 0, 2];
const SERVER: [u8; 4] = [93, 184, 216, 34];
const ISN: u32 = 5000;
const MSS: usize = 1460;

#[derive(Clone, Copy, Default)]
struct Flags {
    syn: bool,
    fin: bool,
    rst: bool,
    psh: bool,
}

#[derive(Clone)]
struct Segment {
    seq: u32,
    ack: u32,
    window: u16,
    syn: bool,
    fin: bool,
    rst: bool,
    /// The ACK flag; `ack` is the number, set or not.
    acked: bool,
    len: usize,
    mss: Option<u16>,
    wscale: Option<u8>,
    payload: Vec<u8>,
}

impl std::fmt::Debug for Segment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (seq, ack, window, len) = (self.seq, self.ack, self.window, self.len);
        write!(
            f,
            "seq {seq} ack {ack} win {window} len {len}{}{}{}{}",
            if self.syn { " SYN" } else { "" },
            if self.fin { " FIN" } else { "" },
            if self.rst { " RST" } else { "" },
            if self.acked { "" } else { " no ACK" }
        )
    }
}

fn client_packet(seq: u32, ack: Option<u32>, flags: Flags, window: u16, options: &[TcpOptionElement], data: &[u8]) -> Vec<u8> {
    let mut builder = PacketBuilder::ipv4(CLIENT, SERVER, 64).tcp(41000, 443, seq, window);
    if !options.is_empty() {
        builder = builder.options(options).unwrap();
    }
    if flags.syn {
        builder = builder.syn();
    }
    if let Some(ack) = ack {
        builder = builder.ack(ack);
    }
    if flags.fin {
        builder = builder.fin();
    }
    if flags.rst {
        builder = builder.rst();
    }
    if flags.psh {
        builder = builder.psh();
    }
    let mut packet = Vec::new();
    builder.write(&mut packet, data).unwrap();
    packet
}

fn parse(packet: &[u8]) -> Option<Segment> {
    let sliced = SlicedPacket::from_ip(packet).ok()?;
    let Some(TransportSlice::Tcp(tcp)) = sliced.transport else {
        return None;
    };
    let mss = tcp.options_iterator().find_map(|option| match option {
        Ok(TcpOptionElement::MaximumSegmentSize(value)) => Some(value),
        _ => None,
    });
    let wscale = tcp.options_iterator().find_map(|option| match option {
        Ok(TcpOptionElement::WindowScale(shift)) => Some(shift),
        _ => None,
    });
    Some(Segment {
        seq: tcp.sequence_number(),
        ack: tcp.acknowledgment_number(),
        window: tcp.window_size(),
        syn: tcp.syn(),
        fin: tcp.fin(),
        rst: tcp.rst(),
        acked: tcp.ack(),
        len: tcp.payload().len(),
        mss,
        wscale,
        payload: tcp.payload().to_vec(),
    })
}

struct Peer {
    input: UnboundedSender<Vec<u8>>,
    output: UnboundedReceiver<Vec<u8>>,
    _stack: IpStack,
    /// The stack's first data sequence number.
    server_seq: u32,
    syn_ack: Segment,
}

impl Peer {
    fn send(&self, seq_offset: u32, ack: u32, flags: Flags, window: u16, data: &[u8]) {
        let packet = client_packet(ISN + 1 + seq_offset, Some(ack), flags, window, &[], data);
        self.input.send(packet).unwrap();
    }

    /// Every segment the stack sends until it is silent for `silence`, however long a busy machine takes for them, or
    /// for 5 s if it never is.
    async fn collect(&mut self, silence: Duration) -> Vec<(Duration, Segment)> {
        let start = Instant::now();
        let mut segments = Vec::new();
        while start.elapsed() < Duration::from_secs(5)
            && let Ok(Some(packet)) = tokio::time::timeout(silence, self.output.recv()).await
        {
            segments.extend(parse(&packet).map(|segment| (start.elapsed(), segment)));
        }
        segments
    }

    /// The bytes the stack sends to a client that never acknowledges: until it has sent `full`, however long a busy
    /// machine takes for that, and what it sends beyond. A retransmission adds nothing.
    async fn in_flight(&mut self, full: usize) -> usize {
        let (mut sent, mut bytes) = (std::collections::HashMap::new(), 0);
        let mut count = |s: &Segment| {
            let known = sent.entry(s.seq).or_insert(0);
            bytes += s.len.saturating_sub(*known);
            *known = s.len.max(*known);
            bytes >= full
        };
        self.collect_until(Duration::from_secs(5), &mut count).await;
        for (_, segment) in self.collect(Duration::from_millis(150)).await {
            count(&segment);
        }
        bytes
    }

    /// The segments the stack sends until one satisfies `done`, for at most `wait`.
    async fn collect_until(&mut self, wait: Duration, mut done: impl FnMut(&Segment) -> bool) -> Vec<(Duration, Segment)> {
        let start = Instant::now();
        let mut segments = Vec::new();
        while let Some(left) = wait.checked_sub(start.elapsed()) {
            match tokio::time::timeout(left, self.output.recv()).await {
                Ok(Some(packet)) => {
                    if let Some(segment) = parse(&packet) {
                        let finished = done(&segment);
                        segments.push((start.elapsed(), segment));
                        if finished {
                            break;
                        }
                    }
                }
                _ => break,
            }
        }
        segments
    }

    /// Waits for the stack's FIN and returns its sequence number.
    async fn fin(&mut self) -> u32 {
        let segments = self.collect_until(Duration::from_secs(2), |s| s.fin).await;
        segments
            .iter()
            .find(|(_, s)| s.fin)
            .unwrap_or_else(|| panic!("no FIN: {segments:?}"))
            .1
            .seq
    }
}

async fn connect(window: u16, options: &[TcpOptionElement]) -> (Peer, IpStackTcpStream) {
    connect_with(TcpConfig::default(), window, options).await
}

async fn connect_with(tcp: TcpConfig, window: u16, options: &[TcpOptionElement]) -> (Peer, IpStackTcpStream) {
    let (input, device_input) = unbounded_channel();
    let (device_output, mut output) = unbounded_channel();
    let mut config = IpStackConfig::default();
    config.mtu(1500).unwrap().with_tcp_config(tcp);
    let mut stack = IpStack::new(
        config,
        Device {
            input: device_input,
            output: device_output,
        },
    );
    input
        .send(client_packet(
            ISN,
            None,
            Flags {
                syn: true,
                ..Flags::default()
            },
            window,
            options,
            &[],
        ))
        .unwrap();
    let IpStackStream::Tcp(stream) = stack.accept().await.unwrap() else {
        panic!("not TCP")
    };
    let syn_ack = parse(&output.recv().await.unwrap()).unwrap();
    assert!(syn_ack.syn);
    let server_seq = syn_ack.seq.wrapping_add(1);
    input
        .send(client_packet(ISN + 1, Some(server_seq), Flags::default(), window, &[], &[]))
        .unwrap();
    (
        Peer {
            input,
            output,
            _stack: stack,
            server_seq,
            syn_ack,
        },
        stream,
    )
}

// A 16 KiB send limit capped one download at 16 KiB per TUN round trip.
#[tokio::test(flavor = "multi_thread")]
async fn a_full_client_window_is_filled_past_sixteen_kib() {
    let (mut peer, mut stream) = connect(65535, &[]).await;
    assert_eq!(peer.syn_ack.mss, Some(MSS as u16), "SYN-ACK must carry the MSS");
    tokio::spawn(async move {
        let chunk = vec![1u8; 8192];
        while stream.write_all(&chunk).await.is_ok() {}
    });
    let sent = peer.in_flight(60 * 1024).await;
    assert!(sent >= 60 * 1024, "only {sent} bytes in flight against a 64 KiB window");
    assert!(sent <= 65535, "{sent} bytes overran a 64 KiB window");
}

#[tokio::test(flavor = "multi_thread")]
async fn segments_respect_the_client_mss() {
    let (mut peer, mut stream) = connect(65535, &[TcpOptionElement::MaximumSegmentSize(536)]).await;
    stream.write_all(&[2u8; 4000]).await.unwrap();
    let end = peer.server_seq.wrapping_add(4000);
    let segments = peer
        .collect_until(Duration::from_secs(1), |s| s.seq.wrapping_add(s.len as u32) == end)
        .await;
    assert!(!segments.is_empty() && segments.iter().all(|(_, s)| s.len <= 536), "{segments:?}");
}

// Retransmission only ran when a packet arrived, so a lost last segment hung the transfer.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_last_segment_is_retransmitted_without_client_traffic() {
    let (mut peer, mut stream) = connect(65535, &[]).await;
    stream.write_all(&[2u8; 4000]).await.unwrap();
    let end = peer.server_seq.wrapping_add(4000);
    let sent = peer
        .collect_until(Duration::from_secs(1), |s| s.seq.wrapping_add(s.len as u32) == end)
        .await;
    let last = sent.last().unwrap().1.seq;
    peer.send(0, last, Flags::default(), 65535, &[]); // all but the last segment arrived
    let resent = peer
        .collect_until(Duration::from_millis(2500), |s| s.seq == last && s.len > 0)
        .await;
    assert!(
        resent.iter().any(|(_, s)| s.seq == last && s.len > 0),
        "no retransmission of {last}: {resent:?}"
    );
}

// The retransmission timer was not armed by a write made while nothing was in flight and the client was silent.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_segment_written_to_a_silent_client_is_resent() {
    let (mut peer, mut stream) = connect(65535, &[]).await;
    tokio::time::sleep(Duration::from_millis(200)).await; // the handshake is over, nothing is in flight
    stream.write_all(&[2u8; 500]).await.unwrap();
    let mut seen = 0;
    let sent = peer
        .collect_until(Duration::from_secs(5), |s| {
            seen += usize::from(s.len == 500);
            seen == 2
        })
        .await;
    assert_eq!(seen, 2, "{sent:?}");
}

// The client reads again after a stall in which every segment was resent to the limit. The segment it has not
// acknowledged yet still has its last timeout to run.
#[tokio::test(flavor = "multi_thread")]
async fn an_ack_after_the_last_retransmission_does_not_reset_the_connection() {
    let mut tcp = TcpConfig::default();
    tcp.rto = Duration::from_millis(50); // the last timeout runs 50 ms * 2^5 = 1.6 s
    let transmissions = tcp.max_retransmit_count + 1;
    let (mut peer, mut stream) = connect_with(tcp, 65535, &[]).await;
    stream.write_all(&[2u8; 2 * MSS]).await.unwrap();
    let second = peer.server_seq.wrapping_add(MSS as u32);
    peer.collect_until(Duration::from_secs(1), |s| s.seq == second && s.len > 0).await;
    let mut seen = 1;
    let stalled = peer
        .collect_until(Duration::from_secs(5), |s| {
            seen += usize::from(s.seq == second && s.len > 0);
            seen == transmissions
        })
        .await;
    assert!(seen == transmissions && !stalled.iter().any(|(_, s)| s.rst), "setup: {stalled:?}");
    peer.send(0, second, Flags::default(), 65535, &[]); // the first segment arrived
    let after = peer.collect_until(Duration::from_millis(800), |s| s.rst).await;
    assert!(
        !after.iter().any(|(_, s)| s.rst),
        "the connection was reset right after an ACK, 1.6 s before its last timeout ends: {after:?}"
    );
}

// The stack ACKed every upload byte into an unbounded queue while the app did not read.
#[tokio::test(flavor = "multi_thread")]
async fn an_unread_upload_closes_the_window_and_reopens_it_on_read() {
    let (mut peer, mut stream) = connect(65535, &[]).await;
    let (mut next, mut acked, mut window) = (0usize, 0usize, peer.syn_ack.window as usize);
    let start = Instant::now();
    // A busy machine may take longer to fill the window.
    while start.elapsed() < Duration::from_millis(800) || window > 0 && start.elapsed() < Duration::from_secs(5) {
        while next < acked + window {
            let len = MSS.min(acked + window - next);
            peer.send(
                next as u32,
                peer.server_seq,
                Flags {
                    psh: true,
                    ..Flags::default()
                },
                65535,
                &[7u8; MSS][..len],
            );
            next += len;
        }
        for (_, segment) in peer.collect(Duration::from_millis(20)).await {
            acked = acked.max(segment.ack.wrapping_sub(ISN + 1) as usize);
            window = segment.window as usize;
        }
    }
    assert!(acked <= 256 * 1024, "ACKed {acked} unread bytes");
    assert_eq!(window, 0, "the window must close while nothing is read");
    let mut buffer = vec![0u8; acked];
    stream.read_exact(&mut buffer).await.unwrap();
    let update = peer.collect_until(Duration::from_secs(1), |s| s.window > 0).await;
    assert!(
        update.iter().any(|(_, s)| s.window > 0),
        "no window update after the read: {update:?}"
    );
}

/// The client takes the 1000 bytes its window allows and closes the window. Returns the sequence number after them.
async fn close_window(peer: &mut Peer) -> u32 {
    let end = peer.server_seq.wrapping_add(1000);
    let sent = peer
        .collect_until(Duration::from_secs(1), |s| s.seq.wrapping_add(s.len as u32) == end)
        .await;
    assert_eq!(sent.iter().map(|(_, s)| s.len).sum::<usize>(), 1000, "setup: {sent:?}");
    peer.send(0, end, Flags::default(), 0, &[]);
    end
}

// The update that opened a closed window again was lost, and nothing asked for the window (RFC 9293, 3.8.6.1).
#[tokio::test(flavor = "multi_thread")]
async fn a_closed_window_is_probed_while_data_waits() {
    let mut tcp = TcpConfig::default();
    tcp.rto = Duration::from_millis(50);
    let (mut peer, mut stream) = connect_with(tcp, 1000, &[]).await;
    tokio::spawn(async move { stream.write_all(&[2u8; 3000]).await.map(|_| stream) });
    let end = close_window(&mut peer).await;
    let is_probe = |s: &Segment| s.len == 0 && s.acked && !s.rst && s.seq == end.wrapping_sub(1);
    let mut count = 0;
    let mut probes = peer
        .collect_until(Duration::from_secs(5), |s| {
            count += usize::from(is_probe(s));
            count == 4
        })
        .await;
    assert_eq!(count, 4, "{probes:?}");
    probes.retain(|(_, s)| is_probe(s));
    assert!(probes[3].0 >= Duration::from_millis(650), "no backoff: {probes:?}"); // 50 + 100 + 200 + 400 ms

    peer.send(0, end, Flags::default(), 1000, &[]);
    let end = end.wrapping_add(1000);
    let rest = peer
        .collect_until(Duration::from_secs(1), |s| s.seq.wrapping_add(s.len as u32) == end)
        .await;
    assert!(
        rest.last().is_some_and(|(_, s)| s.len > 0),
        "no data after a window update: {rest:?}"
    );
    peer.send(0, end, Flags::default(), 0, &[]);
    let again = peer
        .collect_until(Duration::from_millis(600), |s| s.seq == end.wrapping_sub(1))
        .await;
    assert!(!again.is_empty(), "the open window did not reset the backoff");
}

#[tokio::test(flavor = "multi_thread")]
async fn window_probes_and_their_answers_do_not_extend_the_idle_timeout() {
    let mut tcp = TcpConfig::default();
    tcp.rto = Duration::from_millis(50);
    tcp.timeout = Duration::from_secs(1);
    let (mut peer, stream) = connect_with(tcp, 1000, &[]).await;
    // One task reads and writes, as tun2proxy's relay does: a wake for either half polls both.
    tokio::spawn(async move {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let mut buffer = [0u8; 16];
        tokio::select! {
            biased; // a poll of the write restarts the timeout, also when the timeout itself woke the task
            _ = reader.read(&mut buffer) => {}
            _ = writer.write_all(&[2u8; 2000]) => {}
        }
    });
    let end = close_window(&mut peer).await;
    let (start, mut probes) = (Instant::now(), 0);
    while start.elapsed() < Duration::from_secs(3) {
        let sent = peer.collect_until(Duration::from_secs(5), |_| true).await;
        let (_, segment) = sent.last().expect("neither a probe nor the reset");
        if segment.rst {
            break;
        }
        probes += 1;
        peer.send(0, end, Flags::default(), 0, &[]);
    }
    assert!(probes >= 2, "{probes} probes");
    // An answer to the probe after 750 ms would move the timeout to 1.75 s, and the next one further.
    assert!(start.elapsed() < Duration::from_millis(1600), "{:?}", start.elapsed());
}

// A client FIN never reached the app, so the proxy side never saw the request end.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_fin_ends_the_read_and_the_reply_still_flows() {
    let (mut peer, mut stream) = connect(65535, &[]).await;
    peer.send(
        0,
        peer.server_seq,
        Flags {
            psh: true,
            fin: true,
            ..Flags::default()
        },
        65535,
        b"request",
    );
    let mut request = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut request))
        .await
        .expect("read hung after FIN")
        .unwrap();
    assert_eq!(request, b"request");
    let early = peer.collect(Duration::from_millis(100)).await;
    assert!(
        early.iter().all(|(_, s)| !s.fin),
        "the stack closed before the app finished: {early:?}"
    );
    stream.write_all(b"reply").await.unwrap();
    let shutdown = tokio::spawn(async move {
        stream.shutdown().await.unwrap();
        stream
    });
    let ack = ISN + 1 + 7 + 1;
    let reply = peer.collect(Duration::from_millis(100)).await;
    assert!(
        reply.iter().all(|(_, s)| s.ack == ack && !s.fin),
        "FIN before the reply was acknowledged: {reply:?}"
    );
    let data: Vec<u8> = reply.iter().flat_map(|(_, s)| s.payload.clone()).collect();
    assert_eq!(data, b"reply");
    peer.send(8, peer.server_seq + 5, Flags::default(), 65535, &[]);
    let fin = peer.fin().await;
    assert_eq!(fin, peer.server_seq + 5);
    peer.send(8, fin.wrapping_add(1), Flags::default(), 65535, &[]);
    tokio::time::timeout(Duration::from_secs(2), shutdown)
        .await
        .expect("shutdown hung")
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_reset_ends_a_pending_read() {
    let (peer, mut stream) = connect(65535, &[]).await;
    let reader = tokio::spawn(async move {
        let mut buffer = [0u8; 16];
        stream.read(&mut buffer).await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    peer.send(
        0,
        peer.server_seq,
        Flags {
            rst: true,
            ..Flags::default()
        },
        0,
        &[],
    );
    let result = tokio::time::timeout(Duration::from_secs(1), reader)
        .await
        .expect("read hung after RST")
        .unwrap();
    assert!(matches!(result, Ok(0) | Err(_)), "{result:?}");
}

// Out-of-order data got no duplicate ACKs (no fast retransmit) and PSH segments were discarded.
#[tokio::test(flavor = "multi_thread")]
async fn out_of_order_segments_get_duplicate_acks_and_are_kept() {
    let (mut peer, mut stream) = connect(65535, &[]).await;
    let flags = Flags {
        psh: true,
        ..Flags::default()
    };
    for index in [0u32, 2, 3, 4, 5] {
        peer.send(index * 1000, peer.server_seq, flags, 65535, &[index as u8; 1000]);
    }
    let gap = ISN + 1 + 1000;
    let mut duplicates = 0;
    peer.collect_until(Duration::from_secs(1), |s| {
        duplicates += usize::from(s.ack == gap);
        duplicates == 4
    })
    .await;
    assert_eq!(duplicates, 4, "ACKs at the gap, want one per segment");
    peer.send(1000, peer.server_seq, flags, 65535, &[1u8; 1000]);
    let acks = peer.collect_until(Duration::from_secs(1), |s| s.ack == ISN + 1 + 6000).await;
    assert!(
        acks.iter().any(|(_, s)| s.ack == ISN + 1 + 6000),
        "the filled gap must ACK all data: {acks:?}"
    );
    let mut data = vec![0u8; 6000];
    stream.read_exact(&mut data).await.unwrap();
    for index in 0..6 {
        assert!(
            data[index * 1000..(index + 1) * 1000].iter().all(|&b| b == index as u8),
            "segment {index} corrupted"
        );
    }
}

// A write right after accept went out before the SYN-ACK, which then carried a sequence number past the data.
// One thread, and the write is polled before the stream's task first runs and sends the SYN-ACK.
#[tokio::test(flavor = "current_thread")]
async fn data_written_before_the_handshake_waits_for_it() {
    let (up, mut output) = unbounded_channel::<NetworkPacket>();
    let syn = NetworkPacket::parse(&client_packet(
        ISN,
        None,
        Flags {
            syn: true,
            ..Flags::default()
        },
        65535,
        &[],
        &[],
    ))
    .unwrap();
    let TransportHeader::Tcp(header) = syn.transport_header().clone() else {
        panic!("not TCP")
    };
    let (client, server) = ((CLIENT, 41000).into(), (SERVER, 443).into());
    let mut stream = IpStackTcpStream::new(client, server, header, 0, up, 1500, None, Default::default()).unwrap();
    let early = tokio::time::timeout(Duration::ZERO, stream.write(b"banner")).await;
    let mut next = async || parse(&output.recv().await.unwrap().to_bytes().unwrap()).unwrap();
    let syn_ack = next().await;
    assert!(syn_ack.syn && syn_ack.len == 0, "first segment is not the SYN-ACK: {syn_ack:?}");
    let first = syn_ack.seq.wrapping_add(1);
    let ack = client_packet(ISN + 1, Some(first), Flags::default(), 65535, &[], &[]);
    stream.stream_sender().send(NetworkPacket::parse(&ack).unwrap()).unwrap();
    if early.is_err() {
        stream.write_all(b"banner").await.unwrap();
    }
    let data = tokio::time::timeout(Duration::from_secs(1), next()).await.expect("no data");
    assert_eq!((data.seq, data.payload.as_slice()), (first, &b"banner"[..]));
}

// Without SACK, macOS (like BSD) counts an ACK as a duplicate only when its window is unchanged, so a
// window that grew while the application read during a gap kept the client from fast retransmitting.
#[tokio::test(flavor = "multi_thread")]
async fn duplicate_acks_keep_their_window_while_the_application_reads() {
    let (mut peer, mut stream) = connect(65535, &[]).await;
    let flags = Flags {
        psh: true,
        ..Flags::default()
    };
    for index in 0..20u32 {
        peer.send(index * 1000, peer.server_seq, flags, 65535, &[1u8; 1000]);
    }
    let gap = ISN + 1 + 20_000;
    for index in [21u32, 22] {
        peer.send(index * 1000, peer.server_seq, flags, 65535, &[2u8; 1000]);
    }
    let mut acks = peer.collect(Duration::from_millis(100)).await;
    let mut read = vec![0u8; 10_000];
    stream.read_exact(&mut read).await.unwrap();
    for index in [23u32, 24, 25] {
        peer.send(index * 1000, peer.server_seq, flags, 65535, &[2u8; 1000]);
    }
    acks.extend(peer.collect(Duration::from_millis(100)).await);
    let windows: Vec<u16> = acks.iter().filter(|(_, s)| s.ack == gap).map(|(_, s)| s.window).collect();
    assert!(windows.len() >= 5, "{windows:?}");
    assert!(
        windows.iter().all(|&w| w == windows[0]),
        "duplicate ACK windows changed: {windows:?}"
    );
}

const FIN: Flags = Flags {
    fin: true,
    syn: false,
    rst: false,
    psh: false,
};

/// The app shuts down first; the client acknowledges our FIN, then sends `last` with its own FIN.
/// Returns the client's next sequence offset and the app's read and shutdown.
async fn close_from_the_app_first(
    last: &[u8],
) -> (
    Peer,
    tokio::task::JoinHandle<std::io::Result<Vec<u8>>>,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    let (mut peer, stream) = connect(65535, &[]).await;
    let (mut reader, mut writer) = tokio::io::split(stream);
    let read = tokio::spawn(async move {
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).await.map(|_| rest)
    });
    let shutdown = tokio::spawn(async move { writer.shutdown().await });
    let fin = peer.fin().await;
    peer.send(0, fin.wrapping_add(1), Flags::default(), 65535, &[]);
    peer.send(0, fin.wrapping_add(1), FIN, 65535, last);
    (peer, read, shutdown)
}

// TIME_WAIT left the app's pending read asleep until the 600 s idle timeout.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_fin_after_ours_ends_the_pending_read() {
    let (_peer, read, shutdown) = close_from_the_app_first(b"").await;
    let rest = tokio::time::timeout(Duration::from_secs(1), read)
        .await
        .expect("read hung after the client's FIN")
        .unwrap()
        .unwrap();
    assert!(rest.is_empty());
    tokio::time::timeout(Duration::from_secs(4), shutdown)
        .await
        .expect("shutdown hung")
        .unwrap()
        .unwrap();
}

// A FIN that came with the client's last bytes was never acknowledged.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_fin_with_data_after_ours_is_acknowledged() {
    let (mut peer, read, shutdown) = close_from_the_app_first(b"bye").await;
    let fin_ack = ISN + 1 + 3 + 1;
    let acks = peer.collect_until(Duration::from_secs(1), |s| s.ack == fin_ack).await;
    assert!(
        acks.iter().any(|(_, s)| s.ack == fin_ack),
        "the client's FIN was not acknowledged: {acks:?}"
    );
    let rest = tokio::time::timeout(Duration::from_secs(1), read)
        .await
        .expect("read hung")
        .unwrap()
        .unwrap();
    assert_eq!(rest, b"bye");
    tokio::time::timeout(Duration::from_secs(4), shutdown)
        .await
        .expect("shutdown hung")
        .unwrap()
        .unwrap();
}

// FIN_WAIT_1 never resent a lost FIN and left on any ACK, so the client never saw the end.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_fin_is_resent_until_acknowledged() {
    let (mut peer, mut stream) = connect(65535, &[]).await;
    let shutdown = tokio::spawn(async move {
        stream.shutdown().await.unwrap();
        stream
    });
    let fin = peer.fin().await;
    peer.send(0, fin, Flags::default(), 65535, &[]); // a window update, not an ACK of the FIN
    let resent = peer.collect_until(Duration::from_secs(2), |s| s.fin).await;
    assert!(resent.iter().any(|(_, s)| s.fin && s.seq == fin), "FIN not resent: {resent:?}");
    peer.send(0, fin.wrapping_add(1), Flags::default(), 65535, &[]);
    peer.send(0, fin.wrapping_add(1), FIN, 65535, &[]);
    tokio::time::timeout(Duration::from_secs(4), shutdown)
        .await
        .expect("shutdown hung")
        .unwrap();
}

// LAST_ACK closed on any ACK, so a duplicate one ended the FIN retransmissions.
#[tokio::test(flavor = "multi_thread")]
async fn last_ack_waits_for_the_ack_of_our_fin() {
    let (mut peer, mut stream) = connect(65535, &[]).await;
    peer.send(0, peer.server_seq, FIN, 65535, &[]);
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(1), stream.read_to_end(&mut rest))
        .await
        .expect("read hung after FIN")
        .unwrap();
    let shutdown = tokio::spawn(async move {
        stream.shutdown().await.unwrap();
        stream
    });
    let fin = peer.fin().await;
    peer.send(1, fin, Flags::default(), 65535, &[]); // a duplicate ACK, not an ACK of the FIN
    let resent = peer.collect_until(Duration::from_secs(2), |s| s.fin).await;
    assert!(resent.iter().any(|(_, s)| s.fin && s.seq == fin), "FIN not resent: {resent:?}");
    peer.send(1, fin.wrapping_add(1), Flags::default(), 65535, &[]);
    tokio::time::timeout(Duration::from_secs(2), shutdown)
        .await
        .expect("shutdown hung")
        .unwrap();
}

// CLOSE_WAIT ignored a resent FIN, so a lost ACK left the client retransmitting it.
#[tokio::test(flavor = "multi_thread")]
async fn a_resent_client_fin_is_acknowledged_again() {
    let (mut peer, mut stream) = connect(65535, &[]).await;
    peer.send(0, peer.server_seq, FIN, 65535, &[]);
    let fin_ack = ISN + 1 + 1;
    let first = peer.collect_until(Duration::from_secs(1), |s| s.ack == fin_ack).await;
    assert!(first.iter().any(|(_, s)| s.ack == fin_ack), "FIN not acknowledged: {first:?}");
    peer.send(0, peer.server_seq, FIN, 65535, &[]);
    let again = peer.collect_until(Duration::from_millis(500), |s| s.ack == fin_ack).await;
    assert!(
        again.iter().any(|(_, s)| s.ack == fin_ack),
        "resent FIN not acknowledged: {again:?}"
    );
    let mut rest = Vec::new();
    stream.read_to_end(&mut rest).await.unwrap();
    let shutdown = tokio::spawn(async move {
        stream.shutdown().await.unwrap();
        stream
    });
    let fin = peer.fin().await;
    peer.send(1, fin.wrapping_add(1), Flags::default(), 65535, &[]);
    tokio::time::timeout(Duration::from_secs(2), shutdown)
        .await
        .expect("shutdown hung")
        .unwrap();
}

// A read returned one segment, so the proxy wrote each 1460-byte upload segment with its own system call.
#[tokio::test(flavor = "multi_thread")]
async fn one_read_takes_every_queued_segment_that_fits() {
    let (mut peer, mut stream) = connect(65535, &[]).await;
    for i in 0..5u32 {
        peer.send(i * 1000, peer.server_seq, Flags::default(), 65535, &[i as u8; 1000]);
    }
    peer.collect_until(Duration::from_secs(2), |s| s.ack == ISN + 1 + 5000).await;
    let mut buffer = vec![0u8; 8192];
    let n = stream.read(&mut buffer).await.unwrap();
    assert_eq!(n, 5000, "one read returned {n} of 5000 queued bytes");
    assert!((0..5).all(|i| buffer[i * 1000..(i + 1) * 1000].iter().all(|&b| b == i as u8)));
}

struct WaitingDevice {
    input: UnboundedReceiver<Vec<u8>>,
}

impl AsyncRead for WaitingDevice {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        match self.input.poll_recv(cx) {
            Poll::Ready(Some(packet)) => {
                buf.put_slice(&packet);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for WaitingDevice {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<std::io::Result<usize>> {
        Poll::Pending
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

// The stack wrote to the device inside its read loop, so a device waiting for room (the packet
// bridge's full output queue) also stopped it reading, and the bridge dropped incoming packets.
#[tokio::test(flavor = "multi_thread")]
async fn a_waiting_device_write_does_not_stop_reads() {
    let (input, device_input) = unbounded_channel();
    let mut config = IpStackConfig::default();
    config.mtu(1500).unwrap();
    let mut stack = IpStack::new(config, WaitingDevice { input: device_input });
    let mut streams = Vec::new();
    for port in [41000, 41001] {
        let mut syn = Vec::new();
        PacketBuilder::ipv4(CLIENT, SERVER, 64)
            .tcp(port, 443, ISN, 65535)
            .syn()
            .write(&mut syn, &[])
            .unwrap();
        input.send(syn).unwrap();
        match tokio::time::timeout(Duration::from_secs(2), stack.accept()).await {
            Ok(Ok(IpStackStream::Tcp(stream))) => streams.push(stream),
            _ => panic!("the SYN from port {port} was not read"),
        }
        tokio::time::sleep(Duration::from_millis(100)).await; // the SYN-ACK write is now waiting
    }
}

/// A device whose reads end: at EOF, or with an error.
struct EndedDevice {
    error: bool,
}

impl AsyncRead for EndedDevice {
    fn poll_read(self: Pin<&mut Self>, _: &mut Context<'_>, _: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(if self.error {
            Err(std::io::Error::other("device gone"))
        } else {
            Ok(())
        })
    }
}

impl AsyncWrite for EndedDevice {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

// EOF fed the stack an empty read again and again, each one accepted as a junk packet, and a read
// error left the device unread until another event woke the loop: neither ended the stack, so its
// user never learned the device was gone.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_at_eof_or_failing_ends_the_stack() {
    for error in [false, true] {
        let mut stack = IpStack::new(IpStackConfig::default(), EndedDevice { error });
        match tokio::time::timeout(Duration::from_secs(2), stack.accept()).await {
            Ok(Err(crate::IpStackError::AcceptError)) => {}
            Ok(Ok(_)) => panic!("a device that ended (error: {error}) produced a stream"),
            Ok(Err(other)) => panic!("unexpected accept error {other} (device error: {error})"),
            Err(_) => panic!("a device that ended (error: {error}) left the stack running"),
        }
    }
}

/// A device whose first read is interrupted; later reads take packets from `input`.
struct InterruptedDevice {
    interrupted: bool,
    input: UnboundedReceiver<Vec<u8>>,
}

impl AsyncRead for InterruptedDevice {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        if !self.interrupted {
            self.interrupted = true;
            return Poll::Ready(Err(std::io::ErrorKind::Interrupted.into()));
        }
        match self.input.poll_recv(cx) {
            Poll::Ready(Some(packet)) => {
                buf.put_slice(&packet);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for InterruptedDevice {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

// An interrupted read (EINTR) is retried like any interrupted system call; it is not the end of
// the device, and the packet read next is processed.
#[tokio::test(flavor = "multi_thread")]
async fn an_interrupted_device_read_is_retried() {
    let (input, device_input) = unbounded_channel();
    let mut stack = IpStack::new(
        IpStackConfig::default(),
        InterruptedDevice {
            interrupted: false,
            input: device_input,
        },
    );
    let mut syn = Vec::new();
    PacketBuilder::ipv4(CLIENT, SERVER, 64)
        .tcp(41000, 443, ISN, 65535)
        .syn()
        .write(&mut syn, &[])
        .unwrap();
    input.send(syn).unwrap();
    match tokio::time::timeout(Duration::from_secs(2), stack.accept()).await {
        Ok(Ok(IpStackStream::Tcp(stream))) => {
            assert_eq!(
                (stream.local_addr(), stream.peer_addr()),
                ((CLIENT, 41000).into(), (SERVER, 443).into())
            );
        }
        Ok(Ok(_)) => panic!("the SYN after an interrupted read was not a TCP stream"),
        Ok(Err(error)) => panic!("an interrupted read ended the stack: {error}"),
        Err(_) => panic!("the SYN after an interrupted read was not read"),
    }
}

// With the device waiting, datagrams queued without bound while a tunnel stopped reading.
#[test]
fn a_waiting_device_queue_drops_datagrams_past_its_bound_but_keeps_tcp() {
    let packet = |tcp: bool| {
        let mut bytes = Vec::new();
        let builder = PacketBuilder::ipv4(SERVER, CLIENT, 64);
        if tcp {
            builder.tcp(443, 41000, ISN, 65535).ack(1).write(&mut bytes, &[1]).unwrap();
        } else {
            builder.udp(443, 41000).write(&mut bytes, &[1]).unwrap();
        }
        NetworkPacket::parse(&bytes).unwrap()
    };
    let mut queue = std::collections::VecDeque::new();
    for _ in 0..crate::UPSTREAM_BACKLOG + 10 {
        crate::enqueue_upstream(&mut queue, packet(false));
    }
    assert_eq!(queue.len(), crate::UPSTREAM_BACKLOG);
    crate::enqueue_upstream(&mut queue, packet(true));
    assert!(matches!(queue.back().unwrap().transport, TransportHeader::Tcp(_)));
}

/// A stream driven without the stack's device task; the receiver gets every packet it sends.
fn direct_stream(destroyed: Option<tokio::sync::oneshot::Sender<()>>) -> (IpStackTcpStream, UnboundedReceiver<NetworkPacket>) {
    let (up, output) = unbounded_channel::<NetworkPacket>();
    let syn = client_packet(
        ISN,
        None,
        Flags {
            syn: true,
            ..Flags::default()
        },
        65535,
        &[],
        &[],
    );
    let TransportHeader::Tcp(header) = NetworkPacket::parse(&syn).unwrap().transport_header().clone() else {
        panic!("not TCP")
    };
    let (client, server) = ((CLIENT, 41000).into(), (SERVER, 443).into());
    let stream = IpStackTcpStream::new(client, server, header, 0, up, 1500, destroyed, Default::default()).unwrap();
    (stream, output)
}

// Each segment of an 8 KiB write copied the rest of the write: 27 KiB of buffers, kept while queued, for 8 KiB.
#[tokio::test(flavor = "current_thread")]
async fn each_segment_copies_only_its_own_bytes() {
    let (mut stream, mut output) = direct_stream(None);
    let syn_ack = parse(&output.recv().await.unwrap().to_bytes().unwrap()).unwrap();
    let ack = client_packet(ISN + 1, Some(syn_ack.seq.wrapping_add(1)), Flags::default(), 65535, &[], &[]);
    stream.stream_sender().send(NetworkPacket::parse(&ack).unwrap()).unwrap();
    stream.write_all(&[3u8; 8192]).await.unwrap();
    let (mut bytes, mut capacity) = (0, 0);
    while bytes < 8192 {
        let packet = output.recv().await.unwrap();
        let payload = packet.payload.as_ref().unwrap();
        assert!(payload.len() <= MSS, "a {}-byte segment", payload.len());
        bytes += payload.len();
        capacity += payload.capacity();
    }
    assert_eq!(capacity, 8192, "{capacity} bytes of segment buffers for 8192 bytes of data");
}

// Dropping a live stream waited for its task in place, which moved a runtime worker to a new thread
// (and panicked on a current-thread runtime).
#[tokio::test(flavor = "current_thread")]
async fn dropping_a_live_stream_ends_its_task_without_waiting_in_place() {
    let (destroyed, ended) = tokio::sync::oneshot::channel();
    let (stream, _output) = direct_stream(Some(destroyed));
    tokio::task::yield_now().await; // the task sends its SYN-ACK and waits for packets
    drop(stream);
    tokio::time::timeout(Duration::from_secs(1), ended)
        .await
        .expect("the stream's task did not end")
        .unwrap();
}

// The SYN-ACK went out once, so after losing it the client waited for its connect timeout.
#[tokio::test(flavor = "multi_thread")]
async fn a_repeated_syn_gets_the_syn_ack_again() {
    let (input, device_input) = unbounded_channel();
    let (device_output, mut output) = unbounded_channel();
    let mut config = IpStackConfig::default();
    config.mtu(1500).unwrap();
    let mut stack = IpStack::new(
        config,
        Device {
            input: device_input,
            output: device_output,
        },
    );
    let syn = client_packet(
        ISN,
        None,
        Flags {
            syn: true,
            ..Flags::default()
        },
        65535,
        &[],
        &[],
    );
    input.send(syn.clone()).unwrap();
    let IpStackStream::Tcp(mut stream) = stack.accept().await.unwrap() else {
        panic!("not TCP")
    };
    let first = parse(&output.recv().await.unwrap()).unwrap();
    input.send(syn).unwrap(); // the first SYN-ACK was lost
    let mut next = async || {
        let packet = tokio::time::timeout(Duration::from_secs(1), output.recv()).await;
        parse(&packet.expect("no reply").unwrap()).unwrap()
    };
    let again = next().await;
    assert!(
        again.syn && (again.seq, again.ack, again.mss) == (first.seq, ISN + 1, Some(MSS as u16)),
        "not the same SYN-ACK: {again:?} after {first:?}"
    );
    let server_seq = first.seq.wrapping_add(1);
    input
        .send(client_packet(ISN + 1, Some(server_seq), Flags::default(), 65535, &[], &[]))
        .unwrap();
    stream.write_all(b"hi").await.unwrap();
    let data = next().await;
    assert_eq!((data.seq, data.payload.as_slice()), (server_seq, &b"hi"[..]));
}

// Every upload segment got its own ACK; RFC 1122 asks for one for at least every second segment.
// One thread, so the whole burst is queued before the stream's task reads it.
#[tokio::test(flavor = "current_thread")]
async fn a_burst_of_upload_segments_is_acked_every_second_segment() {
    let (mut peer, _stream) = connect(65535, &[]).await;
    for index in 0..20u32 {
        peer.send(index * MSS as u32, peer.server_seq, Flags::default(), 65535, &[index as u8; MSS]);
    }
    let end = ISN + 1 + 20 * MSS as u32;
    let acks = peer.collect_until(Duration::from_secs(1), |s| s.ack == end).await;
    assert_eq!(
        acks.last().map(|(_, s)| s.ack),
        Some(end),
        "the burst was not acknowledged: {acks:?}"
    );
    assert!(acks.len() <= 11, "{} ACKs for 20 segments: {acks:?}", acks.len());
    // A lone segment, like a small request, is acknowledged at once: when each task had its turn, not after a wait.
    let flags = Flags {
        psh: true,
        ..Flags::default()
    };
    peer.send(20 * MSS as u32, peer.server_seq, flags, 65535, b"ping");
    let mut lone = Vec::new();
    for _ in 0..100 {
        tokio::task::yield_now().await;
        lone.extend(std::iter::from_fn(|| peer.output.try_recv().ok()).filter_map(|packet| parse(&packet)));
    }
    assert!(lone.iter().any(|s| s.ack == end + 4), "a lone segment waited for its ACK: {lone:?}");
}

// Without window scaling a client window stopped at 64 KiB, so one flow carried 64 KiB per local round trip.
#[tokio::test(flavor = "multi_thread")]
async fn window_scaling_is_answered_only_when_the_client_offers_it() {
    let (plain, _plain) = connect(65535, &[]).await;
    assert_eq!(plain.syn_ack.wscale, None, "scaling answered without an offer");
    let (scaled, _scaled) = connect(65535, &[TcpOptionElement::WindowScale(7)]).await;
    assert_eq!((scaled.syn_ack.wscale, scaled.syn_ack.mss), (Some(0), Some(MSS as u16)));
}

/// Bytes the stack sends to a client that never acknowledges, while the app writes without end.
async fn bytes_in_flight(window: u16, shift: u8, full: usize) -> usize {
    let (mut peer, mut stream) = connect(window, &[TcpOptionElement::WindowScale(shift)]).await;
    tokio::spawn(async move {
        let chunk = vec![1u8; 8192];
        while stream.write_all(&chunk).await.is_ok() {}
    });
    peer.in_flight(full).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_scaled_client_window_is_filled_past_64_kib_up_to_the_send_limit() {
    let limit = 128 * 1024;
    let sent = bytes_in_flight(2048, 7, limit - MSS).await; // a 256 KiB client window
    assert!(
        (limit - MSS..=limit).contains(&sent),
        "{sent} bytes in flight against a 256 KiB window and a 128 KiB limit"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_client_window_is_scaled_by_its_shift() {
    let sent = bytes_in_flight(1000, 4, 16000 - MSS).await; // 1000 << 4
    assert!(
        (16000 - MSS..=16000).contains(&sent),
        "{sent} bytes in flight against a 16000-byte window"
    );
}

// Fast retransmit needs the duplicate ACK's window to equal the stored one, so both must be scaled alike.
#[tokio::test(flavor = "multi_thread")]
async fn duplicate_acks_with_a_scaled_window_trigger_a_fast_retransmit() {
    let mut tcp = TcpConfig::default();
    tcp.rto = Duration::from_secs(5); // only a fast retransmit resends within the test
    let (mut peer, mut stream) = connect_with(tcp, 4096, &[TcpOptionElement::WindowScale(4)]).await;
    stream.write_all(&[5u8; 4 * MSS]).await.unwrap();
    let end = peer.server_seq.wrapping_add(4 * MSS as u32);
    let sent = peer
        .collect_until(Duration::from_secs(1), |s| s.seq.wrapping_add(s.len as u32) == end)
        .await;
    assert_eq!(sent.iter().map(|(_, s)| s.len).sum::<usize>(), 4 * MSS, "{sent:?}");
    let lost = peer.server_seq.wrapping_add(MSS as u32);
    for _ in 0..4 {
        peer.send(0, lost, Flags::default(), 4096, &[]);
    }
    let resent = peer.collect_until(Duration::from_secs(1), |s| s.seq == lost && s.len > 0).await;
    assert!(
        resent.iter().any(|(_, s)| s.seq == lost && s.len == MSS),
        "no fast retransmit of {lost}: {resent:?}"
    );
}

// A session that ended while its removal was still queued swallowed the next packet on its tuple, so a DNS
// query sent from the same port right after the previous answer was lost.
#[tokio::test(flavor = "current_thread")]
async fn a_packet_for_an_ended_session_starts_a_new_one() {
    let datagram = |payload: &[u8]| {
        let mut bytes = Vec::new();
        PacketBuilder::ipv4(CLIENT, SERVER, 64)
            .udp(41000, 53)
            .write(&mut bytes, payload)
            .unwrap();
        bytes
    };
    let (mut sessions, mut fragments) = (crate::SessionCollection::new(), crate::packet::FragmentReassembler::new());
    let (remove, mut removed) = unbounded_channel();
    let (up, _up) = unbounded_channel();
    let (accept, mut accepted) = unbounded_channel();
    let config = IpStackConfig::default();
    let mut read = async |bytes: Vec<u8>| {
        crate::process_device_read(&bytes, &mut fragments, &mut sessions, &remove, &up, &config, &accept)
            .await
            .expect("the packet was not taken");
        match accepted.try_recv() {
            Ok(IpStackStream::Udp(stream)) => stream,
            _ => panic!("no new session"),
        }
    };
    drop(read(datagram(b"one")).await); // the session ends; its removal is still queued
    let mut second = read(datagram(b"two")).await;
    let mut buffer = [0u8; 8];
    let n = second.read(&mut buffer).await.unwrap();
    assert_eq!(&buffer[..n], b"two");
    let tuple = removed.recv().await.unwrap();
    crate::remove_session(&mut sessions, tuple);
    assert!(sessions.contains_key(&tuple), "the old session's removal took the new one");
    drop(second);
    crate::remove_session(&mut sessions, removed.recv().await.unwrap());
    assert!(sessions.is_empty(), "an ended session stayed");
}

// A segment of a connection the stack does not have was reset at a random sequence number. A client whose
// connection is established ignores a reset outside its window (RFC 9293 3.10.7.4) and kept retransmitting
// until its own timeout; the reset belongs at the segment's ACK number (3.10.7.1).
#[tokio::test(flavor = "current_thread")]
async fn a_segment_of_an_unknown_connection_is_reset_where_the_client_expects_it() {
    let (mut sessions, mut fragments) = (crate::SessionCollection::new(), crate::packet::FragmentReassembler::new());
    let (remove, _removed) = unbounded_channel();
    let (up, mut output) = unbounded_channel();
    let (accept, mut accepted) = unbounded_channel();
    let config = IpStackConfig::default();
    let mut reset = async |bytes: Vec<u8>| {
        let taken = crate::process_device_read(&bytes, &mut fragments, &mut sessions, &remove, &up, &config, &accept).await;
        assert!(taken.is_err() && accepted.try_recv().is_err(), "the segment opened a session");
        parse(&output.try_recv().expect("no reply").to_bytes().unwrap()).unwrap()
    };
    let push = Flags {
        psh: true,
        ..Flags::default()
    };
    let data = reset(client_packet(ISN, Some(777_777), push, 65535, &[], b"hello")).await;
    assert!(data.rst && data.seq == 777_777, "{data:?}");
    // Without an ACK to take the number from, the reset acknowledges the segment instead.
    let fin = reset(client_packet(ISN, None, FIN, 65535, &[], b"hello")).await;
    assert!(fin.rst && fin.acked && fin.seq == 0 && fin.ack == ISN + 5 + 1, "{fin:?}");
    // A reset is never answered.
    let rst = Flags {
        rst: true,
        ..Flags::default()
    };
    let bytes = client_packet(ISN, Some(777_777), rst, 0, &[], &[]);
    let taken = crate::process_device_read(&bytes, &mut fragments, &mut sessions, &remove, &up, &config, &accept).await;
    assert!(taken.is_err() && output.try_recv().is_err() && sessions.is_empty());
}

// A stream dropped while its connection was open sent nothing. tun2proxy drops one when the proxy refuses
// the connection or the session limit is reached, after the SYN-ACK went out, so the client took itself for
// connected and waited for a reply until its own timeout.
#[tokio::test(flavor = "multi_thread")]
async fn dropping_an_open_stream_resets_the_client() {
    let (mut peer, stream) = connect(65535, &[]).await;
    tokio::time::sleep(Duration::from_millis(50)).await; // the handshake's ACK reaches the stream
    drop(stream);
    let segments = peer.collect_until(Duration::from_secs(1), |s| s.rst).await;
    assert!(
        segments.last().is_some_and(|(_, s)| s.rst && s.seq == peer.server_seq),
        "no reset at the next sequence number: {segments:?}"
    );
    // What the client sends afterwards meets no connection and is reset at its own ACK number.
    let push = Flags {
        psh: true,
        ..Flags::default()
    };
    peer.send(0, peer.server_seq, push, 65535, b"hello");
    let segments = peer.collect_until(Duration::from_secs(1), |s| s.rst).await;
    assert!(
        segments.last().is_some_and(|(_, s)| s.rst && s.seq == peer.server_seq),
        "later data was not reset: {segments:?}"
    );
}

// The same before the client's ACK of the SYN-ACK arrived.
#[tokio::test(flavor = "current_thread")]
async fn dropping_a_stream_during_the_handshake_resets_the_client() {
    let (stream, mut output) = direct_stream(None);
    let syn_ack = parse(&output.recv().await.unwrap().to_bytes().unwrap()).unwrap();
    drop(stream);
    let reset = tokio::time::timeout(Duration::from_secs(1), output.recv())
        .await
        .expect("nothing sent")
        .expect("nothing sent");
    let reset = parse(&reset.to_bytes().unwrap()).unwrap();
    assert!(reset.rst && reset.seq == syn_ack.seq.wrapping_add(1), "{reset:?}");
}

// A connection both sides closed is dropped without a reset.
#[tokio::test(flavor = "multi_thread")]
async fn dropping_a_closed_stream_sends_no_reset() {
    let (mut peer, read, shutdown) = close_from_the_app_first(b"").await;
    tokio::time::timeout(Duration::from_secs(1), read)
        .await
        .expect("read hung")
        .unwrap()
        .unwrap();
    // The shutdown returns once the connection has ended; both halves of the stream are dropped by then.
    tokio::time::timeout(Duration::from_secs(4), shutdown)
        .await
        .expect("shutdown hung")
        .unwrap()
        .unwrap();
    let segments = peer.collect(Duration::from_millis(200)).await;
    assert!(segments.iter().all(|(_, s)| !s.rst), "{segments:?}");
}

// Elarni (3.1): a segment without ACK or with an out-of-range ACK (> tcb.seq) must not wipe
// the in-flight retransmit queue before PacketType::Invalid filtering.
#[tokio::test(flavor = "multi_thread")]
async fn invalid_and_non_ack_segments_do_not_wipe_inflight_packets() {
    let (mut peer, mut stream) = connect(65535, &[]).await;
    let payload = b"must-retransmit";
    stream.write_all(payload).await.unwrap();
    let sent = peer.collect_until(Duration::from_secs(1), |s| s.len == payload.len()).await;
    let first = sent
        .iter()
        .find(|(_, s)| s.len == payload.len())
        .map(|(_, s)| s.clone())
        .expect("initial payload segment not sent");

    // 1. Segment with no ACK flag carrying an acknowledgment_number past our payload.
    let no_ack = client_packet(ISN + 1, None, Flags::default(), 65535, &[], &[]);
    peer.input.send(no_ack).unwrap();

    // 2. Segment with ACK flag set to an out-of-range sequence number (> tcb.seq).
    peer.send(0, first.seq.wrapping_add(payload.len() as u32 + 500), Flags::default(), 65535, &[]);

    // Because neither segment was a valid ACK, the unacknowledged payload must still retransmit.
    let retransmitted = peer
        .collect_until(Duration::from_secs(2), |s| s.seq == first.seq && s.len == payload.len())
        .await;
    assert!(
        retransmitted.iter().any(|(_, s)| s.seq == first.seq && s.payload == payload),
        "in-flight payload was wiped instead of retransmitted: {retransmitted:?}"
    );
}

// Elarni (3.3): in FIN_WAIT_1, a single segment carrying both remaining payload and a piggybacked
// FIN (with incoming_ack covering our FIN) must deliver the payload, ACK the FIN, wake the
// reader to EOF, and transition cleanly to TIME_WAIT.
#[tokio::test(flavor = "multi_thread")]
async fn fin_wait1_handles_piggybacked_data_and_fin_in_one_segment() {
    let (mut peer, stream) = connect(65535, &[]).await;
    let (mut reader, mut writer) = tokio::io::split(stream);
    let read = tokio::spawn(async move {
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).await.map(|_| rest)
    });
    let shutdown = tokio::spawn(async move { writer.shutdown().await });
    let fin = peer.fin().await;

    // Single ACK|FIN segment carrying data while the stack is still in FIN_WAIT_1.
    let last = b"piggyback";
    peer.send(0, fin.wrapping_add(1), FIN, 65535, last);

    let rest = tokio::time::timeout(Duration::from_secs(1), read)
        .await
        .expect("read hung on piggybacked DATA+FIN in FIN_WAIT_1")
        .unwrap()
        .unwrap();
    assert_eq!(rest, last);

    let expected_ack = ISN + 1 + last.len() as u32 + 1;
    let acks = peer
        .collect_until(Duration::from_secs(1), |s| s.acked && s.ack == expected_ack)
        .await;
    assert!(
        acks.iter().any(|(_, s)| s.acked && s.ack == expected_ack),
        "piggybacked FIN in FIN_WAIT_1 was not ACKed (want ack {expected_ack}): {acks:?}"
    );
    tokio::time::timeout(Duration::from_secs(4), shutdown)
        .await
        .expect("shutdown hung after piggybacked DATA+FIN in FIN_WAIT_1")
        .unwrap()
        .unwrap();
}

// Elarni (3.3): in FIN_WAIT_1, an ACK|FIN whose incoming_ack does not yet cover our FIN
// (simultaneous close) must ACK the peer's FIN without prematurely entering TIME_WAIT, and
// close once the peer sends the final ACK of our FIN.
#[tokio::test(flavor = "multi_thread")]
async fn fin_wait1_simultaneous_close_waits_for_ack_of_our_fin() {
    let (mut peer, stream) = connect(65535, &[]).await;
    let (mut reader, mut writer) = tokio::io::split(stream);
    let read = tokio::spawn(async move {
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).await.map(|_| rest)
    });
    let shutdown = tokio::spawn(async move { writer.shutdown().await });
    let fin = peer.fin().await;

    // Peer sends FIN with ack == fin (not fin + 1): our FIN is not yet acknowledged.
    peer.send(0, fin, FIN, 65535, b"");

    let rest = tokio::time::timeout(Duration::from_secs(1), read)
        .await
        .expect("read hung on simultaneous close")
        .unwrap()
        .unwrap();
    assert!(rest.is_empty());

    // Our FIN is ACKed in a second segment, completing LastAck -> Closed.
    peer.send(1, fin.wrapping_add(1), Flags::default(), 65535, b"");
    tokio::time::timeout(Duration::from_secs(4), shutdown)
        .await
        .expect("shutdown hung after simultaneous close ACK")
        .unwrap()
        .unwrap();
}

// Elarni (3.2): flooding an unread UDP stream tail-drops past its bounded queue without blocking
// process_device_read.
#[tokio::test(flavor = "current_thread")]
async fn udp_stream_overflow_tail_drops_without_blocking() {
    let (mut sessions, mut fragments) = (crate::SessionCollection::new(), crate::packet::FragmentReassembler::new());
    let (remove, _removed) = unbounded_channel();
    let (up, _output) = unbounded_channel();
    let (accept, mut accepted) = unbounded_channel();
    let config = IpStackConfig::default();

    let total = crate::stream::udp::UDP_STREAM_QUEUE_CAPACITY + 16;
    for i in 0..=total {
        let mut bytes = Vec::new();
        PacketBuilder::ipv4(CLIENT, SERVER, 64)
            .udp(42000, 5353)
            .write(&mut bytes, &[i as u8])
            .unwrap();
        crate::process_device_read(&bytes, &mut fragments, &mut sessions, &remove, &up, &config, &accept)
            .await
            .unwrap();
    }

    let IpStackStream::Udp(mut udp) = accepted.try_recv().unwrap() else {
        panic!("expected UDP stream");
    };
    let mut received = Vec::new();
    let mut buf = Vec::new();
    for _ in 0..=crate::stream::udp::UDP_STREAM_QUEUE_CAPACITY {
        buf.clear();
        assert_eq!(udp.recv_datagram(&mut buf).await.unwrap(), Some(1));
        received.push(buf[0]);
    }
    let expected: Vec<u8> = (0..=crate::stream::udp::UDP_STREAM_QUEUE_CAPACITY as u8).collect();
    assert_eq!(received, expected);
}
