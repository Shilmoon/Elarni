use crate::{
    IpStackError, PacketSender, TTL,
    packet::{IpHeader, NetworkPacket, TransportHeader},
};
use etherparse::{IpFragOffset, IpNumber, Ipv4Header, Ipv6FlowLabel, Ipv6FragmentHeader, Ipv6Header, UdpHeader};
use std::{
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::mpsc,
    time::Sleep,
};

/// A UDP stream in the IP stack.
///
/// This type represents a UDP connection and implements `AsyncRead` and `AsyncWrite`
/// for bidirectional data transfer. UDP streams have a configurable timeout and
/// automatically handle packet fragmentation based on MTU.
///
/// # Examples
///
/// ```no_run
/// use ipstack::{IpStack, IpStackConfig, IpStackStream};
/// use tokio::io::{AsyncReadExt, AsyncWriteExt};
///
/// # async fn example(mut ip_stack: IpStack) -> Result<(), Box<dyn std::error::Error>> {
/// if let IpStackStream::Udp(mut udp_stream) = ip_stack.accept().await? {
///     println!("New UDP stream from {}", udp_stream.peer_addr());
///     
///     // Read data
///     let mut buffer = [0u8; 1024];
///     let n = udp_stream.read(&mut buffer).await?;
///     
///     // Write data
///     udp_stream.write_all(b"Response").await?;
/// }
/// # Ok(())
/// # }
/// ```
/// Maximum datagrams buffered per live UDP stream before tail-dropping (Elarni).
pub(crate) const UDP_STREAM_QUEUE_CAPACITY: usize = 64;

#[derive(Debug)]
pub struct IpStackUdpStream {
    dst_addr: SocketAddr,
    stream_sender: mpsc::Sender<NetworkPacket>,
    stream_receiver: mpsc::Receiver<NetworkPacket>,
    // Elarni: builds and sends what goes to the local socket, as `replier` hands it out.
    replier: IpStackUdpReplier,
    first_payload: Option<Vec<u8>>,
    timeout: Pin<Box<Sleep>>,
    timeout_interval: Duration,
    destroy_messenger: Option<::tokio::sync::oneshot::Sender<()>>,
}

/// Sends datagrams to the local socket of a UDP stream from any sender (Elarni).
///
/// tun2proxy relays every destination of an app socket over one SOCKS5 association, and what comes
/// back may come from any host. A replier keeps working after its stream is dropped: the stream of
/// the socket's first destination may end while replies still arrive.
#[derive(Clone, Debug)]
pub struct IpStackUdpReplier {
    src_addr: SocketAddr,
    up_pkt_sender: PacketSender,
    mtu: u16,
}

impl IpStackUdpStream {
    pub fn new(
        src_addr: SocketAddr,
        dst_addr: SocketAddr,
        payload: Vec<u8>,
        up_pkt_sender: PacketSender,
        mtu: u16,
        timeout_interval: Duration,
        destroy_messenger: Option<::tokio::sync::oneshot::Sender<()>>,
    ) -> Self {
        let (stream_sender, stream_receiver) = mpsc::channel::<NetworkPacket>(UDP_STREAM_QUEUE_CAPACITY);
        let deadline = tokio::time::Instant::now() + timeout_interval;
        IpStackUdpStream {
            dst_addr,
            stream_sender,
            stream_receiver,
            replier: IpStackUdpReplier {
                src_addr,
                up_pkt_sender,
                mtu,
            },
            first_payload: Some(payload),
            timeout: Box::pin(tokio::time::sleep_until(deadline)),
            timeout_interval,
            destroy_messenger,
        }
    }

    pub(crate) fn stream_sender(&self) -> mpsc::Sender<NetworkPacket> {
        self.stream_sender.clone()
    }

    /// Returns the local socket address of the UDP stream.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use ipstack::IpStackUdpStream;
    /// # fn example(udp_stream: &IpStackUdpStream) {
    /// let local_addr = udp_stream.local_addr();
    /// println!("Local address: {}", local_addr);
    /// # }
    /// ```
    pub fn local_addr(&self) -> SocketAddr {
        self.replier.src_addr
    }

    /// Returns the remote socket address of the UDP stream.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use ipstack::IpStackUdpStream;
    /// # fn example(udp_stream: &IpStackUdpStream) {
    /// let peer_addr = udp_stream.peer_addr();
    /// println!("Peer address: {}", peer_addr);
    /// # }
    /// ```
    pub fn peer_addr(&self) -> SocketAddr {
        self.dst_addr
    }

    /// A replier for the stream's local socket, which keeps working after the stream is dropped (Elarni).
    pub fn replier(&self) -> IpStackUdpReplier {
        self.replier.clone()
    }

    /// Reads the next datagram into `buf`, returning `Ok(Some(len))` (including `Ok(Some(0))` for
    /// an empty UDP datagram), `Ok(None)` once the stream has closed, or `Err(TimedOut)` when the
    /// idle timeout expires (Elarni).
    pub async fn recv_datagram(&mut self, buf: &mut Vec<u8>) -> std::io::Result<Option<usize>> {
        if let Some(p) = self.first_payload.take() {
            buf.extend_from_slice(&p);
            return Ok(Some(p.len()));
        }
        tokio::select! {
            () = self.timeout.as_mut() => {
                Err(std::io::Error::from(std::io::ErrorKind::TimedOut))
            }
            packet = self.stream_receiver.recv() => {
                match packet {
                    Some(p) => {
                        self.reset_timeout();
                        let n = if let Some(payload) = p.payload {
                            buf.extend_from_slice(&payload);
                            payload.len()
                        } else {
                            0
                        };
                        Ok(Some(n))
                    }
                    None => Ok(None),
                }
            }
        }
    }

    fn reset_timeout(&mut self) {
        let deadline = tokio::time::Instant::now() + self.timeout_interval;
        self.timeout.as_mut().reset(deadline);
    }
}

impl IpStackUdpReplier {
    /// Returns the local socket address the replier sends to.
    pub fn local_addr(&self) -> SocketAddr {
        self.src_addr
    }

    /// Sends a datagram to the local socket as coming from `from`, in fragments past the MTU. A sender
    /// of the other address family than the local socket's is an `InvalidInput` error.
    pub fn send_from(&self, from: SocketAddr, payload: &[u8]) -> std::io::Result<()> {
        self.send_datagram(from, payload)
    }

    fn create_rev_packet(&self, from: SocketAddr, ttl: u8, payload: Vec<u8>) -> std::io::Result<NetworkPacket> {
        const UHS: usize = 8; // udp header size is 8
        match (from.ip(), self.src_addr.ip()) {
            (std::net::IpAddr::V4(from_ip), std::net::IpAddr::V4(src)) => {
                let mut ip_h = Ipv4Header::new(0, ttl, IpNumber::UDP, from_ip.octets(), src.octets()).map_err(IpStackError::from)?;
                ip_h.set_payload_len(payload.len() + UHS).map_err(IpStackError::from)?;
                let udp_header =
                    UdpHeader::with_ipv4_checksum(from.port(), self.src_addr.port(), &ip_h, &payload).map_err(IpStackError::from)?;
                Ok(NetworkPacket {
                    ip: IpHeader::Ipv4(ip_h),
                    transport: TransportHeader::Udp(udp_header),
                    payload: Some(payload),
                })
            }
            (std::net::IpAddr::V6(from_ip), std::net::IpAddr::V6(src)) => {
                let mut ip_h = Ipv6Header {
                    traffic_class: 0,
                    flow_label: Ipv6FlowLabel::ZERO,
                    payload_length: 0,
                    next_header: IpNumber::UDP,
                    hop_limit: ttl,
                    source: from_ip.octets(),
                    destination: src.octets(),
                };
                ip_h.payload_length =
                    u16::try_from(payload.len() + UHS).map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
                let udp_header =
                    UdpHeader::with_ipv6_checksum(from.port(), self.src_addr.port(), &ip_h, &payload).map_err(IpStackError::from)?;
                Ok(NetworkPacket {
                    ip: IpHeader::Ipv6(ip_h),
                    transport: TransportHeader::Udp(udp_header),
                    payload: Some(payload),
                })
            }
            // Elarni: `from` may come from the network (a relay's reply), so another address family
            // than the local socket's is an error instead of a panic.
            _ => Err(std::io::ErrorKind::InvalidInput.into()),
        }
    }

    fn send_packet(&self, packet: NetworkPacket) -> std::io::Result<()> {
        self.up_pkt_sender
            .send(packet)
            .map_err(|_| std::io::ErrorKind::UnexpectedEof.into())
    }

    fn send_datagram(&self, from: SocketAddr, payload: &[u8]) -> std::io::Result<()> {
        let packet = self.create_rev_packet(from, TTL, payload.to_vec())?;
        let (header_len, fragment_header_len) = match &packet.ip {
            IpHeader::Ipv4(ip) => (ip.header_len(), 0),
            IpHeader::Ipv6(ip) => (ip.header_len(), Ipv6FragmentHeader::LEN),
        };
        // Elarni: compute the size; serializing every datagram only to measure it copied it once more.
        if header_len + UdpHeader::LEN + payload.len() <= usize::from(self.mtu) {
            return self.send_packet(packet);
        }

        // The UDP header/checksum describes the entire datagram. Only IP is fragmented.
        let bytes = packet.to_bytes().map_err(std::io::Error::from)?;
        static NEXT_IDENTIFICATION: AtomicU32 = AtomicU32::new(0);
        let identification = NEXT_IDENTIFICATION.fetch_add(1, Ordering::Relaxed);
        let capacity = usize::from(self.mtu)
            .checked_sub(header_len + fragment_header_len)
            .map(|size| size & !7)
            .filter(|&size| size >= 8)
            .ok_or(std::io::ErrorKind::InvalidInput)?;
        let datagram = &bytes[header_len..];
        for (index, fragment) in datagram.chunks(capacity).enumerate() {
            let offset = IpFragOffset::try_new((index * capacity / 8) as u16).map_err(|_| std::io::ErrorKind::InvalidInput)?;
            let more = (index + 1) * capacity < datagram.len();
            let (ip, payload) = match &packet.ip {
                IpHeader::Ipv4(header) => {
                    let mut ip = header.clone();
                    ip.identification = identification as u16;
                    ip.dont_fragment = false;
                    ip.more_fragments = more;
                    ip.fragment_offset = offset;
                    ip.set_payload_len(fragment.len()).map_err(IpStackError::from)?;
                    (IpHeader::Ipv4(ip), fragment.to_vec())
                }
                IpHeader::Ipv6(header) => {
                    let mut ip = header.clone();
                    ip.next_header = IpNumber(44); // IPv6 Fragment extension header.
                    ip.payload_length = (Ipv6FragmentHeader::LEN + fragment.len()) as u16;
                    let header = Ipv6FragmentHeader {
                        next_header: IpNumber::UDP,
                        fragment_offset: offset,
                        more_fragments: more,
                        identification,
                    };
                    let mut payload = header.to_bytes().to_vec();
                    payload.extend_from_slice(fragment);
                    (IpHeader::Ipv6(ip), payload)
                }
            };
            self.send_packet(NetworkPacket {
                ip,
                transport: TransportHeader::Unknown,
                payload: Some(payload),
            })?;
        }
        Ok(())
    }
}

impl AsyncRead for IpStackUdpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if let Some(p) = self.first_payload.take() {
            // Clamp to `buf.remaining()`: an oversized datagram would otherwise
            // panic `put_slice` (hit under `copy_bidirectional` write
            // backpressure). Unlike the TCP path the remainder is DROPPED, not buffered matches `recvfrom` without MSG_WAITALL.
            let n = p.len().min(buf.remaining());
            buf.put_slice(&p[..n]);
            return std::task::Poll::Ready(Ok(()));
        }
        if matches!(self.timeout.as_mut().poll(cx), std::task::Poll::Ready(_)) {
            return std::task::Poll::Ready(Err(std::io::Error::from(std::io::ErrorKind::TimedOut)));
        }

        self.reset_timeout();

        match self.stream_receiver.poll_recv(cx) {
            std::task::Poll::Ready(Some(p)) => {
                if let Some(payload) = p.payload {
                    // Clamp like the first_payload branch above (drop the tail).
                    let n = payload.len().min(buf.remaining());
                    buf.put_slice(&payload[..n]);
                }
                std::task::Poll::Ready(Ok(()))
            }
            std::task::Poll::Ready(None) => std::task::Poll::Ready(Ok(())),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

impl AsyncWrite for IpStackUdpStream {
    fn poll_write(mut self: Pin<&mut Self>, _cx: &mut std::task::Context<'_>, buf: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        self.reset_timeout();
        self.replier.send_from(self.dst_addr, buf)?;
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

impl Drop for IpStackUdpStream {
    fn drop(&mut self) {
        // Elarni: closed before the removal is announced, which removes only a closed session.
        self.stream_receiver.close();
        if let Some(messenger) = self.destroy_messenger.take() {
            let _ = messenger.send(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    fn stream(first_payload: Vec<u8>) -> IpStackUdpStream {
        let (up_tx, _up_rx) = mpsc::unbounded_channel();
        IpStackUdpStream::new(
            "127.0.0.1:1234".parse().unwrap(),
            "127.0.0.1:53".parse().unwrap(),
            first_payload,
            up_tx,
            1500,
            Duration::from_secs(30),
            None,
        )
    }

    // A datagram larger than the caller's buffer used to panic `put_slice`; it
    // must now truncate to the buffer instead. Covers both branches of poll_read.

    // The size check computes the length now instead of serializing the packet: a datagram that fills the
    // MTU exactly still goes out whole, one byte more is fragmented, and no packet exceeds the MTU.
    #[tokio::test]
    async fn a_datagram_is_fragmented_only_past_the_mtu() {
        for (client, server, header) in [("10.0.0.2:1234", "1.1.1.1:443", 20), ("[fd00::2]:1234", "[2001:db8::1]:443", 40)] {
            for (extra, packets) in [(0, 1), (1, 2)] {
                let (up_tx, mut up_rx) = mpsc::unbounded_channel();
                let (client, server) = (client.parse().unwrap(), server.parse().unwrap());
                let stream = IpStackUdpStream::new(client, server, Vec::new(), up_tx, 1500, Duration::from_secs(30), None);
                stream
                    .replier
                    .send_datagram(server, &vec![1u8; 1500 - header - UdpHeader::LEN + extra])
                    .unwrap();
                let mut sizes = Vec::new();
                while let Ok(packet) = up_rx.try_recv() {
                    sizes.push(packet.to_bytes().unwrap().len());
                }
                assert_eq!(sizes.len(), packets, "{client}, {extra} bytes past the MTU: {sizes:?}");
                assert!(sizes.iter().all(|&size| size <= 1500), "{sizes:?}");
            }
        }
    }

    #[tokio::test]
    async fn poll_read_truncates_oversized_first_payload() {
        let mut s = stream(vec![7u8; 1250]);
        let mut small = [0u8; 502];
        assert_eq!(s.read(&mut small).await.unwrap(), 502);
        assert!(small.iter().all(|&b| b == 7));
    }

    #[tokio::test]
    async fn poll_read_truncates_oversized_relayed_datagram() {
        let mut s = stream(Vec::new());
        s.first_payload = None; // skip to the stream_receiver branch
        let pkt = s.replier.create_rev_packet(s.peer_addr(), 64, vec![9u8; 1250]).unwrap();
        s.stream_sender().try_send(pkt).unwrap();
        let mut small = [0u8; 502];
        assert_eq!(s.read(&mut small).await.unwrap(), 502);
    }

    // The local socket, the peer it sent to, another sender, the IP header size, and the fragment
    // header that comes before the UDP header in a first IPv6 fragment.
    const OTHER_SENDERS: [(&str, &str, &str, usize, usize); 2] = [
        ("10.0.0.2:40000", "192.0.2.10:39001", "192.0.2.77:5000", 20, 0),
        (
            "[fd00::2]:40000",
            "[2001:db8::1]:39001",
            "[2001:db8::77]:5000",
            40,
            Ipv6FragmentHeader::LEN,
        ),
    ];

    // The local socket, its peer, and a sender of the other address family.
    const OTHER_FAMILIES: [(&str, &str, &str); 2] = [
        ("10.0.0.2:40000", "192.0.2.10:39001", "[2001:db8::77]:5000"),
        ("[fd00::2]:40000", "[2001:db8::1]:39001", "192.0.2.77:5000"),
    ];

    fn addresses(texts: (&str, &str, &str)) -> (SocketAddr, SocketAddr, SocketAddr) {
        (texts.0.parse().unwrap(), texts.1.parse().unwrap(), texts.2.parse().unwrap())
    }

    // Sends a short and a fragmented datagram through `send`; both must reach `client` from `from`.
    fn assert_sent_from(
        mut send: impl FnMut(&[u8]) -> std::io::Result<()>,
        up_rx: &mut crate::PacketReceiver,
        (client, from, header, fragment_header): (SocketAddr, SocketAddr, usize, usize),
    ) {
        send(b"reply").unwrap();
        let packet = up_rx.try_recv().unwrap();
        assert_eq!((packet.src_addr(), packet.dst_addr()), (from, client));
        assert_eq!(packet.payload.as_deref(), Some(&b"reply"[..]));

        send(&vec![1u8; 1500 - header - UdpHeader::LEN + 1]).unwrap();
        let mut fragments = Vec::new();
        while let Ok(packet) = up_rx.try_recv() {
            fragments.push(packet);
        }
        let addresses: Vec<_> = fragments
            .iter()
            .map(|packet| (packet.src_addr().ip(), packet.dst_addr().ip()))
            .collect();
        assert_eq!(addresses, [(from.ip(), client.ip()); 2], "{client}");
        let udp = &fragments[0].payload.as_deref().unwrap()[fragment_header..];
        assert_eq!(u16::from_be_bytes([udp[0], udp[1]]), from.port(), "{client}");
    }

    // Elarni: tun2proxy relays every destination of an app socket over one association and hands what
    // comes back to the socket through a replier: a datagram reaches the local socket from its own
    // sender, also when it goes out in fragments. The replier outlives its stream: the stream of the
    // socket's first destination may time out while replies from any host still arrive.
    #[tokio::test]
    async fn a_replier_sends_from_the_given_sender_while_and_after_its_stream_lives() {
        // The association task holds the replier and clones it.
        fn shared<T: Clone + std::fmt::Debug + Send + Sync + 'static>(value: &T) -> T {
            value.clone()
        }
        for (client, server, from, header, fragment_header) in OTHER_SENDERS {
            let (client, server, from) = addresses((client, server, from));
            let (up_tx, mut up_rx) = mpsc::unbounded_channel();
            let stream = IpStackUdpStream::new(client, server, Vec::new(), up_tx, 1500, Duration::from_secs(30), None);
            let replier = shared(&stream.replier());
            assert_eq!(replier.local_addr(), client);
            let send = |payload: &[u8]| replier.send_from(from, payload);
            assert_sent_from(send, &mut up_rx, (client, from, header, fragment_header));
            drop(stream);
            let send = |payload: &[u8]| replier.send_from(from, payload);
            assert_sent_from(send, &mut up_rx, (client, from, header, fragment_header));
        }
    }

    // The sender comes from the network now: one of the other address family is refused, not a panic.
    #[tokio::test]
    async fn a_replier_refuses_a_sender_of_the_other_address_family() {
        for case in OTHER_FAMILIES {
            let (client, server, from) = addresses(case);
            let (up_tx, mut up_rx) = mpsc::unbounded_channel();
            let replier = IpStackUdpStream::new(client, server, Vec::new(), up_tx, 1500, Duration::from_secs(30), None).replier();
            let error = replier.send_from(from, b"reply").unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{client}");
            assert!(up_rx.try_recv().is_err(), "{client}: a packet went out");
        }
    }

    // Elarni: `recv_datagram` distinguishes zero-length UDP keepalives (`Ok(Some(0))`) from stream
    // closure (`Ok(None)`) and idle expiry (`TimedOut`).
    #[tokio::test]
    async fn recv_datagram_distinguishes_empty_datagrams_from_close_and_timeout() {
        let mut s = stream(Vec::new());
        let mut buf = Vec::new();
        assert_eq!(s.recv_datagram(&mut buf).await.unwrap(), Some(0));
        assert!(buf.is_empty());

        let empty_pkt = s.replier.create_rev_packet(s.peer_addr(), 64, Vec::new()).unwrap();
        let data_pkt = s.replier.create_rev_packet(s.peer_addr(), 64, b"ping".to_vec()).unwrap();
        s.stream_sender().try_send(empty_pkt).unwrap();
        s.stream_sender().try_send(data_pkt).unwrap();

        assert_eq!(s.recv_datagram(&mut buf).await.unwrap(), Some(0));
        assert!(buf.is_empty());
        assert_eq!(s.recv_datagram(&mut buf).await.unwrap(), Some(4));
        assert_eq!(buf, b"ping");

        s.stream_receiver.close();
        assert_eq!(s.recv_datagram(&mut buf).await.unwrap(), None);

        let (up_tx, _up_rx) = mpsc::unbounded_channel();
        let mut short = IpStackUdpStream::new(
            "127.0.0.1:1234".parse().unwrap(),
            "127.0.0.1:53".parse().unwrap(),
            b"first".to_vec(),
            up_tx,
            1500,
            Duration::from_millis(20),
            None,
        );
        buf.clear();
        assert_eq!(short.recv_datagram(&mut buf).await.unwrap(), Some(5));
        let err = short.recv_datagram(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }

    // Elarni (3.2): per-flow UDP receive queue is bounded and tail-drops without blocking.
    #[tokio::test]
    async fn udp_stream_queue_is_bounded_and_tail_drops() {
        let mut s = stream(b"first".to_vec());
        let sender = s.stream_sender();
        for i in 0..UDP_STREAM_QUEUE_CAPACITY {
            let pkt = s.replier.create_rev_packet(s.peer_addr(), 64, vec![i as u8]).unwrap();
            assert!(sender.try_send(pkt).is_ok(), "queue rejected packet {i} before capacity");
        }
        let overflow = s.replier.create_rev_packet(s.peer_addr(), 64, vec![0xFF]).unwrap();
        assert!(matches!(sender.try_send(overflow), Err(mpsc::error::TrySendError::Full(_))));

        let mut buf = Vec::new();
        assert_eq!(s.recv_datagram(&mut buf).await.unwrap(), Some(5));
        assert_eq!(buf, b"first");
        for i in 0..UDP_STREAM_QUEUE_CAPACITY {
            buf.clear();
            assert_eq!(s.recv_datagram(&mut buf).await.unwrap(), Some(1));
            assert_eq!(buf, [i as u8]);
        }
    }
}
