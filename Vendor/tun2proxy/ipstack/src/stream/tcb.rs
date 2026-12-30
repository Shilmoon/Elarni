use super::seqnum::SeqNum;
use etherparse::TcpHeader;
use std::{collections::BTreeMap, time::Duration};

// Elarni: 16 KiB capped a stream at 16 KiB per TUN round trip, the unscaled 64 KiB window at 64 KiB. A queued
// segment now holds only its own bytes (3.3 times that before), so 128 KiB in flight and queued is still less
// memory per flow than 64 KiB took.
pub(super) const MAX_UNACK: u32 = 1024 * 128; // 128KB
pub(super) const READ_BUFFER_SIZE: usize = 1024 * 64; // 64KB
pub(super) const MAX_COUNT_FOR_DUP_ACK: usize = 3; // Maximum number of duplicate ACKs before retransmission

/// Retransmission timeout
pub(super) const RTO: std::time::Duration = std::time::Duration::from_millis(200);

/// Maximum count of retransmissions before resetting the connection
pub(super) const MAX_RETRANSMIT_COUNT: usize = 5;

/// The longest wait between two probes of a closed window
const MAX_PROBE_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Debug, PartialEq, Clone, Copy)]
pub(crate) enum TcpState {
    // Init, /* Since we always act as a server, it starts from `Listen`, so we don't use states Init & SynSent. */
    // SynSent,
    Listen,
    SynReceived,
    Established,
    FinWait1, // act as a client, actively send a farewell packet to the other side, followed with FinWait2, TimeWait, Closed
    FinWait2,
    TimeWait,
    CloseWait, // act as a server, followed with LastAck, Closed
    LastAck,
    Closed,
}

#[derive(Debug, PartialEq, Clone, Copy)]
pub(super) enum PacketType {
    WindowUpdate,
    Invalid,
    RetransmissionRequest,
    NewPacket,
    Ack,
    KeepAlive,
}

/// TCP Control Block
/// - `inflight_packets` is prerepresented bytes stream from upstream application,
///   which have been sent to the lower device but not yet acknowledged.
/// - `unordered_packets` is the bytes stream received from the lower device,
///   which can be acknowledged and extracted by `consume_unordered_packets` method
///   then can be read by upstream application via `Tcp::poll_read` method.
#[derive(Debug, Clone)]
pub(crate) struct Tcb {
    seq: SeqNum,
    ack: SeqNum,
    mtu: u16,
    last_received_ack: SeqNum,
    /// The client's window in bytes, scaled by its window scale shift.
    send_window: u32,
    /// The client's window scale shift (RFC 7323), when its SYN offered one.
    send_window_shift: Option<u8>,
    state: TcpState,
    inflight_packets: BTreeMap<SeqNum, InflightPacket>,
    unordered_packets: BTreeMap<SeqNum, Vec<u8>>,
    duplicate_ack_count: usize,
    duplicate_ack_count_helper: SeqNum,
    max_unacked_bytes: u32,
    read_buffer_size: usize,
    max_count_for_dup_ack: usize,
    rto: std::time::Duration,
    max_retransmit_count: usize,
    peer_mss: u16,
    /// Bytes passed to the application reader but not yet read; they close the receive window.
    unread: usize,
    /// The application shut down its write half; FIN goes out once everything is acknowledged.
    fin_requested: bool,
    /// A segment ran out of retransmissions, so the stream can no longer be delivered.
    retransmit_exhausted: bool,
    /// When the next probe of the client's closed window is due, and the wait that ends then.
    window_probe: Option<(std::time::Instant, Duration)>,
    /// The ACK and window last sent, to repeat that window in duplicate ACKs.
    advertised: std::cell::Cell<(SeqNum, u16)>,
}

impl Tcb {
    pub(super) fn new(
        ack: SeqNum,
        mtu: u16,
        max_unacked_bytes: u32,
        read_buffer_size: usize,
        max_count_for_dup_ack: usize,
        rto: std::time::Duration,
        max_retransmit_count: usize,
    ) -> Tcb {
        #[cfg(debug_assertions)]
        let seq = 100;
        #[cfg(not(debug_assertions))]
        let seq = rand::RngExt::random::<u32>(&mut rand::rng());
        Tcb {
            seq: seq.into(),
            ack,
            mtu,
            last_received_ack: seq.into(),
            send_window: u16::MAX.into(),
            send_window_shift: None,
            state: TcpState::Listen,
            inflight_packets: BTreeMap::new(),
            unordered_packets: BTreeMap::new(),
            duplicate_ack_count: 0,
            duplicate_ack_count_helper: seq.into(),
            max_unacked_bytes,
            read_buffer_size,
            max_count_for_dup_ack,
            rto,
            max_retransmit_count,
            peer_mss: u16::MAX,
            unread: 0,
            fin_requested: false,
            retransmit_exhausted: false,
            window_probe: None,
            advertised: std::cell::Cell::new((ack, 0)),
        }
    }

    pub(super) fn set_peer_mss(&mut self, mss: u16) {
        self.peer_mss = mss;
    }

    /// Records the shift from the client's SYN; RFC 7323 caps it at 14.
    pub(super) fn set_send_window_shift(&mut self, shift: u8) {
        self.send_window_shift = Some(shift.min(14));
    }
    /// Whether the client offered window scaling, so the SYN-ACK answers it.
    pub(super) fn window_scaling(&self) -> bool {
        self.send_window_shift.is_some()
    }
    /// The window a client's non-SYN segment announces, in bytes.
    pub(super) fn scale_window(&self, window: u16) -> u32 {
        u32::from(window) << self.send_window_shift.unwrap_or(0)
    }

    /// The largest segment payload; the send window is applied to new data in `send_room`.
    pub fn calculate_payload_max_len(&self, ip_header_size: usize, tcp_header_size: usize) -> usize {
        let mtu = self.get_mtu() as usize;
        std::cmp::min(self.peer_mss as usize, mtu.saturating_sub(ip_header_size + tcp_header_size))
    }

    pub fn update_duplicate_ack_count(&mut self, rcvd_ack: SeqNum) {
        // If the received rcvd_ack is the same as duplicate_ack_count_helper and not all data has been acknowledged (rcvd_ack < self.seq), increment the count.
        if rcvd_ack == self.duplicate_ack_count_helper && rcvd_ack < self.seq {
            self.duplicate_ack_count = self.duplicate_ack_count.saturating_add(1);
        } else {
            self.duplicate_ack_count_helper = rcvd_ack;
            self.duplicate_ack_count = 0; // reset duplicate ACK count
        }
    }

    pub fn is_duplicate_ack_count_exceeded(&self) -> bool {
        self.duplicate_ack_count >= self.max_count_for_dup_ack
    }

    /// Keeps the part of a segment that lies inside the receive window.
    pub(super) fn add_unordered_packet(&mut self, mut seq: SeqNum, mut buf: Vec<u8>) {
        if seq < self.ack {
            let stale = self.ack.distance(seq) as usize;
            if stale >= buf.len() {
                #[rustfmt::skip]
                log::trace!("{:?}: Received packet seq {seq} < self ack {}, len = {}", self.state, self.ack, buf.len());
                return;
            }
            buf.drain(..stale);
            seq = self.ack;
        }
        let offset = seq.distance(self.ack) as usize;
        buf.truncate(self.get_available_read_buffer_size().saturating_sub(offset));
        if !buf.is_empty() {
            self.unordered_packets.insert(seq, buf);
        }
    }
    pub(super) fn get_available_read_buffer_size(&self) -> usize {
        self.read_buffer_size.saturating_sub(self.unread)
    }
    pub(super) fn add_unread(&mut self, len: usize) {
        self.unread += len;
    }
    /// Records `len` bytes read by the application and tells whether the window reopened enough to announce it.
    pub(super) fn take_unread(&mut self, len: usize) -> bool {
        let half = self.read_buffer_size / 2;
        let before = self.get_available_read_buffer_size();
        self.unread = self.unread.saturating_sub(len);
        before < half && self.get_available_read_buffer_size() >= half && self.unordered_packets.is_empty()
    }

    pub(super) fn consume_unordered_packets(&mut self, max_bytes: usize) -> Option<Vec<u8>> {
        let mut data = Vec::new();
        let mut remaining_bytes = max_bytes;

        while remaining_bytes > 0 {
            if let Some(seq) = self.unordered_packets.keys().next().copied() {
                if seq > self.ack {
                    break; // sequence number is not continuous, stop extracting
                }

                // remove and get the first packet, without the part an overlapping segment already delivered
                let mut payload = self.unordered_packets.remove(&seq).unwrap();
                let stale = self.ack.distance(seq) as usize;
                if stale >= payload.len() {
                    continue;
                }
                payload.drain(..stale);
                let payload_len = payload.len();

                if payload_len <= remaining_bytes {
                    // current packet can be fully extracted
                    data.extend(payload);
                    self.ack += payload_len as u32;
                    remaining_bytes -= payload_len;
                } else {
                    // current packet can only be partially extracted
                    let remaining_payload = payload.split_off(remaining_bytes);
                    data.extend_from_slice(&payload);
                    self.ack += remaining_bytes as u32;
                    self.unordered_packets.insert(self.ack, remaining_payload);
                    break;
                }
            } else {
                break; // no more packets to extract
            }
        }

        if data.is_empty() { None } else { Some(data) }
    }

    pub(super) fn increase_seq(&mut self) {
        self.seq += 1;
    }
    pub(super) fn get_seq(&self) -> SeqNum {
        self.seq
    }
    pub(super) fn increase_ack(&mut self) {
        self.ack += 1;
    }
    pub(super) fn get_ack(&self) -> SeqNum {
        self.ack
    }
    pub(super) fn get_mtu(&self) -> u16 {
        self.mtu
    }
    pub(super) fn get_last_received_ack(&self) -> SeqNum {
        self.last_received_ack
    }
    pub(super) fn change_state(&mut self, state: TcpState) {
        self.state = state;
    }
    pub(super) fn get_state(&self) -> TcpState {
        self.state
    }
    pub(super) fn update_send_window(&mut self, window: u32) {
        self.send_window = window;
    }
    pub(super) fn get_send_window(&self) -> u32 {
        self.send_window
    }
    pub(super) fn get_recv_window(&self) -> u16 {
        let mut window = self.get_available_read_buffer_size().try_into().unwrap_or(u16::MAX);
        // Elarni: without SACK, macOS counts an ACK as a duplicate only if its window is unchanged,
        // so keep the window while a gap holds the ACK still; it updates once the gap fills.
        let (ack, last) = self.advertised.get();
        if ack == self.ack && !self.unordered_packets.is_empty() {
            window = last;
        }
        self.advertised.set((self.ack, window));
        window
    }
    /// Whether the last segment we sent acknowledged less than we received.
    pub(super) fn ack_owed(&self) -> bool {
        self.advertised.get().0 != self.ack
    }
    pub(super) fn has_gap(&self) -> bool {
        !self.unordered_packets.is_empty()
    }
    pub(super) fn request_fin(&mut self) {
        self.fin_requested = true;
    }
    /// The application shut down and every byte it wrote is acknowledged.
    pub(super) fn is_fin_due(&self) -> bool {
        self.fin_requested && self.inflight_packets.is_empty()
    }
    pub(super) fn is_retransmit_exhausted(&self) -> bool {
        self.retransmit_exhausted
    }
    pub(super) fn next_retransmit_deadline(&self) -> Option<std::time::Instant> {
        self.inflight_packets.values().map(|p| p.send_time + p.retransmit_timeout).min()
    }
    pub(super) fn has_inflight_packets(&self) -> bool {
        !self.inflight_packets.is_empty()
    }
    /// The client's window is closed and no ACK is due that could open it.
    pub(super) fn is_window_closed(&self) -> bool {
        self.send_window == 0 && self.inflight_packets.is_empty()
    }
    /// When to ask the client for its closed window, while a write waits for it.
    pub(super) fn next_window_probe(&mut self, write_waits: bool) -> Option<std::time::Instant> {
        if !write_waits || !self.is_window_closed() || !matches!(self.state, TcpState::Established | TcpState::CloseWait) {
            self.window_probe = None;
            return None;
        }
        let first = (std::time::Instant::now() + self.rto, self.rto);
        Some(self.window_probe.get_or_insert(first).0)
    }
    /// Whether a window probe is due now; the next one waits twice as long.
    pub(super) fn take_due_window_probe(&mut self) -> bool {
        let now = std::time::Instant::now();
        let Some((due, wait)) = self.window_probe.as_mut().filter(|(due, _)| *due <= now) else {
            return false;
        };
        *wait = (*wait * 2).min(MAX_PROBE_INTERVAL);
        *due = now + *wait;
        true
    }
    // #[inline(always)]
    // pub(super) fn buffer_size(&self, payload_len: u16) -> u16 {
    //     match MAX_UNACK - self.inflight_packets.len() as u32 {
    //         // b if b.saturating_sub(payload_len as u32 + 64) != 0 => payload_len,
    //         // b if b < 128 && b >= 4 => (b / 2) as u16,
    //         // b if b < 4 => b as u16,
    //         // b => (b - 64) as u16,
    //         b if b >= payload_len as u32 * 2 && b > 0 => payload_len,
    //         b if b < 4 => b as u16,
    //         b => (b / 2) as u16,
    //     }
    // }

    pub(super) fn check_pkt_type(&self, tcp_header: &TcpHeader, payload: &[u8]) -> PacketType {
        let rcvd_ack = SeqNum(tcp_header.acknowledgment_number);
        let rcvd_seq = SeqNum(tcp_header.sequence_number);
        let rcvd_window = self.scale_window(tcp_header.window_size);
        let len = payload.len();
        let res = if rcvd_ack > self.seq {
            PacketType::Invalid
        } else {
            match rcvd_ack.cmp(&self.get_last_received_ack()) {
                std::cmp::Ordering::Less => PacketType::Invalid,
                std::cmp::Ordering::Equal => {
                    if self.ack - 1 == rcvd_seq && payload.len() <= 1 {
                        PacketType::KeepAlive
                    } else if !payload.is_empty() {
                        PacketType::NewPacket
                    } else if self.get_send_window() == rcvd_window && self.seq != rcvd_ack && self.is_duplicate_ack_count_exceeded() {
                        PacketType::RetransmissionRequest
                    } else {
                        PacketType::WindowUpdate
                    }
                }
                std::cmp::Ordering::Greater => {
                    if payload.is_empty() {
                        PacketType::Ack
                    } else {
                        PacketType::NewPacket
                    }
                }
            }
        };
        #[rustfmt::skip]
        log::trace!("received {{ ack = {:08X?}, seq = {:08X?}, window = {rcvd_window} }}, self {{ ack = {:08X?}, seq = {:08X?}, send_window = {} }}, len = {len}, {res:?}", rcvd_ack.0, rcvd_seq.0, self.ack.0, self.seq.0, self.get_send_window());
        res
    }

    pub(super) fn add_inflight_packet(&mut self, buf: Vec<u8>) -> std::io::Result<()> {
        if buf.is_empty() {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "Empty payload"));
        }
        let buf_len = buf.len() as u32;
        self.inflight_packets.insert(self.seq, InflightPacket::new(self.seq, buf, self.rto));
        self.seq += buf_len;
        Ok(())
    }

    pub(super) fn update_last_received_ack(&mut self, ack: SeqNum) {
        self.last_received_ack = ack;
    }

    pub(crate) fn update_inflight_packet_queue(&mut self, ack: SeqNum) {
        match self.inflight_packets.first_key_value() {
            None => return,
            Some((&seq, _)) if ack < seq => return,
            _ => {}
        }
        // Elarni: segments are kept in sequence order and do not overlap, so the one an ACK ends in
        // is the last that starts before it, and everything before the ACK leaves at once. Both were
        // a pass over every segment in flight, for each ACK.
        if let Some(seq) = self
            .inflight_packets
            .range(..ack)
            .next_back()
            .filter(|(_, p)| p.contains_seq_num(ack - 1))
            .map(|(&s, _)| s)
        {
            let mut inflight_packet = self.inflight_packets.remove(&seq).unwrap();
            let distance = ack.distance(inflight_packet.seq) as usize;
            if distance < inflight_packet.payload.len() {
                inflight_packet.payload.drain(0..distance);
                inflight_packet.seq = ack;
                self.inflight_packets.insert(ack, inflight_packet);
            }
        }
        self.inflight_packets = self.inflight_packets.split_off(&ack);
    }

    pub(crate) fn find_inflight_packet(&self, seq: SeqNum) -> Option<&InflightPacket> {
        self.inflight_packets.get(&seq)
    }

    #[must_use]
    pub(crate) fn collect_timed_out_inflight_packets(&mut self, now: std::time::Instant) -> Vec<InflightPacket> {
        let mut retransmit_list = Vec::new();

        let mut exhausted = false;
        self.inflight_packets.retain(|_, packet| {
            if packet.is_timed_out(now) {
                if packet.retransmit_count >= self.max_retransmit_count {
                    log::warn!("Packet with seq {:?} reached max retransmit count, dropping packet", packet.seq);
                    exhausted = true;
                    return false; // remove this packet
                }
                packet.retransmit_count += 1;
                packet.retransmit_timeout *= 2; // increase timeout exponentially
                packet.send_time = now;
                retransmit_list.push(packet.clone());
            }
            true // keep the packet in the inflight_packets
        });
        self.retransmit_exhausted |= exhausted;
        retransmit_list
    }

    #[allow(dead_code)]
    pub(crate) fn get_all_inflight_packets(&self) -> Vec<&InflightPacket> {
        self.inflight_packets.values().collect::<Vec<_>>()
    }

    /// New bytes that fit in min(cwnd, rwnd) beside the unacknowledged ones.
    pub(super) fn send_room(&self) -> usize {
        let limit = self.max_unacked_bytes.min(self.get_send_window());
        limit.saturating_sub(self.seq.distance(self.get_last_received_ack())) as usize
    }
}

#[derive(Debug, Clone)]
pub struct InflightPacket {
    pub seq: SeqNum,
    pub payload: Vec<u8>,
    pub send_time: std::time::Instant,
    pub retransmit_count: usize,
    pub retransmit_timeout: std::time::Duration, // current retransmission timeout
}

impl InflightPacket {
    fn new(seq: SeqNum, payload: Vec<u8>, rto: Duration) -> Self {
        Self {
            seq,
            payload,
            send_time: std::time::Instant::now(),
            retransmit_count: 0,
            retransmit_timeout: rto,
        }
    }
    pub(crate) fn contains_seq_num(&self, seq: SeqNum) -> bool {
        self.seq <= seq && seq < self.seq + self.payload.len() as u32
    }
    /// The caller reads the clock once for all packets in flight: this runs for each of them on every segment.
    pub(crate) fn is_timed_out(&self, now: std::time::Instant) -> bool {
        now.duration_since(self.send_time) >= self.retransmit_timeout
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_in_flight_packet() {
        let p = InflightPacket::new((u32::MAX - 1).into(), vec![10, 20, 30, 40, 50], RTO);

        assert!(p.contains_seq_num((u32::MAX - 1).into()));
        assert!(p.contains_seq_num(u32::MAX.into()));
        assert!(p.contains_seq_num(0.into()));
        assert!(p.contains_seq_num(1.into()));
        assert!(p.contains_seq_num(2.into()));

        assert!(!p.contains_seq_num(3.into()));
    }

    #[test]
    fn test_get_unordered_packets_with_max_bytes() {
        let mut tcb = Tcb::new(
            SeqNum(1000),
            1500,
            MAX_UNACK,
            READ_BUFFER_SIZE,
            MAX_COUNT_FOR_DUP_ACK,
            RTO,
            MAX_RETRANSMIT_COUNT,
        );

        // insert 3 consecutive packets
        tcb.add_unordered_packet(SeqNum(1000), vec![1; 500]); // seq=1000, len=500
        tcb.add_unordered_packet(SeqNum(1500), vec![2; 500]); // seq=1500, len=500
        tcb.add_unordered_packet(SeqNum(2000), vec![3; 500]); // seq=2000, len=500

        // test 1: extract up to 700 bytes
        let data = tcb.consume_unordered_packets(700).unwrap();
        assert_eq!(data.len(), 700); // extract 500 + 200
        assert_eq!(data[..500], vec![1; 500]); // the first packet
        assert_eq!(data[500..700], vec![2; 200]); // the first 200 bytes of the second packet
        assert_eq!(tcb.ack, SeqNum(1700)); // ack increased by 700
        assert_eq!(tcb.unordered_packets.len(), 2); // remaining two packets
        assert_eq!(tcb.unordered_packets.get(&SeqNum(1700)).unwrap().len(), 300); // the second packet remaining 300 bytes
        assert_eq!(tcb.unordered_packets.get(&SeqNum(2000)).unwrap().len(), 500); // the third packet unchanged

        // test 2: extract up to 800 bytes
        let data = tcb.consume_unordered_packets(800).unwrap();
        assert_eq!(data.len(), 800); // extract 300 bytes of the second packet and the third packet
        assert_eq!(data[..300], vec![2; 300]); // the remaining 300 bytes of the second packet
        assert_eq!(data[300..800], vec![3; 500]); // the third packet
        assert_eq!(tcb.ack, SeqNum(2500)); // ack increased by 800
        assert_eq!(tcb.unordered_packets.len(), 0); // no remaining packets

        // test 3: no data to extract
        let data = tcb.consume_unordered_packets(1000);
        assert!(data.is_none());
    }

    #[test]
    fn test_update_inflight_packet_queue() {
        let mut tcb = Tcb::new(
            SeqNum(1000),
            1500,
            MAX_UNACK,
            READ_BUFFER_SIZE,
            MAX_COUNT_FOR_DUP_ACK,
            RTO,
            MAX_RETRANSMIT_COUNT,
        );
        tcb.seq = SeqNum(100); // setting the initial seq

        // insert 3 consecutive packets
        tcb.add_inflight_packet(vec![1; 500]).unwrap(); // seq=100, len=500
        tcb.add_inflight_packet(vec![2; 500]).unwrap(); // seq=600, len=500
        tcb.add_inflight_packet(vec![3; 500]).unwrap(); // seq=1100, len=500

        // test 1: confirm partial packets (ack=800)
        tcb.update_inflight_packet_queue(SeqNum(800));
        assert_eq!(tcb.inflight_packets.len(), 2); // remaining two packets
        let first_packet = tcb.inflight_packets.first_key_value().unwrap().1;
        assert_eq!(first_packet.seq, SeqNum(800)); // the remaining part of the first packet
        assert_eq!(first_packet.payload.len(), 300); // remaining 300 bytes in the first packet
        let second_packet = tcb.inflight_packets.last_key_value().unwrap().1;
        assert_eq!(second_packet.seq, SeqNum(1100)); // no change in the second packet

        // test 2: confirm all packets (ack=2000)
        tcb.update_inflight_packet_queue(SeqNum(2000));
        assert_eq!(tcb.inflight_packets.len(), 0); // all packets are acknowledged
    }

    // Elarni: an ACK before the queue, on a segment boundary and inside a segment, across the wrap of
    // the sequence space.
    #[test]
    fn test_update_inflight_packet_queue_boundaries() {
        let mut tcb = Tcb::new(
            SeqNum(1000),
            1500,
            MAX_UNACK,
            READ_BUFFER_SIZE,
            MAX_COUNT_FOR_DUP_ACK,
            RTO,
            MAX_RETRANSMIT_COUNT,
        );
        tcb.seq = SeqNum(u32::MAX - 499);
        tcb.add_inflight_packet(vec![1; 500]).unwrap(); // ends where the sequence space wraps
        tcb.add_inflight_packet(vec![2; 500]).unwrap(); // seq=0
        tcb.add_inflight_packet(vec![3; 500]).unwrap(); // seq=500
        let queue = |tcb: &Tcb| tcb.inflight_packets.values().map(|p| (p.seq, p.payload.len())).collect::<Vec<_>>();
        let all = vec![(SeqNum(u32::MAX - 499), 500), (SeqNum(0), 500), (SeqNum(500), 500)];

        tcb.update_inflight_packet_queue(SeqNum(u32::MAX - 600));
        assert_eq!(queue(&tcb), all);
        tcb.update_inflight_packet_queue(SeqNum(u32::MAX - 499));
        assert_eq!(queue(&tcb), all);

        tcb.update_inflight_packet_queue(SeqNum(0));
        assert_eq!(queue(&tcb), all[1..]);

        tcb.update_inflight_packet_queue(SeqNum(700));
        assert_eq!(queue(&tcb), vec![(SeqNum(700), 300)]);
        assert_eq!(tcb.inflight_packets[&SeqNum(700)].payload, vec![3; 300]);
    }

    #[test]
    fn test_update_inflight_packet_queue_cumulative_ack() {
        let mut tcb = Tcb::new(
            SeqNum(1000),
            1500,
            MAX_UNACK,
            READ_BUFFER_SIZE,
            MAX_COUNT_FOR_DUP_ACK,
            RTO,
            MAX_RETRANSMIT_COUNT,
        );
        tcb.seq = SeqNum(1000);

        // Insert 3 consecutive packets
        tcb.add_inflight_packet(vec![1; 500]).unwrap(); // seq=1000, len=500
        tcb.add_inflight_packet(vec![2; 500]).unwrap(); // seq=1500, len=500
        tcb.add_inflight_packet(vec![3; 500]).unwrap(); // seq=2000, len=500

        // Emulate cumulative ACK: ack=2500
        tcb.update_inflight_packet_queue(SeqNum(2500));
        assert_eq!(tcb.inflight_packets.len(), 0); // all packets should be removed
    }

    #[test]
    fn test_retransmit_with_exponential_backoff() {
        let rto = Duration::from_millis(20);
        let mut tcb = Tcb::new(
            SeqNum(1000),
            1500,
            MAX_UNACK,
            READ_BUFFER_SIZE,
            MAX_COUNT_FOR_DUP_ACK,
            rto,
            MAX_RETRANSMIT_COUNT,
        );

        tcb.add_inflight_packet(vec![1; 500]).unwrap();

        // Simulate retransmission timeouts
        for i in 0..MAX_RETRANSMIT_COUNT {
            // Simulate a timeout for the first packet
            let timeout = tcb.inflight_packets.values().next().unwrap().retransmit_timeout + std::time::Duration::from_millis(10);
            println!("timeout: {timeout:?}");
            std::thread::sleep(timeout);

            let packets = tcb.collect_timed_out_inflight_packets(std::time::Instant::now());
            assert_eq!(packets.len(), 1);
            let packet = &packets[0];
            assert_eq!(packet.retransmit_count, i + 1);
            assert!(packet.retransmit_timeout > rto);
        }

        // The last retransmission has its timeout too.
        assert!(tcb.collect_timed_out_inflight_packets(std::time::Instant::now()).is_empty());
        assert!(!tcb.is_retransmit_exhausted() && tcb.inflight_packets.len() == 1);
        std::thread::sleep(tcb.inflight_packets.values().next().unwrap().retransmit_timeout);

        assert!(tcb.collect_timed_out_inflight_packets(std::time::Instant::now()).is_empty());
        assert!(tcb.is_retransmit_exhausted() && tcb.inflight_packets.is_empty());
    }

    // Every segment checks all packets in flight, up to 128 KiB of them; each used to read the clock for itself.
    #[test]
    fn one_clock_reading_decides_for_all_packets_in_flight() {
        let mut tcb = Tcb::new(
            SeqNum(1000),
            1500,
            MAX_UNACK,
            READ_BUFFER_SIZE,
            MAX_COUNT_FOR_DUP_ACK,
            RTO,
            MAX_RETRANSMIT_COUNT,
        );
        for _ in 0..3 {
            tcb.add_inflight_packet(vec![1; 500]).unwrap();
        }
        let last = tcb.inflight_packets.values().map(|p| p.send_time).max().unwrap();
        let first = tcb.inflight_packets.values().map(|p| p.send_time).min().unwrap();

        assert!(
            tcb.collect_timed_out_inflight_packets(first + RTO - Duration::from_nanos(1))
                .is_empty()
        );
        let now = last + RTO;
        let resent = tcb.collect_timed_out_inflight_packets(now);
        assert_eq!(resent.len(), 3);
        assert!(resent.iter().all(|p| p.send_time == now && p.retransmit_count == 1));
        assert_eq!(tcb.next_retransmit_deadline(), Some(now + 2 * RTO));
        // A clock read before a packet was sent is no timeout.
        assert!(tcb.collect_timed_out_inflight_packets(first).is_empty());
    }
}
