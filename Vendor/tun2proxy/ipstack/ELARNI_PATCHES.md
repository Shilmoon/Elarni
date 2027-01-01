# Elarni ipstack patch

Library source from narrowlink/ipstack tag `v.1.0.1`, commit
`a343ea8c696e761acce8dbcd6687c862ecd8aacd` (Apache-2.0; see LICENSE).
The upstream example-only Windows DLL installer and example programs are not
part of this library copy, nor are their dev-dependencies and the criterion
benchmark harness, so the remaining upstream and local unit tests run from the
Elarni workspace (`scripts/check-tests rust`).

Local repair: preserve a UDP write as one datagram and fragment its IP packet
at the configured MTU instead of returning a short write that splits the
application message. Input accepts complete offloaded IP packets and reassembles
fragments using the existing etherparse dependency. Incomplete datagrams are
limited to 64 entries and 60 seconds; overlaps are rejected and Stop drops state.
The existing LiveTunnelChecks fixture checks exact IPv4/IPv6 SOCKS/VLESS traffic
through the C and Swift packet bridge, including out-of-order input fragments,
admission, expiry and restart cleanup.

Local TCP repairs (`src/stream/tcp.rs`, `src/stream/tcb.rs`, tests in
`src/stream/tcp_tests.rs`):
- The SYN-ACK announces the MSS the MTU allows, segments respect the client's
  MSS, and the send limit is 128 KiB, the receive limit 64 KiB (16 KiB capped one
  stream at 16 KiB per TUN round trip). The SYN-ACK answers a client's window
  scale option (RFC 7323) with shift 0, so the client's window, kept as a u32
  scaled by its shift, can pass 64 KiB; ours stays unscaled. A segment copies
  only its own bytes: each segment of an 8 KiB write held its own copy of the
  rest of the write (3.3 times the data) while it waited in the output queue.
- A repeated SYN while the SYN-ACK is unanswered gets the SYN-ACK again; a lost
  one left the client waiting for its connect timeout.
- Bytes queued for the application but not yet read close the receive window,
  and a read that reopens half of it sends a window update. Before, every upload
  byte was ACKed into an unbounded queue while the proxy side did not read.
- In-order data is ACKed every second segment (RFC 1122): the first one waits
  only while another segment of the flow is already queued, and the stream's task
  sends it before it waits for input, so no timer delays an ACK. Out-of-order,
  gap-filling, duplicate and window-limited segments are ACKed at once, so a gap
  still produces duplicate ACKs; out-of-order and partly overlapping segments are
  kept or trimmed instead of dropped.
  While a gap holds the ACK still, those ACKs repeat the last window: without SACK,
  macOS counts an ACK as a duplicate only if its window is unchanged.
- A timer retransmits the oldest unacknowledged segment (RTO 200 ms, doubling,
  5 retries, each with its full timeout, then RST). Retransmission used to run only
  when the client sent another packet, so a lost last segment hung the transfer.
  A write made while nothing was in flight wakes the stream's task to set the timer.
- While a write waits for a closed window and nothing is in flight, the same timer
  asks for the window (RFC 9293 3.8.6.1) as Linux does: an ACK without data, one
  sequence number back, which the client must answer. The first goes out after one
  RTO, the wait doubles up to 60 s and starts again once the window opens. Without
  it a lost window update stopped the download until the idle timeout. A waiting
  write is woken only when there is room, so the answers do not extend that timeout.
- A client FIN, with or without data, ends the application's read and leaves its
  write open; our FIN follows the application's shutdown once its data is
  acknowledged. A FIN with data used to be ignored, and the session closed
  without waiting for the application's reply.
- Writes wait for the end of the handshake; one right after accept used to go
  out ahead of the SYN-ACK, which then carried a sequence number past the data.
- A client RST wakes pending reads and writes and ends the session. A resent
  FIN in LAST_ACK carries the FIN's own sequence number.
- When the application closes first, the client's FIN (also one carrying data)
  is acknowledged and ends the pending read; before, TIME_WAIT left that read
  asleep until the idle timeout (600 s in tun2proxy). Our FIN is resent in
  FIN_WAIT_1 as in LAST_ACK, and both states leave only on the ACK of that FIN.
  FIN_WAIT_1 now processes payload before checking FIN, requires `incoming_ack == seq`
  and in-order `incoming_seq + len == ack` before advancing to FIN_WAIT_2 / TIME_WAIT
  (or LAST_ACK on simultaneous close), and handles piggybacked DATA+FIN.
  CLOSE_WAIT acknowledges a resent client FIN.
- Segments without ACK (after RST and SYN-retransmit handling) and segments classified
  as `PacketType::Invalid` are discarded before updating duplicate-ACK counts or
  pruning the in-flight retransmit queue.
- Each `IpStackUdpStream` uses a bounded 64-packet receive channel (`try_send` tail-drop
  on overflow) so a stalled UDP consumer cannot grow per-flow memory without bound.
- A read takes every queued segment that fits, not one, so the proxy writes an
  upload in up to 8 KiB instead of one system call per segment. Per-packet log
  lines format their sequence numbers only when the line is logged.
- Dropping a stream whose task still runs signals the task and returns; it used
  to wait in place (`block_in_place`), which moved a runtime worker to a new
  thread for every stream dropped early, as in a reconnect storm.

- A segment of a connection the stack does not have is reset at the sequence
  number it acknowledges (RFC 9293 3.10.7.1); the reset carried a new control
  block's random number, which an established client ignores. A stream dropped
  with its connection open resets the client (the abort of RFC 9293 3.10.5):
  tun2proxy drops one when the proxy port refuses the connection or the session
  limit is reached, after the SYN-ACK went out, and the client then waited for a
  reply until its own timeout.

Local session repairs (`src/lib.rs`, `src/stream/udp.rs`, tests in
`src/stream/tcp_tests.rs` and `src/stream/udp.rs`): a packet for a session that
ended while its removal is still queued starts a new session, and the queued
removal leaves that new session alone; the packet used to be dropped, so a DNS
query sent from the port of the previous one right after its answer was lost. A
UDP datagram's size is computed instead of serialized for the MTU check.

Local device repair (`src/lib.rs`, test in `src/stream/tcp_tests.rs`): packets go
to the device from their own task over `tokio::io::split`, so a device write
waiting for room (the packet bridge's full output queue) no longer stops the
stack reading its input, which the bridge then dropped. While that write waits, UDP and
ICMP packets beyond 1024 queued, or 1,536,000 bytes of them, are dropped like a full
TUN queue drops them, since their senders never wait and a tunnel that stopped reading
grew the queue without bound; TCP packets stay queued, bounded by each connection's window.
A device read that reaches EOF or fails ends the stack, so `accept` returns
`AcceptError` and its user learns the device is gone; EOF used to be parsed as an
empty packet on every turn of the loop, and a read error only skipped reads until
another event woke it. An interrupted read (`ErrorKind::Interrupted`) is retried.
A read shorter than the packet-information prefix is skipped instead of slicing
past its end.

`IpStackUdpStream::replier` (`src/stream/udp.rs`, tests there) hands out an
`IpStackUdpReplier` (exported), whose `send_from` sends a datagram to the
stream's local socket from a given sender instead of the stream's peer, also
after the stream is dropped: tun2proxy relays every destination of an app socket
over one SOCKS5 association and delivers each relayed reply through the replier,
from the host the relay names, also after the stream of the socket's first
destination has ended. A sender of the other address family is an error; the
packet builder had `unreachable!()` there. The replier holds the local address,
the packet sender and the MTU; the stream's writes go through the replier's
packet builder, so there is one builder. `IpStackUdpStream::recv_datagram`
returns `Ok(Some(0))` for zero-length UDP datagrams and `Ok(None)` only when
the stream closes, so empty keepalives are relayed instead of ending the stream.

An idle `IpStackTcpStream` keeps no segment that its reader has read to the end
(`poll_read`, `src/stream/tcp.rs`).

`TcpConfig.close_wait_timeout` is removed: nothing read it.

`Cargo.toml` asks for etherparse 0.20.4 or newer, the first release with the fix
for RUSTSEC-2026-0596, so a regenerated or updated lockfile cannot pick 0.20.3.

`Tcb::collect_timed_out_inflight_packets` (`src/stream/tcb.rs`, test
`one_clock_reading_decides_for_all_packets_in_flight` there) takes the time from
its caller, which reads the clock once per received segment, and not at all when
nothing is in flight; it read it again for every packet in flight.
