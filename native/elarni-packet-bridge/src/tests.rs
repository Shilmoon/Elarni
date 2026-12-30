use super::*;
use std::io::ErrorKind;
use std::pin::Pin;
use std::sync::atomic::AtomicUsize;
use std::task::{Context, Poll, Wake, Waker};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

fn packet(version: u8, payload: usize) -> Vec<u8> {
    let header = if version == 4 { 20 } else { 40 };
    let mut bytes = vec![0; header + payload];
    bytes[0] = if version == 4 { 0x45 } else { 0x60 };
    if version == 4 {
        bytes[2..4].copy_from_slice(&((header + payload) as u16).to_be_bytes());
    } else {
        bytes[4..6].copy_from_slice(&(payload as u16).to_be_bytes());
    }
    bytes[header..].fill(0xAB);
    bytes
}

#[test]
fn framing_waits_for_split_ipv4_and_ipv6_headers_and_payloads() {
    for version in [4, 6] {
        let bytes = packet(version, 13);
        for split in 0..bytes.len() {
            let mut frames = FrameAssembler::new(1280, 4);
            assert_eq!(frames.ingest(&bytes[..split]).unwrap(), split);
            assert!(frames.front().is_none(), "version {version}, split {split}");
            frames.ingest(&bytes[split..]).unwrap();
            assert_eq!(frames.pop(), Some(bytes.clone()));
            assert!(frames.pop().is_none());
        }
    }
}

#[test]
fn framing_preserves_coalesced_packets_and_an_incomplete_tail() {
    let first = packet(4, 3);
    let second = packet(6, 7);
    let third = packet(4, 1);
    let mut frames = FrameAssembler::new(1280, 3);
    frames
        .ingest(&[first.as_slice(), &second, &third[..3]].concat())
        .unwrap();
    assert_eq!(frames.pop(), Some(first));
    assert_eq!(frames.pop(), Some(second));
    assert!(frames.front().is_none());
    frames.ingest(&third[3..]).unwrap();
    assert_eq!(frames.pop(), Some(third));
}

#[test]
fn invalid_versions_lengths_and_truncated_frames_are_rejected() {
    let mut bad_header = packet(4, 0);
    bad_header[0] = 0x44;
    let mut short_length = packet(4, 0);
    short_length[3] = 19;
    let mut truncated_v6 = packet(6, 0);
    truncated_v6[5] = 1;
    for bytes in [
        vec![],
        vec![0x70],
        vec![0x45, 0, 0],
        bad_header,
        short_length,
        truncated_v6,
    ] {
        assert!(
            validate_packet(&bytes, 1280).is_err(),
            "invalid frame: {bytes:?}"
        );
    }
    for version in [4, 6] {
        let mut bytes = packet(version, 0);
        assert!(validate_packet(&bytes, 1280).is_ok());
        bytes.push(0);
        assert_eq!(
            validate_packet(&bytes, 1280).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
    }
}

#[test]
fn packet_pending_buffer_limits_fail_and_a_full_queue_drops_without_losing_queued_packets() {
    let at_limit = packet(4, 12);
    let oversized = packet(4, 13);
    assert!(validate_packet(&at_limit, 32).is_ok());
    assert!(validate_packet(&oversized, 32).is_err());
    assert!(FrameAssembler::new(32, 1).ingest(&oversized).is_err());
    assert!(FrameAssembler::new(32, 1).ingest(&[0; 65]).is_err());

    // A burst beyond the queue is congestion: drop that packet, keep the tunnel.
    let mut frames = FrameAssembler::new(32, 1);
    frames.ingest(&at_limit).unwrap();
    assert_eq!(frames.ingest(&at_limit).unwrap(), at_limit.len());
    assert_eq!(frames.dropped(), 1);
    assert_eq!(frames.pop(), Some(at_limit.clone()));
    assert_eq!(frames.pop(), None);
    frames.ingest(&at_limit).unwrap();
    assert_eq!(frames.pop(), Some(at_limit));
}

#[derive(Default)]
struct WakeCounter(AtomicUsize);
impl Wake for WakeCounter {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn device_wakes_on_input_preserves_partial_reads_and_reports_eof() {
    let (sender, receiver) = mpsc::channel(1);
    let output = Arc::new(Mutex::new(FrameAssembler::new(1280, 2)));
    let mut device = PacketDevice::new(receiver, Arc::default(), output, Arc::default());
    let counter = Arc::new(WakeCounter::default());
    let waker = Waker::from(counter.clone());
    let mut context = Context::from_waker(&waker);
    let mut storage = [0; 3];
    let mut buffer = ReadBuf::new(&mut storage);
    assert!(
        Pin::new(&mut device)
            .poll_read(&mut context, &mut buffer)
            .is_pending()
    );
    sender.try_send(vec![1, 2, 3, 4, 5]).unwrap();
    assert!(counter.0.load(Ordering::SeqCst) > 0);
    assert!(matches!(
        Pin::new(&mut device).poll_read(&mut context, &mut buffer),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(buffer.filled(), [1, 2, 3]);
    buffer.clear();
    assert!(matches!(
        Pin::new(&mut device).poll_read(&mut context, &mut buffer),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(buffer.filled(), [4, 5]);
    drop(sender);
    buffer.clear();
    assert!(matches!(
        Pin::new(&mut device).poll_read(&mut context, &mut buffer),
        Poll::Ready(Ok(()))
    ));
    assert!(buffer.filled().is_empty());
}

// A full output queue dropped the stack's packets; 64 parallel downloads lost thousands and
// their synchronized retransmissions overflowed it again until the connections reset.
#[test]
fn device_waits_for_room_instead_of_dropping_and_propagates_framing_errors() {
    let (_sender, receiver) = mpsc::channel(1);
    let output = Arc::new(Mutex::new(FrameAssembler::new(1280, 1)));
    let mut device = PacketDevice::new(receiver, Arc::default(), output.clone(), Arc::default());
    let wakes = Arc::new(WakeCounter::default());
    let waker = Waker::from(wakes.clone());
    let mut context = Context::from_waker(&waker);
    let first = packet(6, 2);
    let second = packet(4, 3);
    assert!(
        matches!(Pin::new(&mut device).poll_write(&mut context, &first), Poll::Ready(Ok(n)) if n == first.len())
    );
    assert!(
        Pin::new(&mut device)
            .poll_write(&mut context, &second)
            .is_pending()
    );
    assert_eq!(wakes.0.load(Ordering::SeqCst), 0);
    assert_eq!(output.lock().unwrap().pop(), Some(first));
    assert_eq!(
        wakes.0.load(Ordering::SeqCst),
        1,
        "receiving made room but left the writer asleep"
    );
    assert!(
        matches!(Pin::new(&mut device).poll_write(&mut context, &second), Poll::Ready(Ok(n)) if n == second.len())
    );
    assert_eq!(output.lock().unwrap().pop(), Some(second));
    assert_eq!(output.lock().unwrap().dropped(), 0);

    let (_sender, receiver) = mpsc::channel(1);
    let mut device = PacketDevice::new(
        receiver,
        Arc::default(),
        Arc::new(Mutex::new(FrameAssembler::new(1280, 1))),
        Arc::default(),
    );
    assert!(
        matches!(Pin::new(&mut device).poll_write(&mut context, &[0x70]), Poll::Ready(Err(e)) if e.kind() == ErrorKind::InvalidData)
    );
}

#[test]
fn ingress_overflow_drops_the_packet_and_keeps_the_bridge_running() {
    // Hold the receiver instead of starting a native worker: capacity is deterministic.
    let (input, mut receiver) = mpsc::channel(1);
    let mut bridge = held_bridge(input, Arc::default(), SUBMIT_WAIT);
    let bytes = packet(6, 8);
    // Live stack-owned bridge and packet remain valid for each exported call.
    unsafe {
        assert_eq!(
            elarni_packet_bridge_submit(&mut bridge, bytes.as_ptr(), bytes.len()),
            ElarniPacketStatus::Ok
        );
        assert_eq!(
            elarni_packet_bridge_submit(&mut bridge, bytes.as_ptr(), bytes.len()),
            ElarniPacketStatus::QueueOverflow
        );
        assert_eq!(
            elarni_packet_bridge_state(&bridge),
            ElarniPacketState::Running
        );
        assert!(!bridge.cancellation.is_cancelled());
        assert_eq!(receiver.try_recv().unwrap(), bytes);
        assert!(receiver.try_recv().is_err());
        assert_eq!(
            elarni_packet_bridge_submit(&mut bridge, bytes.as_ptr(), bytes.len()),
            ElarniPacketStatus::Ok
        );
        assert_eq!(receiver.try_recv().unwrap(), bytes);
        bridge.output.lock().unwrap().ingest(&bytes).unwrap();
        bridge.output.lock().unwrap().ingest(&bytes).unwrap();
        let mut counters = ElarniPacketCounters::default();
        assert_eq!(
            elarni_packet_bridge_counters(&bridge, &mut counters),
            ElarniPacketStatus::Ok
        );
        // One ingress and one egress drop.
        assert_eq!((counters.packets_in, counters.overflows), (2, 2));
    }
}

#[test]
fn stop_joins_worker_even_after_it_publishes_stopped() {
    let (input, _receiver) = mpsc::channel(1);
    let (release, wait) = std::sync::mpsc::channel();
    let worker = thread::spawn(move || wait.recv().unwrap());
    let mut bridge = held_bridge(input, Arc::default(), SUBMIT_WAIT);
    bridge.state = Arc::new(AtomicU8::new(ElarniPacketState::Stopped as u8));
    bridge.thread = Mutex::new(Some(worker));
    let finish = thread::spawn(move || {
        thread::sleep(Duration::from_millis(20));
        release.send(()).unwrap();
    });
    let status = unsafe { elarni_packet_bridge_stop(&mut bridge) };
    finish.join().unwrap();
    assert_eq!(status, ElarniPacketStatus::Ok);
    assert!(
        bridge.thread.lock().unwrap().is_none(),
        "stop left its worker unjoined"
    );
}

#[test]
fn worker_shutdown_preserves_latched_failure() {
    let bridge = started(elarni_packet_bridge_new(10809, 1500, 1, 1, 1, 1500));
    unsafe {
        assert_eq!(
            elarni_packet_bridge_state(bridge),
            ElarniPacketState::Running
        );
        // Model the failure latched by submit before cancelling a live worker.
        (*bridge)
            .state
            .store(ElarniPacketState::Failed as u8, Ordering::Release);
        (*bridge).cancellation.cancel();
        let status = elarni_packet_bridge_stop(bridge);
        let state = elarni_packet_bridge_state(bridge);
        elarni_packet_bridge_free(bridge);
        assert_eq!(status, ElarniPacketStatus::Ok);
        assert_eq!(state, ElarniPacketState::Failed);
    }
}

// Checks that `bridge` was created and waits until it has left Starting.
fn started(bridge: *mut ElarniPacketBridge) -> *mut ElarniPacketBridge {
    assert!(!bridge.is_null());
    let deadline = Instant::now() + Duration::from_secs(5);
    while unsafe { elarni_packet_bridge_state(bridge) } == ElarniPacketState::Starting
        && Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(1));
    }
    bridge
}

fn started_bridge(port: u16) -> *mut ElarniPacketBridge {
    started(elarni_packet_bridge_new(port, 1500, 4, 4, 8, 1500))
}

fn wait_in_thread(bridge: *mut ElarniPacketBridge) -> JoinHandle<(ElarniPacketStatus, Duration)> {
    // Raw pointers are not Send; the bridge outlives the thread that waits on it.
    let address = bridge as usize;
    thread::spawn(move || {
        let started = Instant::now();
        let status =
            unsafe { elarni_packet_bridge_wait(address as *const ElarniPacketBridge, 10_000) };
        (status, started.elapsed())
    })
}

// A worker that ends on its own (here: cancelled without a stop call) must wake an idle reader at
// once; otherwise the reader sleeps through its whole timeout and the exit goes unnoticed.
#[test]
fn worker_exit_wakes_an_idle_reader_without_a_stop_call() {
    let bridge = unsafe { Box::from_raw(started_bridge(10809)) };
    let (sleeping, waiter_sleeping) = std::sync::mpsc::channel();
    let (status, waited) = thread::scope(|scope| {
        let waiting = scope.spawn(|| {
            let started = Instant::now();
            let status = wait_for_output(&bridge, Duration::from_secs(10), || {
                let _ = sleeping.send(());
            });
            (status, started.elapsed())
        });
        // The waiter signals once it found nothing on a running bridge, with the output lock held,
        // and lets go of the lock only inside the condvar wait. The worker's wake takes that lock
        // first, so it comes after the waiter sleeps: only the wake, not a late look at the state,
        // ends the wait.
        waiter_sleeping
            .recv_timeout(Duration::from_secs(5))
            .expect("the reader never went to sleep on the running bridge");
        bridge.cancellation.cancel();
        waiting.join().unwrap()
    });
    let _ = stop_bridge(&bridge);
    assert_eq!(status, ElarniPacketStatus::Stopped);
    assert!(
        waited < Duration::from_secs(5),
        "reader slept through worker exit"
    );
}

// A caller waiting for output sleeps until the stack has a packet for it, instead of polling
// receive, and a stop wakes it.
#[test]
fn wait_sleeps_until_output_arrives_or_the_bridge_stops() {
    // The kernel completes the SOCKS connection from the backlog; the stack answers the SYN itself.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let bridge = started_bridge(listener.local_addr().unwrap().port());
    unsafe {
        let started = Instant::now();
        assert_eq!(
            elarni_packet_bridge_wait(bridge, 50),
            ElarniPacketStatus::Empty
        );
        assert!(started.elapsed() >= Duration::from_millis(50));
        let waiting = wait_in_thread(bridge);
        thread::sleep(Duration::from_millis(20));
        let syn = tcp_syn([10, 0, 0, 2], [192, 0, 2, 10], 40_000, 80);
        assert_eq!(
            elarni_packet_bridge_submit(bridge, syn.as_ptr(), syn.len()),
            ElarniPacketStatus::Ok
        );
        let (status, waited) = waiting.join().unwrap();
        assert_eq!(status, ElarniPacketStatus::Ok);
        assert!(
            waited < Duration::from_secs(5),
            "the waiter slept through the reply"
        );
        // A queued packet answers at once and stays queued for receive.
        assert_eq!(
            elarni_packet_bridge_wait(bridge, 10_000),
            ElarniPacketStatus::Ok
        );
        let mut written = 0;
        assert_eq!(
            elarni_packet_bridge_receive(bridge, ptr::null_mut(), 0, &mut written),
            ElarniPacketStatus::BufferTooSmall
        );
        elarni_packet_bridge_free(bridge);
    }

    let bridge = started_bridge(listener.local_addr().unwrap().port());
    let waiting = wait_in_thread(bridge);
    thread::sleep(Duration::from_millis(20));
    unsafe {
        assert_eq!(elarni_packet_bridge_stop(bridge), ElarniPacketStatus::Ok);
        let (status, waited) = waiting.join().unwrap();
        assert_eq!(status, ElarniPacketStatus::Stopped);
        assert!(
            waited < Duration::from_secs(5),
            "stop did not wake the waiter"
        );
        assert_eq!(
            elarni_packet_bridge_wait(bridge, 10_000),
            ElarniPacketStatus::Stopped
        );
        elarni_packet_bridge_free(bridge);
    }
}

fn checksum(parts: &[&[u8]]) -> [u8; 2] {
    let mut sum = 0u32;
    for pair in parts.concat().chunks(2) {
        sum += u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]));
    }
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    (!(sum as u16)).to_be_bytes()
}

fn tcp_syn(source: [u8; 4], destination: [u8; 4], source_port: u16, port: u16) -> Vec<u8> {
    tcp_segment(source, destination, source_port, port, (1, 0), 0x02)
}

fn tcp_segment(
    source: [u8; 4],
    destination: [u8; 4],
    source_port: u16,
    port: u16,
    (sequence, acknowledged): (u32, u32),
    flags: u8,
) -> Vec<u8> {
    let mut tcp = vec![0; 20];
    tcp[0..2].copy_from_slice(&source_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&port.to_be_bytes());
    tcp[4..8].copy_from_slice(&sequence.to_be_bytes());
    tcp[8..12].copy_from_slice(&acknowledged.to_be_bytes());
    tcp[12] = 5 << 4;
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&65_535u16.to_be_bytes());
    let pseudo = [&source[..], &destination[..], &[0, 6, 0, 20]].concat();
    let sum = checksum(&[&pseudo, &tcp]);
    tcp[16..18].copy_from_slice(&sum);
    let mut ip = vec![0x45, 0, 0, 40, 0, 1, 0x40, 0, 64, 6, 0, 0];
    ip.extend_from_slice(&source);
    ip.extend_from_slice(&destination);
    let sum = checksum(&[&ip]);
    ip[10..12].copy_from_slice(&sum);
    [ip, tcp].concat()
}

// The stack holds what a connection sent until the proxy takes it, for each of 256 connections, inside the 52 MB an
// iOS extension may use. The window is that bound, and larger packets fill it: 64 KiB grew a burst of 200 uploads by 5 MB.
#[test]
fn a_connection_may_send_32_kib_ahead_of_the_proxy() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let bridge = started(elarni_packet_bridge_new(port, 4064, 4, 4, 8, 4064));
    let syn = tcp_syn([10, 0, 0, 2], [192, 0, 2, 10], 40_000, 443);
    let (mut packet, mut written) = ([0; 4064], 0);
    unsafe {
        assert_eq!(
            elarni_packet_bridge_submit(bridge, syn.as_ptr(), syn.len()),
            ElarniPacketStatus::Ok
        );
        assert_eq!(
            elarni_packet_bridge_wait(bridge, 5000),
            ElarniPacketStatus::Ok
        );
        assert_eq!(
            elarni_packet_bridge_receive(bridge, packet.as_mut_ptr(), packet.len(), &mut written),
            ElarniPacketStatus::Ok
        );
        elarni_packet_bridge_free(bridge);
    }
    assert_eq!(packet[33] & 0x12, 0x12, "not a SYN-ACK");
    assert_eq!(u16::from_be_bytes([packet[34], packet[35]]), 32 * 1024);
}

// A server that speaks first (SSH, SMTP, FTP) may have its greeting arrive with the SOCKS reply, in
// one read. The handshake kept those bytes and the client waited for a greeting that never came.
#[test]
fn bytes_that_arrive_with_the_socks_reply_reach_the_client() {
    use std::io::{Read, Write};
    const GREETING: &[u8] = b"SSH-2.0-server\r\n";
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let server = thread::spawn(move || {
        let (mut stream, _) = accept_within(&listener, Duration::from_secs(10)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut header = [0; 2];
        stream.read_exact(&mut header).unwrap();
        stream
            .read_exact(&mut vec![0; usize::from(header[1])])
            .unwrap();
        stream.write_all(&[5, 0]).unwrap();
        // CONNECT to an IPv4 address.
        stream.read_exact(&mut [0; 10]).unwrap();
        // One write, so one read returns the reply and the greeting together.
        stream
            .write_all(&[&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0][..], GREETING].concat())
            .unwrap();
        let _ = wait.recv_timeout(Duration::from_secs(10));
    });
    let bridge = started(elarni_packet_bridge_new(port, 1500, 4, 4, 8, 1500));
    let (client, target) = ([10, 0, 0, 2], [192, 0, 2, 10]);
    let mut data = Vec::new();
    unsafe {
        let deadline = Instant::now() + Duration::from_secs(5);
        let syn = tcp_syn(client, target, 40_000, 22);
        assert_eq!(
            elarni_packet_bridge_submit(bridge, syn.as_ptr(), syn.len()),
            ElarniPacketStatus::Ok
        );
        let mut packet = vec![0; 1500];
        while data.is_empty() && Instant::now() < deadline {
            let mut written = 0;
            if elarni_packet_bridge_receive(bridge, packet.as_mut_ptr(), packet.len(), &mut written)
                != ElarniPacketStatus::Ok
            {
                thread::sleep(Duration::from_millis(1));
                continue;
            }
            let segment = &packet[20..written];
            if segment[13] & 0x12 == 0x12 {
                // The SYN-ACK: finish the handshake so the stack may send data.
                let theirs = u32::from_be_bytes(segment[4..8].try_into().unwrap());
                let ack = tcp_segment(
                    client,
                    target,
                    40_000,
                    22,
                    (2, theirs.wrapping_add(1)),
                    0x10,
                );
                assert_eq!(
                    elarni_packet_bridge_submit(bridge, ack.as_ptr(), ack.len()),
                    ElarniPacketStatus::Ok
                );
            }
            data.extend_from_slice(&segment[usize::from(segment[12] >> 4) * 4..]);
        }
        elarni_packet_bridge_free(bridge);
    }
    release.send(()).unwrap();
    server.join().unwrap();
    assert_eq!(data, GREETING);
}

/// What the one bad connection does while the others ask for their answer.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Bad {
    /// Its server never answers the CONNECT.
    Unanswered,
    /// It downloads without a pause.
    Flood,
    /// Its server floods and the app takes nothing.
    Unread,
}

// Every connection of the tunnel runs on one worker thread, so none may hold it: beside one that is slow,
// stalled or busy, each of the 255 others still opens and gets its answer.
#[test]
fn one_bad_connection_among_256_holds_up_no_other() {
    use std::io::{Read, Write};
    const ANSWER: &[u8] = b"answer";
    const BAD_PORT: u16 = 40_000;
    for bad in [Bad::Unanswered, Bad::Flood, Bad::Unread] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        // The proxy's ends of the connections that are done, reset together before the bridge closes its own: a plain
        // close leaves 256 local ports in TIME_WAIT, and a Mac has 16,384 of them.
        let done = Arc::new(Mutex::new(Vec::new()));
        let server_done = done.clone();
        let server = thread::spawn(move || {
            let mut open = Vec::new();
            while open.len() < 256 {
                let Ok((mut stream, _)) = accept_within(&listener, Duration::from_secs(10)) else {
                    break; // the assertion below says which connections are missing
                };
                let done = server_done.clone();
                open.push(thread::spawn(move || -> std::io::Result<()> {
                    socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO))?;
                    stream.set_read_timeout(Some(Duration::from_secs(60)))?;
                    let mut header = [0; 2];
                    stream.read_exact(&mut header)?;
                    stream.read_exact(&mut vec![0; usize::from(header[1])])?;
                    stream.write_all(&[5, 0])?;
                    let mut connect = [0; 10];
                    stream.read_exact(&mut connect)?;
                    let is_bad = connect[8..] == 1u16.to_be_bytes();
                    if !(is_bad && bad == Bad::Unanswered) {
                        stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;
                        if is_bad {
                            loop {
                                stream.write_all(&[0; 65_536])?; // until the bridge closes it
                            }
                        }
                        stream.write_all(ANSWER)?;
                    }
                    done.lock().unwrap().push(stream);
                    Ok(())
                }));
            }
            open
        });
        let bridge = started(elarni_packet_bridge_new(port, 1500, 256, 4, 96, 1500));
        let (client, target) = ([10, 0, 0, 2], [192, 0, 2, 10]);
        // This app sends a packet once, so one that found the queue full goes again.
        let send = |packet: Vec<u8>| unsafe {
            while elarni_packet_bridge_submit(bridge, packet.as_ptr(), packet.len())
                == ElarniPacketStatus::QueueOverflow
            {}
        };
        let remote = |source: u16| if source == BAD_PORT { 1 } else { 2 };
        let mut answered = std::collections::HashSet::new();
        let mut bad_bytes = 0;
        let mut opened = 0;
        send(tcp_syn(client, target, BAD_PORT, 1));
        let begun = Instant::now();
        let mut packet = vec![0; 1500];
        while answered.len() < 255 && begun.elapsed() < Duration::from_secs(20) {
            // At most 64 wait for their answer, since the proxy's listener holds 128 connections on macOS.
            while (bad == Bad::Unanswered || bad_bytes > 0)
                && opened < 255
                && usize::from(opened) < answered.len() + 64
            {
                opened += 1;
                send(tcp_syn(client, target, BAD_PORT + opened, 2));
            }
            let mut written = 0;
            let status = unsafe {
                elarni_packet_bridge_receive(
                    bridge,
                    packet.as_mut_ptr(),
                    packet.len(),
                    &mut written,
                )
            };
            if status != ElarniPacketStatus::Ok {
                unsafe { elarni_packet_bridge_wait(bridge, 10) };
                continue;
            }
            let segment = &packet[20..written];
            let source = u16::from_be_bytes(segment[2..4].try_into().unwrap());
            let sequence = u32::from_be_bytes(segment[4..8].try_into().unwrap());
            let data = &segment[usize::from(segment[12] >> 4) * 4..];
            let syn = segment[13] & 0x02 != 0;
            if source == BAD_PORT {
                bad_bytes += data.len();
            } else if data == ANSWER {
                answered.insert(source);
            }
            if syn || !data.is_empty() && !(source == BAD_PORT && bad == Bad::Unread) {
                let next = sequence.wrapping_add(data.len() as u32 + u32::from(syn));
                send(tcp_segment(
                    client,
                    target,
                    source,
                    remote(source),
                    (2, next),
                    0x10,
                ));
            }
        }
        done.lock().unwrap().clear();
        unsafe { elarni_packet_bridge_free(bridge) };
        for connection in server.join().unwrap() {
            let _ = connection.join().unwrap(); // the bridge closed it, so its last write may fail
        }
        assert_eq!(
            answered.len(),
            255,
            "{bad:?}: answers of the other connections"
        );
        assert_eq!(
            bad_bytes > 0,
            bad != Bad::Unanswered,
            "{bad:?}: {bad_bytes} bytes"
        );
    }
}

#[test]
fn udp_timeout_outside_one_to_600_seconds_is_rejected() {
    for seconds in [0, 601] {
        let bridge = elarni_packet_bridge_new_with_udp_timeout(10809, 1500, 1, 1, 1, 1500, seconds);
        assert!(bridge.is_null(), "accepted a {seconds} s UDP timeout");
    }
    let bridge = elarni_packet_bridge_new_with_udp_timeout(10809, 1500, 1, 1, 1, 1500, 600);
    assert!(!bridge.is_null());
    unsafe { elarni_packet_bridge_free(bridge) };
}

#[test]
fn authenticated_bridge_rejects_unusable_credentials() {
    let long = [b'a'; 256];
    for (user, pass) in [
        (&b""[..], &b"pass"[..]),
        (&b"user"[..], &b""[..]),
        (&long[..], &b"pass"[..]),
        (&b"user"[..], &[0xFF, 0xFE][..]),
    ] {
        let bridge = unsafe {
            elarni_packet_bridge_new_authenticated(
                10809,
                1500,
                1,
                1,
                1,
                1500,
                user.as_ptr(),
                user.len(),
                pass.as_ptr(),
                pass.len(),
            )
        };
        assert!(bridge.is_null(), "accepted {user:?}/{pass:?}");
    }
    let bridge = unsafe {
        elarni_packet_bridge_new_authenticated(
            10809,
            1500,
            1,
            1,
            1,
            1500,
            ptr::null(),
            4,
            b"pass".as_ptr(),
            4,
        )
    };
    assert!(bridge.is_null(), "accepted a null username");
}

// The login reaches the SOCKS server byte for byte, including URL-reserved characters,
// and the stack's reply leaves through receive.
#[test]
fn authenticated_bridge_logs_in_and_returns_the_reply() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (mut stream, _) = accept_within(&listener, Duration::from_secs(10)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut header = [0; 2];
        stream.read_exact(&mut header).unwrap();
        let mut methods = vec![0; usize::from(header[1])];
        stream.read_exact(&mut methods).unwrap();
        assert_eq!(header[0], 5);
        assert!(methods.contains(&2), "client did not offer a login");
        stream.write_all(&[5, 2]).unwrap();
        let field = |stream: &mut std::net::TcpStream| {
            let mut length = [0; 1];
            stream.read_exact(&mut length).unwrap();
            let mut value = vec![0; usize::from(length[0])];
            stream.read_exact(&mut value).unwrap();
            value
        };
        let mut version = [0; 1];
        stream.read_exact(&mut version).unwrap();
        (field(&mut stream), field(&mut stream))
    });
    let (user, pass) = ("us:er@%/".as_bytes(), "p@ss:w%rd \u{fc}".as_bytes());
    let bridge = started(unsafe {
        elarni_packet_bridge_new_authenticated(
            port,
            1500,
            4,
            4,
            8,
            1500,
            user.as_ptr(),
            user.len(),
            pass.as_ptr(),
            pass.len(),
        )
    });
    unsafe {
        let deadline = Instant::now() + Duration::from_secs(5);
        let syn = tcp_syn([10, 0, 0, 2], [192, 0, 2, 10], 40_000, 80);
        assert_eq!(
            elarni_packet_bridge_submit(bridge, syn.as_ptr(), syn.len()),
            ElarniPacketStatus::Ok
        );
        let mut written = 0;
        let mut status = ElarniPacketStatus::Empty;
        while status == ElarniPacketStatus::Empty && Instant::now() < deadline {
            status = elarni_packet_bridge_receive(bridge, ptr::null_mut(), 0, &mut written);
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(status, ElarniPacketStatus::BufferTooSmall);
        let mut reply = vec![0; written];
        let status =
            elarni_packet_bridge_receive(bridge, reply.as_mut_ptr(), reply.len(), &mut written);
        let mut counters = ElarniPacketCounters::default();
        elarni_packet_bridge_counters(bridge, &mut counters);
        let login = server.join().unwrap();
        elarni_packet_bridge_stop(bridge);
        elarni_packet_bridge_free(bridge);
        assert_eq!(status, ElarniPacketStatus::Ok);
        assert_eq!((written, counters.packets_out), (reply.len(), 1));
        assert_eq!(&reply[16..20], &[10, 0, 0, 2]);
        assert_eq!(&reply[22..24], &40_000u16.to_be_bytes());
        assert_eq!(reply[33] & 0x12, 0x12, "reply is not a SYN-ACK");
        assert_eq!(login, (user.to_vec(), pass.to_vec()));
    }
}

// The SOCKS side of a test waits this long for the bridge's connection. A bridge that is freed before
// it dials (a loaded machine) would otherwise leave the test waiting in accept() for ever.
fn accept_within(
    listener: &std::net::TcpListener,
    limit: Duration,
) -> std::io::Result<(std::net::TcpStream, std::net::SocketAddr)> {
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + limit;
    loop {
        match listener.accept() {
            Ok((stream, peer)) => {
                stream.set_nonblocking(false)?;
                return Ok((stream, peer));
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(2));
            }
            Err(error) => return Err(error),
        }
    }
}

fn udp_datagram(source: [u8; 4], destination: [u8; 4], source_port: u16, port: u16) -> Vec<u8> {
    udp_datagram_with(source, destination, source_port, port, b"elarni")
}

fn udp_datagram_with(
    source: [u8; 4],
    destination: [u8; 4],
    source_port: u16,
    port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let length = (8 + payload.len()) as u16;
    let mut udp = [
        &source_port.to_be_bytes()[..],
        &port.to_be_bytes(),
        &length.to_be_bytes(),
        &[0, 0],
        payload,
    ]
    .concat();
    let pseudo = [
        &source[..],
        &destination[..],
        &[0, 17],
        &length.to_be_bytes(),
    ]
    .concat();
    let sum = checksum(&[&pseudo, &udp]);
    udp[6..8].copy_from_slice(&sum);
    let mut ip = vec![0x45, 0, 0, 0, 0, 1, 0x40, 0, 64, 17, 0, 0];
    ip[2..4].copy_from_slice(&(20 + length).to_be_bytes());
    ip.extend_from_slice(&source);
    ip.extend_from_slice(&destination);
    let sum = checksum(&[&ip]);
    ip[10..12].copy_from_slice(&sum);
    [ip, udp].concat()
}

// SOCKS carries no ICMP, so the bridge answers a ping itself, as the Xray TUN does on the other
// platforms: a dropped ping made apps that check the network with one report it offline.
#[test]
fn a_ping_is_answered() {
    let bridge = started(elarni_packet_bridge_new(1, 1500, 1, 1, 8, 1500));
    let mut icmp = [&[8, 0, 0, 0, 0x12, 0x34, 0, 7][..], b"elarni"].concat();
    let sum = checksum(&[&icmp]);
    icmp[2..4].copy_from_slice(&sum);
    let mut request = vec![0x45, 0, 0, 0, 0, 1, 0x40, 0, 64, 1, 0, 0];
    request[2..4].copy_from_slice(&((20 + icmp.len()) as u16).to_be_bytes());
    request.extend_from_slice(&[10, 0, 0, 2]);
    request.extend_from_slice(&[192, 0, 2, 10]);
    let sum = checksum(&[&request]);
    request[10..12].copy_from_slice(&sum);
    request.extend_from_slice(&icmp);
    let mut reply = vec![0; 1500];
    let mut written = 0;
    unsafe {
        let deadline = Instant::now() + Duration::from_secs(5);
        assert_eq!(
            elarni_packet_bridge_submit(bridge, request.as_ptr(), request.len()),
            ElarniPacketStatus::Ok
        );
        let mut status = ElarniPacketStatus::Empty;
        while status == ElarniPacketStatus::Empty && Instant::now() < deadline {
            status =
                elarni_packet_bridge_receive(bridge, reply.as_mut_ptr(), reply.len(), &mut written);
            thread::sleep(Duration::from_millis(1));
        }
        elarni_packet_bridge_free(bridge);
        assert_eq!(status, ElarniPacketStatus::Ok, "the ping got no reply");
    }
    let reply = &reply[..written];
    assert_eq!(reply.len(), request.len());
    assert_eq!(reply[9], 1);
    assert_eq!(
        (&reply[12..16], &reply[16..20]),
        (&[192, 0, 2, 10][..], &[10, 0, 0, 2][..])
    );
    assert_eq!(&reply[20..22], &[0, 0], "not an echo reply");
    assert_eq!(checksum(&[&reply[20..]]), [0, 0], "wrong ICMP checksum");
    assert_eq!(
        &reply[24..],
        &request[24..],
        "the identifier, sequence and data come back"
    );
}

// A session over the limit is dropped; the counters say so instead of only a log line.
#[test]
fn sessions_refused_at_the_limit_are_counted() {
    // It keeps the first session's SOCKS connection open, so the session stays active.
    let socks = FakeSocks::start();
    let bridge = started(elarni_packet_bridge_new(socks.port, 1500, 1, 1, 8, 1500));
    let mut counters = ElarniPacketCounters::default();
    unsafe {
        let deadline = Instant::now() + Duration::from_secs(5);
        for source_port in [40_000, 40_001] {
            let datagram = udp_datagram([10, 0, 0, 2], [192, 0, 2, 10], source_port, 443);
            assert_eq!(
                elarni_packet_bridge_submit(bridge, datagram.as_ptr(), datagram.len()),
                ElarniPacketStatus::Ok
            );
        }
        while counters.dropped_udp_sessions == 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
            elarni_packet_bridge_counters(bridge, &mut counters);
        }
        elarni_packet_bridge_free(bridge);
    }
    assert_eq!(
        (
            counters.active_udp_sessions,
            counters.dropped_udp_sessions,
            counters.dropped_tcp_sessions
        ),
        (1, 1, 0)
    );
}

// Elarni: LAN discovery sent into the tunnel (mDNS, SSDP, DHCP-style broadcast) must not open UDP
// sessions. A burst of it filled the table, and every new UDP session, DNS included, was refused.
#[test]
fn packets_to_many_hosts_open_no_sessions() {
    let mut ipv6 = packet(6, 8);
    ipv6[24..40].copy_from_slice(&[0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfb]);
    assert!(framing::to_many_at_once(&ipv6));
    ipv6[24] = 0xfe;
    assert!(!framing::to_many_at_once(&ipv6), "fe02:: is unicast");

    // It keeps the SOCKS connection of the one session there is room for open, so it stays active.
    let socks = FakeSocks::start();
    let bridge = started(elarni_packet_bridge_new(socks.port, 1500, 1, 1, 8, 1500));
    let mut counters = ElarniPacketCounters::default();
    unsafe {
        let deadline = Instant::now() + Duration::from_secs(5);
        for (source_port, destination, port) in [
            (40_000, [224, 0, 0, 251], 5353),
            (40_001, [239, 255, 255, 250], 1900),
            (40_002, [255, 255, 255, 255], 67),
            (40_003, [192, 0, 2, 10], 443),
        ] {
            let datagram = udp_datagram([10, 0, 0, 2], destination, source_port, port);
            assert_eq!(
                elarni_packet_bridge_submit(bridge, datagram.as_ptr(), datagram.len()),
                ElarniPacketStatus::Ok
            );
        }
        while counters.active_udp_sessions + counters.dropped_udp_sessions == 0
            && Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(5));
            elarni_packet_bridge_counters(bridge, &mut counters);
        }
        // Give a wrongly admitted discovery session time to show up as a refusal of the unicast one.
        thread::sleep(Duration::from_millis(200));
        elarni_packet_bridge_counters(bridge, &mut counters);
        elarni_packet_bridge_free(bridge);
    }
    assert_eq!(
        (
            counters.active_udp_sessions,
            counters.dropped_udp_sessions,
            counters.packets_in
        ),
        (1, 0, 1),
        "only the unicast datagram may reach the stack"
    );
}

// A burst of fresh UDP flows filled the cap and every DNS lookup was refused with it (Elarni): DNS takes
// slots of its own past the cap, while other flows are still refused.
#[test]
fn dns_gets_through_a_full_udp_cap() {
    // It keeps every SOCKS connection open, so each session stays active.
    let socks = FakeSocks::start();
    let bridge = started(elarni_packet_bridge_new(socks.port, 1500, 1, 1, 8, 1500));
    let mut counters = ElarniPacketCounters::default();
    let connected = || {
        let events = socks.events_until(Duration::from_secs(5), |events| {
            !requests(events).is_empty()
        });
        !requests(&events).is_empty()
    };
    let (dns_connected, other_refused);
    unsafe {
        let deadline = Instant::now() + Duration::from_secs(5);
        let submit = |datagram: Vec<u8>| {
            assert_eq!(
                elarni_packet_bridge_submit(bridge, datagram.as_ptr(), datagram.len()),
                ElarniPacketStatus::Ok
            );
        };
        submit(udp_datagram([10, 0, 0, 2], [192, 0, 2, 10], 40_000, 443));
        assert!(connected(), "the first flow never reached the server");
        submit(udp_datagram_with(
            [10, 0, 0, 2],
            [198, 18, 0, 1],
            40_001,
            53,
            &dns_message(1, 0x0100),
        ));
        dns_connected = connected();
        submit(udp_datagram([10, 0, 0, 2], [192, 0, 2, 10], 40_002, 443));
        while counters.dropped_udp_sessions == 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
            elarni_packet_bridge_counters(bridge, &mut counters);
        }
        other_refused = counters.dropped_udp_sessions == 1 && requests(&socks.drain()).is_empty();
        elarni_packet_bridge_free(bridge);
    }
    assert!(dns_connected, "a DNS lookup was refused at the UDP cap");
    assert!(other_refused, "a flow other than DNS passed the UDP cap");
}

// Collects the stack's IPv4 output until one UDP datagram is complete: its source, destination and
// payload.
fn receive_udp_payload(
    bridge: *mut ElarniPacketBridge,
    timeout: Duration,
) -> Option<(std::net::SocketAddrV4, std::net::SocketAddrV4, Vec<u8>)> {
    let deadline = Instant::now() + timeout;
    let (mut packet, mut datagram) = (vec![0; 65_535], vec![0; 65_535]);
    let (mut received, mut total) = (0, None);
    while Instant::now() < deadline {
        let mut written = 0;
        let status = unsafe {
            elarni_packet_bridge_receive(bridge, packet.as_mut_ptr(), packet.len(), &mut written)
        };
        if status != ElarniPacketStatus::Ok || packet[9] != 17 {
            thread::sleep(Duration::from_millis(1));
            continue;
        }
        let header = usize::from(packet[0] & 15) * 4;
        let flags = u16::from_be_bytes([packet[6], packet[7]]);
        let offset = usize::from(flags & 0x1fff) * 8;
        let fragment = &packet[header..written];
        datagram[offset..offset + fragment.len()].copy_from_slice(fragment);
        received += fragment.len();
        if flags & 0x2000 == 0 {
            total = Some(offset + fragment.len());
        }
        if total == Some(received) {
            // The IP address at `ip` of the packet and the UDP port at `port` of the datagram.
            let address = |ip: usize, port: usize| {
                let octets: [u8; 4] = packet[ip..ip + 4].try_into().unwrap();
                let port = u16::from_be_bytes([datagram[port], datagram[port + 1]]);
                std::net::SocketAddrV4::new(octets.into(), port)
            };
            let payload = datagram[8..received].to_vec();
            return Some((address(12, 0), address(16, 2), payload));
        }
    }
    None
}

// A relay reply is one datagram of up to 64 KiB. It must come back whole, neither lost
// (Windows) nor truncated (Unix), and the session must survive it.
#[test]
fn large_udp_relay_replies_arrive_whole() {
    const SIZES: [usize; 3] = [30_000, 30_000, 65_000];
    let socks = FakeSocks::start();
    let bridge = started(elarni_packet_bridge_new(
        socks.port, 1500, 4, 4, 256, 65_535,
    ));
    let mut replies = Vec::new();
    for size in SIZES {
        send_from_app(bridge, 40_000, "192.0.2.10:443", b"request");
        let events = socks.events_until(Duration::from_secs(5), |events| {
            !datagrams(events).is_empty()
        });
        let payload: Vec<u8> = (0..size).map(|index| (index % 251) as u8).collect();
        for relayed in datagrams(&events) {
            socks.reply(relayed.id, relayed.client, "192.0.2.10:443", &payload);
        }
        let reply = receive_udp_payload(bridge, Duration::from_secs(5));
        replies.push(reply.map(|(_, _, payload)| payload).unwrap_or_default());
    }
    unsafe { elarni_packet_bridge_free(bridge) };
    for (reply, size) in replies.iter().zip(SIZES) {
        assert!(
            reply.len() == size
                && reply
                    .iter()
                    .enumerate()
                    .all(|(index, byte)| *byte == (index % 251) as u8),
            "a {size}-byte reply arrived as {} bytes",
            reply.len()
        );
    }
}

// The system drops a packet that is larger than its interface takes, and an app sizes its datagrams by
// the interface: both directions pass datagrams around the MTU and far above it, in packets that fit.
#[test]
fn datagrams_around_the_mtu_pass_in_packets_that_fit_it() {
    for mtu in [1280, 1500, 4064] {
        let socks = FakeSocks::start();
        let bridge = started(elarni_packet_bridge_new(
            socks.port, mtu as u16, 4, 4, 256, 65_535,
        ));
        for size in [mtu - 28, mtu - 27, 9000, 60_000] {
            let payload = vec![b'a'; size];
            send_from_app(bridge, 40_000, "192.0.2.10:443", &payload);
            let events = socks.events_until(Duration::from_secs(5), |events| {
                !datagrams(events).is_empty()
            });
            let sent = datagrams(&events);
            assert!(
                sent.len() == 1 && sent[0].payload.len() == size,
                "MTU {mtu}: the app's {size} bytes did not reach the relay whole"
            );
            socks.reply(sent[0].id, sent[0].client, "192.0.2.10:443", &payload);
            let (mut packet, mut received, mut last) = (vec![0; 65_535], 0, false);
            let deadline = Instant::now() + Duration::from_secs(5);
            while !(last && received == size + 8) {
                assert!(
                    Instant::now() < deadline,
                    "MTU {mtu}: {received} of {size} came back"
                );
                let mut written = 0;
                let status = unsafe {
                    elarni_packet_bridge_receive(
                        bridge,
                        packet.as_mut_ptr(),
                        packet.len(),
                        &mut written,
                    )
                };
                if status != ElarniPacketStatus::Ok {
                    thread::sleep(Duration::from_millis(1));
                    continue;
                }
                assert!(written <= mtu, "a packet of {written} bytes at MTU {mtu}");
                received += written - 20;
                last |= packet[6] & 0x20 == 0;
            }
        }
        unsafe { elarni_packet_bridge_free(bridge) };
    }
}

/// What the fake SOCKS5 server of the UDP association tests saw.
#[derive(Debug)]
enum SocksEvent {
    /// Control connection `id` (numbered from 0 in accept order) asked for `command` (1 CONNECT,
    /// 3 UDP ASSOCIATE) at `target`.
    Request {
        id: usize,
        command: u8,
        target: String,
    },
    Datagram(Relayed),
    /// Control connection `id` ended: the bridge closed it, or the test did.
    ControlEnded {
        id: usize,
        at: Instant,
    },
}

/// A datagram the relay of association `id` received from the bridge's `client` socket, for the
/// `destination` its SOCKS header names.
#[derive(Clone, Debug)]
struct Relayed {
    id: usize,
    client: std::net::SocketAddr,
    destination: String,
    payload: String,
}

struct FakeControl {
    control: std::net::TcpStream,
    relay: Option<std::net::UdpSocket>,
}

struct FakeSocksState {
    events: std::sync::mpsc::Sender<SocksEvent>,
    connections: Mutex<Vec<FakeControl>>,
    stop: std::sync::atomic::AtomicBool,
}

impl FakeSocksState {
    // A test that failed while holding the lock leaves it poisoned; the server goes on.
    fn connections(&self) -> std::sync::MutexGuard<'_, Vec<FakeControl>> {
        self.connections
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// A SOCKS5 server on loopback that answers CONNECT and UDP ASSOCIATE, each association with a
/// relay socket of its own, and reports what it sees. The test sends replies from a relay and
/// closes control connections through it.
struct FakeSocks {
    port: u16,
    events: std::sync::mpsc::Receiver<SocksEvent>,
    state: Arc<FakeSocksState>,
}

impl FakeSocks {
    fn start() -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let (events, receiver) = std::sync::mpsc::channel();
        let state = Arc::new(FakeSocksState {
            events,
            connections: Mutex::default(),
            stop: Default::default(),
        });
        let shared = state.clone();
        thread::spawn(move || {
            while !shared.stop.load(Ordering::SeqCst) {
                let Ok((control, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(2));
                    continue;
                };
                let Ok(copy) = control.try_clone() else {
                    continue;
                };
                let id = {
                    let mut connections = shared.connections();
                    connections.push(FakeControl {
                        control: copy,
                        relay: None,
                    });
                    connections.len() - 1
                };
                let shared = shared.clone();
                thread::spawn(move || {
                    let _ = serve_socks_control(id, control, &shared);
                    let at = Instant::now();
                    let _ = shared.events.send(SocksEvent::ControlEnded { id, at });
                });
            }
        });
        FakeSocks {
            port,
            events: receiver,
            state,
        }
    }

    /// Collects events until `done` holds for them or `limit` passes.
    fn events_until(
        &self,
        limit: Duration,
        done: impl Fn(&[SocksEvent]) -> bool,
    ) -> Vec<SocksEvent> {
        let deadline = Instant::now() + limit;
        let mut events = Vec::new();
        while !done(&events) {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.events.recv_timeout(left) {
                Ok(event) => events.push(event),
                Err(_) => break,
            }
        }
        events
    }

    /// The events reported so far and not yet collected.
    fn drain(&self) -> Vec<SocksEvent> {
        self.events.try_iter().collect()
    }

    /// Sends `payload` from the relay of association `id` to `client`, naming `sender` as the host
    /// that sent it.
    fn reply(&self, id: usize, client: std::net::SocketAddr, sender: &str, payload: &[u8]) {
        let datagram = [socks_udp_header(sender), payload.to_vec()].concat();
        self.send_raw(id, client, &datagram);
    }

    /// Sends `datagram` as it is, without adding a SOCKS UDP header, from the relay of association
    /// `id` to `client`.
    fn send_raw(&self, id: usize, client: std::net::SocketAddr, datagram: &[u8]) {
        let relay = self.state.connections().get(id).and_then(|connection| {
            let relay = connection.relay.as_ref()?;
            relay.try_clone().ok()
        });
        let relay = relay.unwrap_or_else(|| panic!("control connection {id} has no relay"));
        relay.send_to(datagram, client).unwrap();
    }

    /// Closes control connection `id` from the server's side, as a proxy that ends the association.
    fn close(&self, id: usize) {
        if let Some(connection) = self.state.connections().get(id) {
            let _ = connection.control.shutdown(std::net::Shutdown::Both);
        }
    }
}

impl Drop for FakeSocks {
    fn drop(&mut self) {
        self.state.stop.store(true, Ordering::SeqCst);
        for connection in self.state.connections().iter() {
            let _ = connection.control.shutdown(std::net::Shutdown::Both);
        }
    }
}

// Answers one control connection: the greeting, then CONNECT or UDP ASSOCIATE. It lasts until
// either side closes it.
fn serve_socks_control(
    id: usize,
    mut control: std::net::TcpStream,
    state: &Arc<FakeSocksState>,
) -> std::io::Result<()> {
    use std::io::{Read, Write};
    control.set_nonblocking(false)?;
    let mut greeting = [0; 2];
    control.read_exact(&mut greeting)?;
    control.read_exact(&mut vec![0; usize::from(greeting[1])])?;
    control.write_all(&[5, 0])?;
    // The version, the command, a reserved byte, the address type and the address's first byte.
    let mut request = [0; 5];
    control.read_exact(&mut request)?;
    let rest = match request[3] {
        1 => 5,
        4 => 17,
        3 => usize::from(request[4]) + 2,
        _ => return Err(ErrorKind::InvalidData.into()),
    };
    let mut address = request[3..].to_vec();
    address.resize(2 + rest, 0);
    control.read_exact(&mut address[2..])?;
    let target = socks_address(&address)
        .map(|(target, _)| target)
        .unwrap_or_default();
    let command = request[1];
    let reply = if command == 3 {
        let relay = std::net::UdpSocket::bind("127.0.0.1:0")?;
        // macOS refuses a datagram larger than the send buffer (9216 bytes by default).
        socket2::SockRef::from(&relay).set_send_buffer_size(1 << 20)?;
        relay.set_read_timeout(Some(Duration::from_millis(50)))?;
        let port = relay.local_addr()?.port().to_be_bytes();
        state.connections()[id].relay = Some(relay.try_clone()?);
        let state = state.clone();
        thread::spawn(move || relay_datagrams(id, &relay, &state));
        [5, 0, 0, 1, 127, 0, 0, 1, port[0], port[1]]
    } else {
        [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]
    };
    let _ = state.events.send(SocksEvent::Request {
        id,
        command,
        target,
    });
    control.write_all(&reply)?;
    std::io::copy(&mut control, &mut std::io::sink())?;
    Ok(())
}

// Reports each datagram the relay of association `id` receives.
fn relay_datagrams(id: usize, relay: &std::net::UdpSocket, state: &FakeSocksState) {
    let mut datagram = vec![0; 65_535];
    while !state.stop.load(Ordering::SeqCst) {
        let (size, client) = match relay.recv_from(&mut datagram) {
            Ok(received) => received,
            // The read timeout, or (Windows) the report that an earlier send found no socket.
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::ConnectionReset
                ) =>
            {
                continue;
            }
            Err(_) => return,
        };
        // Two reserved bytes and the fragment number, then the destination.
        let Some((destination, length)) = datagram.get(3..size).and_then(socks_address) else {
            continue;
        };
        let payload = String::from_utf8_lossy(&datagram[3 + length..size]).into_owned();
        let _ = state.events.send(SocksEvent::Datagram(Relayed {
            id,
            client,
            destination,
            payload,
        }));
    }
}

// The address a SOCKS5 request or UDP header names in `bytes`, which start with its type, and the
// number of bytes it takes.
fn socks_address(bytes: &[u8]) -> Option<(String, usize)> {
    let (host, length) = match *bytes.first()? {
        1 => {
            let octets: [u8; 4] = bytes.get(1..5)?.try_into().ok()?;
            (std::net::Ipv4Addr::from(octets).to_string(), 5)
        }
        4 => {
            let octets: [u8; 16] = bytes.get(1..17)?.try_into().ok()?;
            (format!("[{}]", std::net::Ipv6Addr::from(octets)), 17)
        }
        3 => {
            let end = 2 + usize::from(*bytes.get(1)?);
            (
                String::from_utf8_lossy(bytes.get(2..end)?).into_owned(),
                end,
            )
        }
        _ => return None,
    };
    let port = u16::from_be_bytes(bytes.get(length..length + 2)?.try_into().ok()?);
    Some((format!("{host}:{port}"), length + 2))
}

// The SOCKS5 UDP header of a relayed datagram whose sender is `address`: an IP socket address, or a
// domain and a port.
fn socks_udp_header(address: &str) -> Vec<u8> {
    let mut header = vec![0, 0, 0];
    match address.parse::<std::net::SocketAddr>() {
        Ok(std::net::SocketAddr::V4(sender)) => {
            header.push(1);
            header.extend_from_slice(&sender.ip().octets());
            header.extend_from_slice(&sender.port().to_be_bytes());
        }
        Ok(std::net::SocketAddr::V6(sender)) => {
            header.push(4);
            header.extend_from_slice(&sender.ip().octets());
            header.extend_from_slice(&sender.port().to_be_bytes());
        }
        Err(_) => {
            let (host, port) = address.rsplit_once(':').unwrap();
            header.extend_from_slice(&[3, host.len() as u8]);
            header.extend_from_slice(host.as_bytes());
            header.extend_from_slice(&port.parse::<u16>().unwrap().to_be_bytes());
        }
    }
    header
}

// The UDP ASSOCIATE requests among `events`, by control connection.
fn associations(events: &[SocksEvent]) -> Vec<usize> {
    requests(events)
        .into_iter()
        .filter(|(_, command, _)| *command == 3)
        .map(|(id, _, _)| id)
        .collect()
}

// Every request among `events`: its control connection, command and target.
fn requests(events: &[SocksEvent]) -> Vec<(usize, u8, String)> {
    events
        .iter()
        .filter_map(|event| match event {
            SocksEvent::Request {
                id,
                command,
                target,
            } => Some((*id, *command, target.clone())),
            _ => None,
        })
        .collect()
}

fn datagrams(events: &[SocksEvent]) -> Vec<Relayed> {
    events
        .iter()
        .filter_map(|event| match event {
            SocksEvent::Datagram(relayed) => Some(relayed.clone()),
            _ => None,
        })
        .collect()
}

// The relayed datagrams among `events` as "#association to destination: payload".
fn relayed(events: &[SocksEvent]) -> Vec<String> {
    datagrams(events)
        .iter()
        .map(|relayed| {
            let Relayed {
                id,
                destination,
                payload,
                ..
            } = relayed;
            format!("#{id} to {destination}: {payload}")
        })
        .collect()
}

// When control connection `id` ended, if it did among `events`.
fn control_ended(events: &[SocksEvent], id: usize) -> Option<Instant> {
    events.iter().find_map(|event| match event {
        SocksEvent::ControlEnded { id: ended, at } if *ended == id => Some(*at),
        _ => None,
    })
}

// A running bridge to the SOCKS server at `port` whose UDP flows end after `udp_timeout` seconds
// without a datagram.
fn udp_bridge(port: u16, udp_timeout: u64) -> *mut ElarniPacketBridge {
    let bridge = elarni_packet_bridge_new_with_udp_timeout(port, 1500, 4, 8, 64, 1500, udp_timeout);
    started(bridge)
}

// Hands the stack one datagram from the app socket 10.0.0.2:`source_port` to `destination`.
fn send_from_app(
    bridge: *mut ElarniPacketBridge,
    source_port: u16,
    destination: &str,
    payload: &[u8],
) {
    let destination: std::net::SocketAddrV4 = destination.parse().unwrap();
    let datagram = udp_datagram_with(
        [10, 0, 0, 2],
        destination.ip().octets(),
        source_port,
        destination.port(),
        payload,
    );
    let status = unsafe { elarni_packet_bridge_submit(bridge, datagram.as_ptr(), datagram.len()) };
    assert_eq!(status, ElarniPacketStatus::Ok);
}

fn active_udp_sessions(bridge: *mut ElarniPacketBridge) -> u64 {
    let mut counters = ElarniPacketCounters::default();
    unsafe { elarni_packet_bridge_counters(bridge, &mut counters) };
    counters.active_udp_sessions
}

fn sleep_until(instant: Instant) {
    thread::sleep(instant.saturating_duration_since(Instant::now()));
}

// The next `count` UDP datagrams the stack hands the app, as "source -> destination: payload".
fn app_datagrams(bridge: *mut ElarniPacketBridge, count: usize, timeout: Duration) -> Vec<String> {
    let deadline = Instant::now() + timeout;
    let mut seen = Vec::new();
    while seen.len() < count {
        let left = deadline.saturating_duration_since(Instant::now());
        let Some((source, destination, payload)) = receive_udp_payload(bridge, left) else {
            break;
        };
        let payload = String::from_utf8_lossy(&payload);
        seen.push(format!("{source} -> {destination}: {payload}"));
    }
    seen
}

// Each destination of an app socket had its own SOCKS association, so its own outbound socket and
// public port: a peer that answered the port a STUN server had reported reached nobody, and calls
// and games could not connect peer to peer. An app socket now has one association for every
// destination, another socket one of its own; each destination still counts as a UDP session.
#[test]
fn an_app_socket_shares_one_udp_association_across_destinations() {
    let socks = FakeSocks::start();
    let bridge = udp_bridge(socks.port, 30);
    send_from_app(bridge, 40_000, "192.0.2.10:39001", b"to A");
    send_from_app(bridge, 40_000, "192.0.2.20:5000", b"to B");
    let mut first = socks.events_until(Duration::from_secs(5), |events| {
        datagrams(events).len() == 2
    });
    // A second association for the socket would show up right after.
    thread::sleep(Duration::from_millis(200));
    first.extend(socks.drain());
    let sessions = active_udp_sessions(bridge);
    send_from_app(bridge, 40_001, "192.0.2.10:39001", b"from another socket");
    let second = socks.events_until(Duration::from_secs(5), |events| {
        !datagrams(events).is_empty()
    });
    unsafe { elarni_packet_bridge_free(bridge) };

    assert_eq!(associations(&first), [0], "one app socket: {first:?}");
    let mut seen = relayed(&first);
    seen.sort();
    assert_eq!(
        seen,
        [
            "#0 to 192.0.2.10:39001: to A",
            "#0 to 192.0.2.20:5000: to B"
        ]
    );
    let clients: Vec<_> = datagrams(&first)
        .iter()
        .map(|relayed| relayed.client)
        .collect();
    assert_eq!(
        clients[0], clients[1],
        "the destinations left from different sockets"
    );
    assert_eq!(sessions, 2, "the UDP sessions of two destinations");
    assert_eq!(associations(&second), [1], "another app socket: {second:?}");
    assert_eq!(
        relayed(&second),
        ["#1 to 192.0.2.10:39001: from another socket"]
    );
    assert_ne!(
        datagrams(&second)[0].client,
        clients[0],
        "two app sockets shared one relay client"
    );
}

// The relay of an app socket's association hands over what any host sent to the socket's public
// port and names that host, and the app sees each datagram from it: a peer that answers the address
// a STUN server reported is not the STUN server.
#[test]
fn replies_on_an_app_sockets_association_come_from_the_host_the_relay_names() {
    let socks = FakeSocks::start();
    let bridge = udp_bridge(socks.port, 30);
    send_from_app(bridge, 40_000, "192.0.2.10:39001", b"to A");
    send_from_app(bridge, 40_000, "192.0.2.20:5000", b"to B");
    let events = socks.events_until(Duration::from_secs(5), |events| {
        datagrams(events).len() == 2
    });
    let shared = match datagrams(&events).as_slice() {
        [a, b] if (a.id, a.client) == (b.id, b.client) => Some((a.id, a.client)),
        _ => None,
    };
    let seen = shared.map(|(id, client)| {
        socks.reply(id, client, "192.0.2.20:5000", b"from B");
        socks.reply(id, client, "203.0.113.9:6000", b"from a host never sent to");
        app_datagrams(bridge, 2, Duration::from_secs(5))
    });
    unsafe { elarni_packet_bridge_free(bridge) };

    let seen = seen.unwrap_or_else(|| panic!("the destinations shared no association: {events:?}"));
    assert_eq!(
        seen,
        [
            "192.0.2.20:5000 -> 10.0.0.2:40000: from B",
            "203.0.113.9:6000 -> 10.0.0.2:40000: from a host never sent to",
        ]
    );
}

// A relay's reply names the host that sent it, and the app gets the datagram from that host. A name
// that cannot be the source of a packet to the socket (a domain, zeros, port 0, the other address
// family) drops the datagram: delivered as coming from the address the app had sent to, it let
// anyone pass as the app's server. The core names a FakeDNS host by the address the app knows, so a
// reply for a FakeDNS destination comes from whatever usable sender the relay names. A datagram that
// is no SOCKS UDP packet is dropped alone: the association carries every destination of the socket,
// and ending it for one bad datagram cut them all off.
#[test]
fn udp_replies_come_from_the_sender_the_relay_reports() {
    let socks = FakeSocks::start();
    let bridge = udp_bridge(socks.port, 30);
    send_from_app(bridge, 40_000, "198.18.5.5:39001", b"to a FakeDNS address");
    let events = socks.events_until(Duration::from_secs(5), |events| {
        !datagrams(events).is_empty()
    });
    let seen = datagrams(&events).first().map(|relayed| {
        // Reserved bytes set, a header cut short, an unknown address type, nothing.
        let invalid: [&[u8]; 4] = [
            b"no SOCKS header",
            &[0, 0, 0, 1, 192, 0],
            &[0, 0, 0, 9, 1, 2, 3],
            &[],
        ];
        for datagram in invalid {
            socks.send_raw(relayed.id, relayed.client, datagram);
        }
        for (sender, payload) in [
            ("example.com:5000", "named by a domain"),
            ("0.0.0.0:5000", "from zeros"),
            ("192.0.2.77:0", "from port 0"),
            ("[2001:db8::77]:5000", "from IPv6"),
            ("[::ffff:192.0.2.77]:5000", "from an IPv4-mapped address"),
            ("198.18.5.5:39001", "from the FakeDNS address"),
            ("192.0.2.10:39001", "from the host behind it"),
        ] {
            socks.reply(relayed.id, relayed.client, sender, payload.as_bytes());
        }
        let replies = app_datagrams(bridge, 3, Duration::from_secs(5));
        send_from_app(bridge, 40_000, "198.18.5.5:39001", b"after the replies");
        (relayed.id, replies)
    });
    let later = socks.events_until(Duration::from_secs(5), |events| {
        !datagrams(events).is_empty()
    });
    unsafe { elarni_packet_bridge_free(bridge) };

    let (id, seen) = seen.unwrap_or_else(|| panic!("the datagram was not relayed: {events:?}"));
    assert_eq!(
        seen,
        [
            "192.0.2.77:5000 -> 10.0.0.2:40000: from an IPv4-mapped address",
            "198.18.5.5:39001 -> 10.0.0.2:40000: from the FakeDNS address",
            "192.0.2.10:39001 -> 10.0.0.2:40000: from the host behind it",
        ]
    );
    assert_eq!(
        relayed(&later),
        [format!("#{id} to 198.18.5.5:39001: after the replies")],
        "{later:?}"
    );
}

// DNS keeps its own path: a query from a socket that also sends elsewhere goes over TCP to the DNS
// server as before, not into the socket's association.
#[test]
fn dns_from_an_app_socket_stays_off_its_udp_association() {
    let socks = FakeSocks::start();
    let bridge = udp_bridge(socks.port, 30);
    send_from_app(bridge, 40_000, "192.0.2.10:39001", b"to A");
    let first = socks.events_until(Duration::from_secs(5), |events| {
        !datagrams(events).is_empty()
    });
    send_from_app(bridge, 40_000, "192.0.2.53:53", &dns_message(7, 0x0100));
    let mut dns = socks.events_until(Duration::from_secs(5), |events| {
        !requests(events).is_empty()
    });
    // A query sent into the association would reach its relay right after.
    thread::sleep(Duration::from_millis(200));
    dns.extend(socks.drain());
    unsafe { elarni_packet_bridge_free(bridge) };

    assert_eq!(associations(&first), [0], "{first:?}");
    assert_eq!(relayed(&first), ["#0 to 192.0.2.10:39001: to A"]);
    assert_eq!(
        requests(&dns),
        [(1, 1, "192.0.2.53:53".to_owned())],
        "the DNS query's connection: {dns:?}"
    );
    assert!(
        datagrams(&dns).is_empty(),
        "the DNS query went into the socket's association: {dns:?}"
    );
}

// An app socket's association ends once no datagram passed either way for the UDP timeout (2 s
// here). What the app sends keeps it, and so do replies alone, for longer than the timeout: a call
// or game that only receives for a while keeps its public port.
#[test]
fn a_udp_association_ends_once_no_datagram_passed_for_the_timeout() {
    let socks = FakeSocks::start();
    let bridge = udp_bridge(socks.port, 2);
    send_from_app(bridge, 40_000, "192.0.2.10:39001", b"first");
    let mut events = socks.events_until(Duration::from_secs(5), |events| {
        !datagrams(events).is_empty()
    });
    let mut last = None;
    if let Some(Relayed { id, client, .. }) = datagrams(&events).first().cloned() {
        let started = Instant::now();
        let step = |count: u32| started + Duration::from_millis(300) * count;
        // The app sends every 300 ms for 1.5 s and nothing comes back,
        for count in 1..=5 {
            sleep_until(step(count));
            let payload = format!("send {count}");
            send_from_app(bridge, 40_000, "192.0.2.10:39001", payload.as_bytes());
        }
        // then only the relay sends, every 300 ms for 3 s.
        for count in 6..=15 {
            sleep_until(step(count));
            let payload = format!("reply {count}");
            socks.reply(id, client, "192.0.2.10:39001", payload.as_bytes());
        }
        last = Some(Instant::now());
        events.extend(socks.events_until(Duration::from_secs(8), |batch| {
            control_ended(batch, id).is_some()
        }));
        events.extend(socks.drain());
    }
    let replies = app_datagrams(bridge, 10, Duration::from_secs(2));
    unsafe { elarni_packet_bridge_free(bridge) };

    let last = last.unwrap_or_else(|| panic!("the first datagram was not relayed: {events:?}"));
    assert_eq!(
        associations(&events),
        [0],
        "a pause ended the association: {events:?}"
    );
    assert_eq!(
        datagrams(&events).len(),
        6,
        "the app's datagrams: {events:?}"
    );
    let ended = control_ended(&events, 0).expect("the association outlived the UDP timeout");
    assert!(
        ended > last,
        "the association ended while the relay still sent"
    );
    let idle = ended - last;
    assert!(
        idle >= Duration::from_millis(1800) && idle < Duration::from_secs(5),
        "the association ended {idle:?} after the last datagram"
    );
    let expected: Vec<_> = (6..=15)
        .map(|count| format!("192.0.2.10:39001 -> 10.0.0.2:40000: reply {count}"))
        .collect();
    assert_eq!(replies, expected);
}

// When the proxy ends an association (the core restarted or dropped it), the socket's streams end
// with it, and the socket's next datagram opens a new association instead of going nowhere.
#[test]
fn the_next_datagram_replaces_an_association_the_proxy_ended() {
    let socks = FakeSocks::start();
    let bridge = udp_bridge(socks.port, 30);
    send_from_app(bridge, 40_000, "192.0.2.10:39001", b"first");
    let first = socks.events_until(Duration::from_secs(5), |events| {
        !datagrams(events).is_empty()
    });
    socks.close(0);
    // Long before the 30 s UDP timeout.
    let deadline = Instant::now() + Duration::from_secs(5);
    while active_udp_sessions(bridge) > 0 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    let streams_ended = active_udp_sessions(bridge) == 0;
    send_from_app(bridge, 40_000, "192.0.2.10:39001", b"second");
    let second = socks.events_until(Duration::from_secs(5), |events| {
        !datagrams(events).is_empty()
    });
    unsafe { elarni_packet_bridge_free(bridge) };

    assert_eq!(
        relayed(&first),
        ["#0 to 192.0.2.10:39001: first"],
        "{first:?}"
    );
    assert!(
        streams_ended,
        "the socket's stream outlived its association"
    );
    assert_eq!(associations(&second), [1], "{second:?}");
    assert_eq!(relayed(&second), ["#1 to 192.0.2.10:39001: second"]);
}

// A receive-only socket whose outgoing stream timed out still holds an open SOCKS association;
// it must stay counted against `udp_max_sessions` until the association itself ends, so new
// sockets cannot pile up unbounded associations past the cap.
#[test]
fn a_receive_only_udp_association_stays_counted_against_the_session_cap() {
    let socks = FakeSocks::start();
    // udp_max_sessions = 1, udp_timeout = 1 s
    let bridge = started(elarni_packet_bridge_new_with_udp_timeout(
        socks.port, 1500, 4, 1, 64, 1500, 1,
    ));

    send_from_app(bridge, 40_000, "192.0.2.10:39001", b"subscribe");
    let events = socks.events_until(Duration::from_secs(5), |events| {
        !datagrams(events).is_empty()
    });
    let Relayed { id, client, .. } = datagrams(&events)
        .first()
        .cloned()
        .expect("initial datagram was not relayed");

    // Keep sending replies for > udp_timeout (1 s) with no outgoing datagrams so the stream times
    // out while the association remains alive.
    let started = Instant::now();
    for step in 1..=8 {
        sleep_until(started + Duration::from_millis(200) * step);
        socks.reply(id, client, "192.0.2.10:39001", b"push");
    }

    // Stream 1 has expired (> 1 s without uplink), yet the association is still alive and counted.
    let active_while_receiving = active_udp_sessions(bridge);

    // A second socket must be refused while socket 1's receive-only association is alive.
    send_from_app(bridge, 40_001, "192.0.2.20:5000", b"second-socket");
    let mut counters = ElarniPacketCounters::default();
    let refuse_deadline = Instant::now() + Duration::from_secs(2);
    while counters.dropped_udp_sessions == 0 && Instant::now() < refuse_deadline {
        thread::sleep(Duration::from_millis(5));
        unsafe { elarni_packet_bridge_counters(bridge, &mut counters) };
    }
    let dropped_second = counters.dropped_udp_sessions;

    // Once replies stop, the association expires after udp_timeout and releases the session slot.
    let _ = socks.events_until(Duration::from_secs(5), |batch| {
        control_ended(batch, id).is_some()
    });
    let release_deadline = Instant::now() + Duration::from_secs(2);
    while active_udp_sessions(bridge) > 0 && Instant::now() < release_deadline {
        thread::sleep(Duration::from_millis(5));
    }
    let active_after_end = active_udp_sessions(bridge);
    unsafe { elarni_packet_bridge_free(bridge) };

    assert_eq!(
        active_while_receiving, 1,
        "receive-only association dropped its session count before ending"
    );
    assert_eq!(
        dropped_second, 1,
        "a second socket bypassed udp_max_sessions while a receive-only association lived"
    );
    assert_eq!(
        active_after_end, 0,
        "session count remained non-zero after the association ended"
    );
}

// A zero-length UDP datagram (NAT keepalive) must be relayed without closing the stream, both as
// the first datagram of a stream and on an already-open stream.
#[test]
fn a_zero_length_udp_keepalive_is_relayed_without_ending_the_stream() {
    let socks = FakeSocks::start();
    let bridge = udp_bridge(socks.port, 30);
    // Empty first payload, empty follow-up keepalive, then a non-empty payload on the same stream.
    send_from_app(bridge, 40_000, "192.0.2.10:39001", b"");
    let first = socks.events_until(Duration::from_secs(5), |events| {
        !datagrams(events).is_empty()
    });
    let sessions_after_empty = active_udp_sessions(bridge);
    send_from_app(bridge, 40_000, "192.0.2.10:39001", b"");
    send_from_app(bridge, 40_000, "192.0.2.10:39001", b"after");
    let rest = socks.events_until(Duration::from_secs(5), |events| {
        datagrams(events).len() == 2
    });
    unsafe { elarni_packet_bridge_free(bridge) };

    assert_eq!(
        sessions_after_empty, 1,
        "empty UDP keepalive ended the stream"
    );
    assert_eq!(associations(&first), [0], "{first:?}");
    assert_eq!(relayed(&first), ["#0 to 192.0.2.10:39001: "]);
    assert_eq!(
        relayed(&rest),
        ["#0 to 192.0.2.10:39001: ", "#0 to 192.0.2.10:39001: after"]
    );
}

/// A running bridge whose input queue the test holds instead of a native worker.
fn held_bridge(
    input: mpsc::Sender<Vec<u8>>,
    input_room: Arc<InputRoom>,
    submit_wait: Duration,
) -> ElarniPacketBridge {
    ElarniPacketBridge {
        input,
        input_room,
        submit_wait,
        output: Arc::new(Mutex::new(FrameAssembler::new(1280, 1))),
        output_ready: Arc::default(),
        cancellation: CancellationToken::new(),
        state: Arc::new(AtomicU8::new(ElarniPacketState::Running as u8)),
        counters: Arc::new(Counters::default()),
        thread: Mutex::new(None),
        max_packet_bytes: 1280,
        session_metrics: Arc::new(tun2proxy::SessionMetrics::default()),
    }
}

fn submit_in_thread(
    bridge: *mut ElarniPacketBridge,
    bytes: Vec<u8>,
) -> JoinHandle<(ElarniPacketStatus, Duration)> {
    // Raw pointers are not Send; the bridge outlives the thread that submits to it.
    let address = bridge as usize;
    thread::spawn(move || {
        let started = Instant::now();
        let status = unsafe {
            elarni_packet_bridge_submit(
                address as *mut ElarniPacketBridge,
                bytes.as_ptr(),
                bytes.len(),
            )
        };
        (status, started.elapsed())
    })
}

/// Waits until a submit sleeps for lack of room. On a busy machine its thread can start late. It holds the
/// lock from the count until it sleeps, so a count seen under the lock is that of a sleeping submit.
fn wait_for_waiting_submit(room: &InputRoom) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let guard = room.lock.lock().unwrap();
        if room.waiting.load(Ordering::SeqCst) > 0 {
            return;
        }
        drop(guard);
        assert!(Instant::now() < deadline, "no submit waits for room");
        thread::sleep(Duration::from_millis(1));
    }
}

// A full input queue dropped the packet, so a burst of uploads or new connections cost the client a
// retransmission (one second for a connection request); the submit now waits for the stack to take one.
#[test]
fn a_full_input_queue_waits_for_room_instead_of_dropping() {
    let (input, receiver) = mpsc::channel(1);
    let room = Arc::new(InputRoom::default());
    let output = Arc::new(Mutex::new(FrameAssembler::new(1280, 1)));
    let mut device = PacketDevice::new(receiver, room.clone(), output, Arc::default());
    let bridge = Box::into_raw(Box::new(held_bridge(
        input,
        room.clone(),
        Duration::from_secs(10),
    )));
    let bytes = packet(6, 8);
    unsafe {
        assert_eq!(
            elarni_packet_bridge_submit(bridge, bytes.as_ptr(), bytes.len()),
            ElarniPacketStatus::Ok
        );
    }
    let waiting = submit_in_thread(bridge, bytes.clone());
    wait_for_waiting_submit(&room);
    thread::sleep(Duration::from_millis(50));
    assert!(!waiting.is_finished(), "the submit did not wait for room");
    let mut storage = [0; 64];
    let mut buffer = ReadBuf::new(&mut storage);
    let mut context = Context::from_waker(Waker::noop());
    assert!(
        Pin::new(&mut device)
            .poll_read(&mut context, &mut buffer)
            .is_ready()
    );
    let (status, waited) = waiting.join().unwrap();
    assert_eq!(
        status,
        ElarniPacketStatus::Ok,
        "the full queue dropped the packet"
    );
    assert!(waited < Duration::from_secs(5), "waited {waited:?}");
    let mut counters = ElarniPacketCounters::default();
    unsafe {
        elarni_packet_bridge_counters(bridge, &mut counters);
        drop(Box::from_raw(bridge));
    }
    assert_eq!((counters.packets_in, counters.overflows), (2, 0));
}

#[test]
fn stop_ends_a_submit_waiting_for_room() {
    let (input, _receiver) = mpsc::channel(1);
    let room = Arc::new(InputRoom::default());
    let bridge = Box::into_raw(Box::new(held_bridge(
        input,
        room.clone(),
        Duration::from_secs(10),
    )));
    let bytes = packet(6, 8);
    unsafe {
        assert_eq!(
            elarni_packet_bridge_submit(bridge, bytes.as_ptr(), bytes.len()),
            ElarniPacketStatus::Ok
        );
    }
    let waiting = submit_in_thread(bridge, bytes);
    wait_for_waiting_submit(&room);
    unsafe {
        assert_eq!(elarni_packet_bridge_stop(bridge), ElarniPacketStatus::Ok);
    }
    let (status, waited) = waiting.join().unwrap();
    unsafe { drop(Box::from_raw(bridge)) };
    assert_eq!(status, ElarniPacketStatus::Stopped);
    assert!(
        waited < Duration::from_secs(5),
        "stop left the submit waiting {waited:?}"
    );
}

fn dns_message(id: u16, flags: u16) -> Vec<u8> {
    let mut message = [
        id.to_be_bytes(),
        flags.to_be_bytes(),
        [0, 1],
        [0, 0],
        [0, 0],
        [0, 0],
    ]
    .concat();
    message.extend_from_slice(b"\x01a\x04test\x00\x00\x01\x00\x01"); // a.test, A, IN
    message
}

// Every DNS query held its own proxy connection until the UDP timeout (then 10 s, a slot in the UDP cap
// too); a page load opens about a hundred. The session now ends with the answer to its last query.
#[test]
fn a_dns_session_ends_once_every_query_is_answered() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || -> std::io::Result<(bool, Duration)> {
        let (mut control, _) = accept_within(&listener, Duration::from_secs(10))?;
        control.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut header = [0; 2];
        control.read_exact(&mut header)?;
        control.read_exact(&mut vec![0; usize::from(header[1])])?;
        control.write_all(&[5, 0])?;
        let mut request = [0; 10]; // an IPv4 CONNECT
        control.read_exact(&mut request)?;
        assert_eq!(
            &request[4..],
            &[198, 18, 0, 1, 0, 53],
            "not the DNS listener"
        );
        control.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;
        let mut ids = Vec::new();
        for _ in 0..2 {
            let mut length = [0; 2];
            control.read_exact(&mut length)?;
            let mut query = vec![0; usize::from(u16::from_be_bytes(length))];
            control.read_exact(&mut query)?;
            ids.push(u16::from_be_bytes([query[0], query[1]]));
        }
        let answer = |id| {
            let message = dns_message(id, 0x8180);
            [&(message.len() as u16).to_be_bytes()[..], &message].concat()
        };
        control.write_all(&answer(ids[0]))?;
        // One query is still unanswered, so the session stays.
        control.set_read_timeout(Some(Duration::from_millis(300)))?;
        let early_close = matches!(control.read(&mut [0; 1]), Ok(0));
        control.write_all(&answer(ids[1]))?;
        control.set_read_timeout(Some(Duration::from_secs(5)))?;
        let answered = Instant::now();
        assert_eq!(control.read(&mut [0; 1])?, 0, "data instead of the close");
        Ok((early_close, answered.elapsed()))
    });
    let bridge = started(elarni_packet_bridge_new(port, 1500, 4, 4, 64, 1500));
    let mut answers = Vec::new();
    let mut counters = ElarniPacketCounters::default();
    unsafe {
        let deadline = Instant::now() + Duration::from_secs(5);
        for id in [1, 2] {
            let datagram = udp_datagram_with(
                [10, 0, 0, 2],
                [198, 18, 0, 1],
                40_000,
                53,
                &dns_message(id, 0x0100),
            );
            assert_eq!(
                elarni_packet_bridge_submit(bridge, datagram.as_ptr(), datagram.len()),
                ElarniPacketStatus::Ok
            );
        }
        for _ in 0..2 {
            let answer = receive_udp_payload(bridge, Duration::from_secs(5));
            answers.push(answer.map(|(_, _, payload)| payload).unwrap_or_default());
        }
        elarni_packet_bridge_counters(bridge, &mut counters);
        while counters.active_udp_sessions > 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
            elarni_packet_bridge_counters(bridge, &mut counters);
        }
        elarni_packet_bridge_free(bridge);
    }
    let (early_close, closed_after) = server.join().unwrap().unwrap();
    assert!(!early_close, "the session ended with a query unanswered");
    assert!(
        closed_after < Duration::from_secs(2),
        "the proxy connection stayed {closed_after:?} after the last answer"
    );
    let ids: Vec<u16> = answers
        .iter()
        .map(|answer| u16::from_be_bytes([answer[0], answer[1]]))
        .collect();
    assert_eq!(ids, [1, 2], "answers: {answers:?}");
    assert_eq!(
        counters.active_udp_sessions, 0,
        "the DNS session still counts"
    );
}

// Elarni (3.4): new_bridge rejects mtu > max_packet_bytes.
#[test]
fn mtu_exceeding_max_packet_bytes_is_rejected() {
    let bridge = elarni_packet_bridge_new(10809, 1500, 1, 1, 8, 1400);
    assert!(
        bridge.is_null(),
        "bridge accepted mtu (1500) > max_packet_bytes (1400)"
    );
    let exact = elarni_packet_bridge_new(10809, 1400, 1, 1, 8, 1400);
    assert!(!exact.is_null(), "bridge rejected mtu == max_packet_bytes");
    unsafe { elarni_packet_bridge_free(exact) };
}
