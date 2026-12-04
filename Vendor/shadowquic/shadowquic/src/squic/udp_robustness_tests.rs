//! A peer must not be able to stop, stall or bloat the UDP relay of a connection
//! with malformed or unannounced input.
use super::*;
use crate::quic::QuicErrorRepr;
use async_trait::async_trait;
use std::{
    future::pending,
    net::SocketAddr,
    sync::atomic::{AtomicUsize, Ordering},
};
use tokio::sync::mpsc;

#[derive(Clone)]
struct MockConn {
    dg_in: Arc<Mutex<mpsc::Receiver<Bytes>>>,
    uni_in: Arc<Mutex<mpsc::Receiver<tokio::io::DuplexStream>>>,
    dg_out: Arc<AtomicUsize>,
}

#[async_trait]
impl QuicConnection for MockConn {
    type SendStream = tokio::io::DuplexStream;
    type RecvStream = tokio::io::DuplexStream;
    async fn open_bi(&self) -> Result<(Self::SendStream, Self::RecvStream, u64), QuicErrorRepr> {
        pending().await
    }
    async fn accept_bi(&self) -> Result<(Self::SendStream, Self::RecvStream, u64), QuicErrorRepr> {
        pending().await
    }
    async fn open_uni(&self) -> Result<(Self::SendStream, u64), QuicErrorRepr> {
        pending().await
    }
    async fn accept_uni(&self) -> Result<(Self::RecvStream, u64), QuicErrorRepr> {
        match self.uni_in.lock().await.recv().await {
            Some(s) => Ok((s, 0)),
            None => pending().await,
        }
    }
    async fn read_datagram(&self) -> Result<Bytes, QuicErrorRepr> {
        match self.dg_in.lock().await.recv().await {
            Some(b) => Ok(b),
            None => pending().await,
        }
    }
    async fn send_datagram(&self, _: Bytes) -> Result<(), QuicErrorRepr> {
        self.dg_out.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn close(&self, _: u64, _: &[u8]) {}
    fn close_reason(&self) -> Option<QuicErrorRepr> {
        None
    }
    fn remote_address(&self) -> SocketAddr {
        "127.0.0.1:1234".parse().unwrap()
    }
    fn peer_id(&self) -> u64 {
        0
    }
}

type Mock = (
    SQConn<MockConn>,
    mpsc::Sender<Bytes>,
    mpsc::Sender<tokio::io::DuplexStream>,
    Arc<AtomicUsize>,
);

fn mock() -> Mock {
    let (ds, dr) = mpsc::channel(100_000);
    let (us, ur) = mpsc::channel(16);
    let sent = Arc::new(AtomicUsize::new(0));
    let conn = MockConn {
        dg_in: Arc::new(Mutex::new(dr)),
        uni_in: Arc::new(Mutex::new(ur)),
        dg_out: sent.clone(),
    };
    (
        SQConn::new(conn, SetOnce::new_with(Some(Ok("test".into())))),
        ds,
        us,
        sent,
    )
}

async fn datagram(id: u16, payload: &[u8]) -> Bytes {
    let mut v = Vec::new();
    SQPacketDatagramHeader { id }.encode(&mut v).await.unwrap();
    v.extend_from_slice(payload);
    Bytes::from(v)
}

/// Registers context id 6 and returns the receiver its packets are delivered to.
async fn announced(conn: &SQConn<MockConn>) -> mpsc::Receiver<(Bytes, SocksAddr)> {
    let (s, r) = mpsc::channel::<(Bytes, SocksAddr)>(64);
    conn.recv_id_store
        .store_socket(
            6,
            (Arc::new(s) as AnyUdpSend, "1.1.1.1:53".parse().unwrap()),
        )
        .await;
    r
}

async fn delivered(r: &mut mpsc::Receiver<(Bytes, SocksAddr)>) -> Option<Bytes> {
    tokio::time::timeout(Duration::from_secs(2), r.recv())
        .await
        .ok()
        .flatten()
        .map(|x| x.0)
}

#[tokio::test]
async fn short_datagram_does_not_stop_the_receiver() {
    let (conn, ds, _us, _) = mock();
    let mut r = announced(&conn).await;
    let h = tokio::spawn(handle_udp_packet_recv(conn));
    ds.send(Bytes::from_static(&[0x00])).await.unwrap();
    ds.send(datagram(6, b"after").await).await.unwrap();
    assert_eq!(delivered(&mut r).await, Some(Bytes::from_static(b"after")));
    h.abort();
}

#[tokio::test]
async fn empty_unistream_does_not_stop_the_receiver() {
    let (conn, ds, us, _) = mock();
    let mut r = announced(&conn).await;
    let h = tokio::spawn(handle_udp_packet_recv(conn));
    // The peer finishes a unistream before writing its context id.
    let (w, rd) = tokio::io::duplex(64);
    drop(w);
    us.send(rd).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    ds.send(datagram(6, b"after").await).await.unwrap();
    assert_eq!(delivered(&mut r).await, Some(Bytes::from_static(b"after")));
    h.abort();
}

#[tokio::test]
async fn unistream_with_unannounced_id_does_not_block_other_unistreams() {
    let (conn, _ds, us, _) = mock();
    let mut r = announced(&conn).await;
    let h = tokio::spawn(handle_udp_packet_recv(conn));
    // Stream 1 names context id 5, which is never announced.
    let (mut w1, r1) = tokio::io::duplex(4096);
    let mut head = Vec::new();
    SQPacketDatagramHeader { id: 5 }
        .encode(&mut head)
        .await
        .unwrap();
    w1.write_all(&head).await.unwrap();
    us.send(r1).await.unwrap();
    // Stream 2 carries a packet for the announced id 6.
    let (mut w2, r2) = tokio::io::duplex(4096);
    let mut head = Vec::new();
    SQPacketDatagramHeader { id: 6 }
        .encode(&mut head)
        .await
        .unwrap();
    5u16.encode(&mut head).await.unwrap();
    head.extend_from_slice(b"hello");
    w2.write_all(&head).await.unwrap();
    us.send(r2).await.unwrap();
    assert_eq!(delivered(&mut r).await, Some(Bytes::from_static(b"hello")));
    h.abort();
}

async fn pending_bytes_and_ids(conn: &SQConn<MockConn>) -> (usize, usize) {
    let store = conn.recv_id_store.inner.read().unwrap();
    let mut bytes = 0;
    let mut ids = 0;
    for slot in store.values() {
        if let Err(pending) = slot {
            ids += 1;
            bytes += pending.buffer.iter().map(|b| b.len()).sum::<usize>();
        }
    }
    (bytes, ids)
}

#[tokio::test]
async fn datagrams_for_unannounced_ids_are_buffered_with_a_bound() {
    let (conn, ds, _us, _) = mock();
    let h = tokio::spawn(handle_udp_packet_recv(conn.clone()));
    let payload = vec![0u8; 1200];
    // Many packets for a few ids, then one packet for each of many ids.
    for i in 0..20_000u32 {
        ds.send(datagram((i % 4) as u16 + 100, &payload).await)
            .await
            .unwrap();
    }
    for id in 1000..9000u16 {
        ds.send(datagram(id, &payload).await).await.unwrap();
    }
    ds.send(datagram(99, b"last").await).await.unwrap();
    // Wait until the receiver has drained its input.
    for _ in 0..200 {
        if ds.capacity() == ds.max_capacity() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (bytes, ids) = pending_bytes_and_ids(&conn).await;
    assert!(
        bytes <= 4 * 1024 * 1024,
        "{bytes} bytes buffered for unannounced context ids"
    );
    assert!(ids <= PENDING_MAX_PACKETS, "{ids} pending context ids");
    h.abort();
}

#[tokio::test]
async fn early_datagrams_are_still_delivered_once_the_id_is_announced() {
    let (conn, ds, _us, _) = mock();
    let h = tokio::spawn(handle_udp_packet_recv(conn.clone()));
    for i in 0..8u8 {
        ds.send(datagram(7, &[i]).await).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (s, mut r) = mpsc::channel::<(Bytes, SocksAddr)>(64);
    let mut session = AssociateRecvSession::new(conn.recv_id_store.clone());
    session
        .store_socket(7, "1.1.1.1:53".parse().unwrap(), Arc::new(s))
        .await
        .unwrap();
    for i in 0..8u8 {
        assert_eq!(delivered(&mut r).await, Some(Bytes::copy_from_slice(&[i])));
    }
    h.abort();
}

#[tokio::test(start_paused = true)]
async fn stale_datagrams_are_not_delivered_to_a_later_association() {
    let (conn, ds, _us, _) = mock();
    let h = tokio::spawn(handle_udp_packet_recv(conn.clone()));
    let (s1, mut r1) = mpsc::channel::<(Bytes, SocksAddr)>(64);
    {
        let mut session = AssociateRecvSession::new(conn.recv_id_store.clone());
        session
            .store_socket(7, "1.1.1.1:53".parse().unwrap(), Arc::new(s1))
            .await
            .unwrap();
        ds.send(datagram(7, b"in-session").await).await.unwrap();
        assert_eq!(
            delivered(&mut r1).await,
            Some(Bytes::from_static(b"in-session"))
        );
    }
    // The association is gone; a late reply for its id arrives.
    tokio::time::sleep(Duration::from_millis(200)).await;
    ds.send(datagram(7, b"late-reply").await).await.unwrap();
    // Much later the peer's id counter wraps and id 7 names another destination.
    tokio::time::sleep(Duration::from_secs(600)).await;
    let (s2, mut r2) = mpsc::channel::<(Bytes, SocksAddr)>(64);
    let mut session = AssociateRecvSession::new(conn.recv_id_store.clone());
    session
        .store_socket(7, "9.9.9.9:443".parse().unwrap(), Arc::new(s2))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        r2.try_recv().is_err(),
        "a packet of the old association was delivered under the new destination"
    );
    h.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn context_id_exhaustion_ends_the_association_instead_of_hanging() {
    let (conn, _ds, _us, sent) = mock();
    let store = conn.send_id_store.inner.clone();
    let (tx, rx) = mpsc::channel::<(Bytes, SocksAddr)>(1024);
    let (ctl, mut ctl_peer) = tokio::io::duplex(1 << 20);
    tokio::spawn(async move {
        let mut b = vec![0u8; 65536];
        while ctl_peer.read(&mut b).await.unwrap_or(0) != 0 {}
    });
    let sender = tokio::spawn(handle_udp_send::<MockConn>(ctl, Box::new(rx), conn, false));
    let feeder = tokio::spawn(async move {
        for i in 0..65_537u32 {
            let ip = [10, (i >> 16) as u8, (i >> 8) as u8, i as u8];
            let addr = SocksAddr {
                addr: crate::msgs::socks5::AddrOrDomain::V4(ip),
                port: 53,
            };
            if tx.send((Bytes::from_static(b"x"), addr)).await.is_err() {
                break;
            }
        }
        tx
    });
    let result = tokio::time::timeout(Duration::from_secs(60), sender)
        .await
        .expect("the sender must not hang once every context id is in use")
        .unwrap();
    assert!(result.is_err());
    assert_eq!(sent.load(Ordering::SeqCst), 65_536);
    // The ids of the ended association are released.
    let _tx = feeder.await.unwrap();
    for _ in 0..100 {
        if store.read().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(store.read().unwrap().is_empty());
}

async fn drained(ds: &mpsc::Sender<Bytes>) {
    for _ in 0..200 {
        if ds.capacity() == ds.max_capacity() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
}

#[tokio::test(start_paused = true)]
async fn expired_backlog_is_freed_without_further_input() {
    let (conn, ds, _us, _) = mock();
    let h = tokio::spawn(handle_udp_packet_recv(conn.clone()));
    let payload = vec![0u8; 1200];
    for i in 0..1000u32 {
        ds.send(datagram((i % 100) as u16 + 100, &payload).await)
            .await
            .unwrap();
    }
    drained(&ds).await;
    assert!(pending_bytes_and_ids(&conn).await.0 > 0);
    // The peer goes quiet.
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(pending_bytes_and_ids(&conn).await, (0, 0));
    h.abort();
}

#[tokio::test(start_paused = true)]
async fn unistream_naming_an_unannounced_id_leaves_nothing_behind() {
    let (conn, _ds, us, _) = mock();
    let h = tokio::spawn(handle_udp_packet_recv(conn.clone()));
    let mut writers = Vec::new();
    for id in 500..520u16 {
        let (mut w, r) = tokio::io::duplex(64);
        let mut head = Vec::new();
        SQPacketDatagramHeader { id }
            .encode(&mut head)
            .await
            .unwrap();
        w.write_all(&head).await.unwrap();
        us.send(r).await.unwrap();
        writers.push(w);
    }
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(pending_bytes_and_ids(&conn).await, (0, 0));
    h.abort();
}

#[tokio::test]
async fn long_burst_of_early_datagrams_is_delivered() {
    let (conn, ds, _us, _) = mock();
    let h = tokio::spawn(handle_udp_packet_recv(conn.clone()));
    // A lost control header can let a few hundred datagrams of a flow arrive first.
    for i in 0..300u16 {
        ds.send(datagram(7, &i.to_be_bytes()).await).await.unwrap();
    }
    drained(&ds).await;
    let (s, mut r) = mpsc::channel::<(Bytes, SocksAddr)>(512);
    let mut session = AssociateRecvSession::new(conn.recv_id_store.clone());
    session
        .store_socket(7, "1.1.1.1:53".parse().unwrap(), Arc::new(s))
        .await
        .unwrap();
    for i in 0..300u16 {
        assert_eq!(
            delivered(&mut r).await,
            Some(Bytes::copy_from_slice(&i.to_be_bytes()))
        );
    }
    h.abort();
}

struct FailingUdpSend;

#[async_trait]
impl UdpSend for FailingUdpSend {
    async fn send_to(&self, _buf: Bytes, _addr: SocksAddr) -> Result<usize, SError> {
        Err(SError::Io(std::io::Error::other("simulated send failure")))
    }
}

#[tokio::test]
async fn framed_udp_packet_read_times_out_on_stalled_large_header() {
    let (_writer, mut reader) = tokio::io::duplex(64);
    let budget = Arc::new(Semaphore::new(64 * 1024));
    let start = std::time::Instant::now();
    let err = read_framed_udp_packet(&mut reader, 65_535, &budget, Duration::from_millis(50))
        .await
        .unwrap_err();
    assert!(matches!(err, SError::UDPSessionClosed(_)));
    assert!(start.elapsed() < Duration::from_secs(2));
    assert_eq!(budget.available_permits(), 64 * 1024);
}

#[tokio::test]
async fn framed_udp_packet_read_enforces_aggregate_inflight_budget() {
    let (mut writer, mut reader) = tokio::io::duplex(4096);
    let budget = Arc::new(Semaphore::new(128));
    let held = budget.clone().acquire_many_owned(128).await.unwrap();
    writer.write_all(&[0xAB; 64]).await.unwrap();

    // Budget is saturated: frame read must block and hit its deadline.
    let err = read_framed_udp_packet(&mut reader, 64, &budget, Duration::from_millis(50))
        .await
        .unwrap_err();
    assert!(matches!(err, SError::UDPSessionClosed(_)));

    // Releasing the budget lets a fresh frame succeed; the returned permit stays held until dropped.
    drop(held);
    let (mut writer2, mut reader2) = tokio::io::duplex(4096);
    writer2.write_all(&[0xCD; 64]).await.unwrap();
    let (frame, permit) = read_framed_udp_packet(&mut reader2, 64, &budget, Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(frame.len(), 64);
    assert_eq!(budget.available_permits(), 64);
    drop(permit);
    assert_eq!(budget.available_permits(), 128);
}

#[tokio::test]
async fn id_store_prelude_send_error_rolls_back_claim_without_leaking_slot() {
    let store: IDStore<(AnyUdpSend, SocksAddr)> = IDStore::default();
    assert!(
        store
            .feed_datagram(42, Bytes::from_static(b"early"))
            .await
            .unwrap()
    );

    let owner1 = store.next_owner();
    let err = store
        .store_socket_with_prelude(
            42,
            owner1,
            (Arc::new(FailingUdpSend), "1.1.1.1:53".parse().unwrap()),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, SError::Io(_)));

    // Slot must NOT have been promoted to `Ok` and must NOT remain claimed.
    {
        let guard = store.inner.read().unwrap();
        match guard.get(&42) {
            Some(Err(pending)) => assert_eq!(pending.claiming_owner, None),
            other => panic!(
                "expected unclaimed pending slot after error, got {:?}",
                other.map(|r| r.is_ok())
            ),
        }
    }

    // Another session can now register id 42 cleanly.
    let (tx, mut rx) = mpsc::channel::<(Bytes, SocksAddr)>(8);
    let mut session = AssociateRecvSession::new(store.clone());
    session
        .store_socket(42, "1.1.1.1:53".parse().unwrap(), Arc::new(tx))
        .await
        .unwrap();
    assert!(
        !store
            .feed_datagram(42, Bytes::from_static(b"live"))
            .await
            .unwrap()
    );
    assert_eq!(delivered(&mut rx).await, Some(Bytes::from_static(b"live")));
}

#[tokio::test]
async fn id_store_rejects_conflicting_owner_and_drop_is_generation_keyed() {
    let store: IDStore<(AnyUdpSend, SocksAddr)> = IDStore::default();
    let (tx1, _rx1) = mpsc::channel::<(Bytes, SocksAddr)>(8);
    let (tx2, _rx2) = mpsc::channel::<(Bytes, SocksAddr)>(8);

    let mut session1 = AssociateRecvSession::new(store.clone());
    session1
        .store_socket(55, "1.1.1.1:53".parse().unwrap(), Arc::new(tx1))
        .await
        .unwrap();

    {
        let mut session2 = AssociateRecvSession::new(store.clone());
        let err = session2
            .store_socket(55, "8.8.8.8:53".parse().unwrap(), Arc::new(tx2))
            .await
            .unwrap_err();
        assert!(matches!(err, SError::UDPSessionClosed(_)));
        // Dropping session2 must not touch session1's owned slot.
    }
    assert!(matches!(store.inner.read().unwrap().get(&55), Some(Ok(_))));

    // Even if someone calls remove_owned with a mismatched owner, slot remains intact.
    assert_eq!(store.remove_owned([55], session1.owner + 999), 0);
    assert!(matches!(store.inner.read().unwrap().get(&55), Some(Ok(_))));

    // Dropping session1 removes its slot synchronously without spawning a task.
    drop(session1);
    assert!(!store.inner.read().unwrap().contains_key(&55));
}

struct BlockingUdpSend {
    entered: mpsc::Sender<Bytes>,
    gate: Arc<tokio::sync::Notify>,
}

#[async_trait]
impl UdpSend for BlockingUdpSend {
    async fn send_to(&self, buf: Bytes, _addr: SocksAddr) -> Result<usize, SError> {
        let len = buf.len();
        let _ = self.entered.send(buf).await;
        self.gate.notified().await;
        Ok(len)
    }
}

#[tokio::test]
async fn id_store_cancellation_during_prelude_send_releases_claim_for_reuse() {
    let store: IDStore<(AnyUdpSend, SocksAddr)> = IDStore::default();
    assert!(
        store
            .feed_datagram(77, Bytes::from_static(b"prelude-pkt"))
            .await
            .unwrap()
    );

    let (entered_tx, mut entered_rx) = mpsc::channel(4);
    let gate = Arc::new(tokio::sync::Notify::new());
    let blocker = Arc::new(BlockingUdpSend {
        entered: entered_tx,
        gate: gate.clone(),
    });

    let store_clone = store.clone();
    let task = tokio::spawn(async move {
        let mut session1 = AssociateRecvSession::new(store_clone);
        let _ = session1
            .store_socket(77, "1.1.1.1:53".parse().unwrap(), blocker)
            .await;
    });

    // Wait until session1 holds claiming_owner and is suspended inside socket.send_to().
    let got = tokio::time::timeout(Duration::from_secs(2), entered_rx.recv())
        .await
        .expect("timed out waiting for prelude send_to")
        .unwrap();
    assert_eq!(&got[..], b"prelude-pkt");

    // Cancel the association task mid-send.
    task.abort();
    let _ = task.await;

    // Claim MUST have been released synchronously on drop so ID 77 is never stranded.
    {
        let guard = store.inner.read().unwrap();
        if let Some(Err(pending)) = guard.get(&77) {
            assert_eq!(
                pending.claiming_owner, None,
                "cancelled store_socket_with_prelude left claiming_owner stranded"
            );
        }
    }

    // A subsequent association can immediately claim and reuse context ID 77.
    let (tx2, mut rx2) = mpsc::channel::<(Bytes, SocksAddr)>(8);
    let mut session2 = AssociateRecvSession::new(store.clone());
    session2
        .store_socket(77, "8.8.8.8:53".parse().unwrap(), Arc::new(tx2))
        .await
        .unwrap();
    assert!(
        !store
            .feed_datagram(77, Bytes::from_static(b"reused-ok"))
            .await
            .unwrap()
    );
    assert_eq!(
        delivered(&mut rx2).await,
        Some(Bytes::from_static(b"reused-ok"))
    );
}

#[tokio::test]
async fn framed_udp_packet_concurrent_frames_against_blocked_udp_sink_no_deadlock_and_hold_budget()
{
    // 1. Two concurrent fragmented 96-byte frames sharing a 128-byte budget must NOT
    // deadlock each other: atomic per-frame reservation lets frame 1 complete and release,
    // then frame 2 acquires and completes.
    let budget = Arc::new(Semaphore::new(128));
    let (mut w1, mut r1) = tokio::io::duplex(256);
    let (mut w2, mut r2) = tokio::io::duplex(256);
    w1.write_all(&[0x11; 48]).await.unwrap();
    w2.write_all(&[0x22; 48]).await.unwrap();

    let b1 = budget.clone();
    let t1 = tokio::spawn(async move {
        let (pkt, permit) = read_framed_udp_packet(&mut r1, 96, &b1, Duration::from_secs(2))
            .await
            .unwrap();
        drop(permit);
        pkt
    });
    let b2 = budget.clone();
    let t2 = tokio::spawn(async move {
        let (pkt, permit) = read_framed_udp_packet(&mut r2, 96, &b2, Duration::from_secs(2))
            .await
            .unwrap();
        drop(permit);
        pkt
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    w1.write_all(&[0x11; 48]).await.unwrap();
    w2.write_all(&[0x22; 48]).await.unwrap();

    let (p1, p2) = tokio::time::timeout(Duration::from_secs(2), async {
        (t1.await.unwrap(), t2.await.unwrap())
    })
    .await
    .expect("concurrent partial frames deadlocked under shared budget");
    assert_eq!(p1.len(), 96);
    assert_eq!(p2.len(), 96);
    assert_eq!(budget.available_permits(), 128);

    // 2. End-to-end unistream delivery against a blocked UDP sink:
    // the frame's budget reservation stays held through udp.send_to() so a second frame
    // waits until delivery unblocks rather than bypassing the cap.
    let (conn, _ds, us, _) = mock();
    let _held_budget = conn
        .uni_inflight_budget
        .clone()
        .acquire_many_owned((UNI_INFLIGHT_MAX_BYTES - 128) as u32)
        .await
        .unwrap();
    let (entered_tx, mut entered_rx) = mpsc::channel(4);
    let gate = Arc::new(tokio::sync::Notify::new());
    let blocker = Arc::new(BlockingUdpSend {
        entered: entered_tx,
        gate: gate.clone(),
    });
    conn.recv_id_store
        .store_socket(6, (blocker as AnyUdpSend, "1.1.1.1:53".parse().unwrap()))
        .await;
    let h = tokio::spawn(handle_udp_packet_recv(conn.clone()));

    let send_uni_frame = |us: mpsc::Sender<tokio::io::DuplexStream>, byte: u8| async move {
        let (mut w, r) = tokio::io::duplex(512);
        let mut buf = Vec::new();
        SQPacketDatagramHeader { id: 6 }
            .encode(&mut buf)
            .await
            .unwrap();
        100u16.encode(&mut buf).await.unwrap();
        buf.extend_from_slice(&[byte; 100]);
        w.write_all(&buf).await.unwrap();
        us.send(r).await.unwrap();
        w
    };

    let _w1 = send_uni_frame(us.clone(), 0xAA).await;
    let got1 = tokio::time::timeout(Duration::from_secs(2), entered_rx.recv())
        .await
        .expect("frame 1 did not reach udp.send_to")
        .unwrap();
    assert_eq!(got1.len(), 100);
    // While frame 1 is blocked inside udp.send_to, its 100-byte reservation MUST remain held.
    assert_eq!(conn.uni_inflight_budget.available_permits(), 28);

    // Frame 2 (100 bytes) cannot exceed the 128-byte budget while frame 1 is blocked.
    let _w2 = send_uni_frame(us.clone(), 0xBB).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(80), entered_rx.recv())
            .await
            .is_err(),
        "frame 2 bypassed aggregate budget while frame 1 was blocked in udp.send_to"
    );

    // Unblock frame 1 -> its permit drops -> frame 2 acquires budget and reaches udp.send_to.
    gate.notify_one();
    let got2 = tokio::time::timeout(Duration::from_secs(2), entered_rx.recv())
        .await
        .expect("frame 2 did not proceed after frame 1 unblocked")
        .unwrap();
    assert_eq!(got2.len(), 100);
    assert_eq!(got2[0], 0xBB);
    gate.notify_one();
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(conn.uni_inflight_budget.available_permits(), 128);
    h.abort();
}

struct ReentrantFeedingUdpSend {
    store: IDStore<(AnyUdpSend, SocksAddr)>,
    id: u16,
    remaining_feeds: AtomicUsize,
    fail_on_call: Option<usize>,
    calls: AtomicUsize,
    received: Arc<std::sync::Mutex<Vec<Bytes>>>,
}

#[async_trait]
impl UdpSend for ReentrantFeedingUdpSend {
    async fn send_to(&self, buf: Bytes, _addr: SocksAddr) -> Result<usize, SError> {
        let call_idx = self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_on_call == Some(call_idx) {
            return Err(SError::Io(std::io::Error::other(
                "simulated overflow send failure",
            )));
        }
        self.received.lock().unwrap().push(buf.clone());
        // Feed another datagram while the prelude drain is running to force promotion with non-empty overflow.
        if self
            .remaining_feeds
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
        {
            let next_tag = (call_idx + 1) as u8;
            let buffered = self
                .store
                .feed_datagram(self.id, Bytes::copy_from_slice(&[next_tag]))
                .await?;
            assert!(
                buffered,
                "expected datagram {next_tag} to buffer while slot is still pending"
            );
        }
        Ok(buf.len())
    }
}

#[tokio::test]
async fn id_store_promotion_delivers_overflow_datagrams_and_rolls_back_on_error() {
    // 1. Continuous arrivals across all MAX_PRELUDE_ROUNDS drains leave overflow on promotion;
    // every single datagram must be delivered in order without dropping overflow.
    let store: IDStore<(AnyUdpSend, SocksAddr)> = IDStore::default();
    assert!(
        store
            .feed_datagram(88, Bytes::from_static(&[0]))
            .await
            .unwrap()
    );
    let received = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sender = Arc::new(ReentrantFeedingUdpSend {
        store: store.clone(),
        id: 88,
        // 4 re-entrant feeds: rounds 0, 1, 2, 3 each trigger one more packet so round 4 promotes with [4] in overflow.
        remaining_feeds: AtomicUsize::new(4),
        fail_on_call: None,
        calls: AtomicUsize::new(0),
        received: received.clone(),
    });
    let mut session = AssociateRecvSession::new(store.clone());
    session
        .store_socket(88, "1.1.1.1:53".parse().unwrap(), sender)
        .await
        .unwrap();

    let got: Vec<u8> = received.lock().unwrap().iter().map(|b| b[0]).collect();
    assert_eq!(
        got,
        vec![0, 1, 2, 3, 4],
        "promotion dropped overflow datagrams"
    );

    // 2. If delivering an overflow datagram fails after promotion, the promoted slot is rolled back cleanly.
    let store_err: IDStore<(AnyUdpSend, SocksAddr)> = IDStore::default();
    assert!(
        store_err
            .feed_datagram(89, Bytes::from_static(&[0]))
            .await
            .unwrap()
    );
    let failing_overflow = Arc::new(ReentrantFeedingUdpSend {
        store: store_err.clone(),
        id: 89,
        remaining_feeds: AtomicUsize::new(4),
        // Call index 4 is the overflow packet delivered after promotion.
        fail_on_call: Some(4),
        calls: AtomicUsize::new(0),
        received: Arc::new(std::sync::Mutex::new(Vec::new())),
    });
    let owner = store_err.next_owner();
    let err = store_err
        .store_socket_with_prelude(89, owner, (failing_overflow, "1.1.1.1:53".parse().unwrap()))
        .await
        .unwrap_err();
    assert!(matches!(err, SError::Io(_)));
    assert!(
        !store_err.inner.read().unwrap().contains_key(&89),
        "promoted slot leaked after overflow send_to failure"
    );
}
