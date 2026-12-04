//! This module is shared by sunnyquic and shadowquic
//! It handles the general tcp/udp proxying logic over quic connection
//! It contains an optional authentication feature for sunnyquic only

use std::{
    collections::{
        HashMap,
        hash_map::{self, Entry},
    },
    io::Cursor,
    mem::replace,
    ops::Deref,
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::{BufMut, Bytes, BytesMut};
use tokio::{
    io::{AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{
        Mutex, Semaphore, SetOnce,
        watch::{Receiver, Sender, channel},
    },
};
use tracing::{Instrument, Level, debug, error, event, info, trace, warn};

use crate::{
    AnyUdpRecv, AnyUdpSend, UdpSend, UdpSendExt,
    error::{SError, SResult},
    msgs::{
        SDecode, SEncode,
        socks5::SocksAddr,
        squic::{ConnStats, SQPacketDatagramHeader, SQReq, SQUdpControlHeader, SunnyCredential},
    },
    quic::QuicConnection,
};

pub(crate) mod early;
pub mod inbound;
pub mod outbound;
#[cfg(all(test, feature = "shadowquic-quinn"))]
mod udp_send_tests;
mod uni_pool;

#[cfg(test)]
mod udp_recv_tests;
#[cfg(test)]
mod udp_robustness_tests;

/// SQuic connection, it is shared by shadowquic and sunnyquic and is a wrapper of quic connection.
/// It contains a connection object and two ID store for managing UDP sockets.
/// The IDStore stores the mapping between ids and the destionation addresses as well as associated sockets
#[derive(Clone)]
pub struct SQConn<T: QuicConnection>(Arc<SQConnInner<T>>);

pub struct SQConnInner<T: QuicConnection> {
    pub(crate) conn: T,
    pub authed: SetOnce<SResult<String>>,
    pub(crate) send_id_store: IDStore<()>,
    pub(crate) recv_id_store: IDStore<(AnyUdpSend, SocksAddr)>,
    /// The streams udp over stream is sent on.
    uni_pool: uni_pool::UniPool<T::SendStream>,
    /// Latest successful peer stats response and the time it was received.
    pub stats: Mutex<Option<SQConnStats>>,
    /// Serialize remote refreshes without blocking readers of the cached sample.
    pub(crate) stats_refresh: Mutex<()>,
    /// Set once the peer rejects or fails `GetConnStats`, avoiding per-request retries.
    pub(crate) stats_unsupported: AtomicBool,
    /// Earliest time to retry `GetConnStats` after a transient timeout.
    pub(crate) stats_retry_after: Mutex<Option<Instant>>,
    /// Aggregate in-flight payload byte budget across concurrent UDP-over-stream readers.
    pub(crate) uni_inflight_budget: Arc<Semaphore>,
    /// Instant the connection established.
    pub birth_time: Instant,
}

impl<T: QuicConnection> SQConn<T> {
    pub(crate) fn new(conn: T, authed: SetOnce<SResult<String>>) -> SQConn<T> {
        SQConn(Arc::new(SQConnInner {
            conn,
            authed,
            send_id_store: Default::default(),
            recv_id_store: IDStore::default(),
            uni_pool: Default::default(),
            stats: Default::default(),
            stats_refresh: Default::default(),
            stats_unsupported: AtomicBool::new(false),
            stats_retry_after: Default::default(),
            uni_inflight_budget: Arc::new(Semaphore::new(UNI_INFLIGHT_MAX_BYTES)),
            birth_time: Instant::now(),
        }))
    }
}

impl<T: QuicConnection> Deref for SQConn<T> {
    type Target = SQConnInner<T>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T: QuicConnection> Deref for SQConnInner<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.conn
    }
}

#[derive(Clone)]
pub struct SQConnStats {
    pub uplink: ConnStats,
    pub downlink: ConnStats,
    pub time: Instant,
    pub birth_time: Instant,
}

async fn wait_sunny_auth<T: QuicConnection>(conn: &SQConn<T>) -> SResult<String> {
    match tokio::time::timeout(Duration::from_millis(3200), conn.authed.wait()).await {
        Ok(Ok(name)) => Ok(name.clone()),
        Ok(Err(SError::SunnyAuthError(_))) => {
            Err(SError::SunnyAuthError("Wrong password/username".into()))
        }
        Err(_) => Err(SError::SunnyAuthError("timeout".into())),
        _ => unreachable!(),
    }
}

pub(crate) async fn auth_sunny<T: QuicConnection>(
    conn: &SQConn<T>,
    username: &str,
    user_hash: SunnyCredential,
) -> SResult<()> {
    if conn.authed.get().is_none() {
        let request = SQReq::SQAuthenticate(user_hash);
        let (mut send, _recv, _id) = conn.conn.open_bi().await?;
        let early = conn.conn.early_data_outcome(&send);
        let sent = request.encode(&mut send).await;
        // A server that rejects 0-RTT discards the request with the rest of
        // the early data and would never learn who this is: send it again.
        let rejected = match early {
            Some(outcome) if sent.is_err() => outcome.await?,
            Some(outcome) => {
                // Set already when another task authenticated in the meantime.
                let _ = conn.authed.set(Ok(username.to_string()));
                outcome.await?
            }
            None => false,
        };
        if rejected {
            let (mut send, _recv, _id) = conn.conn.open_bi().await?;
            request.encode(&mut send).await?;
        } else {
            sent?;
        }
        debug!(
            event = "security:authentication_request_sent",
            "authentication request sent"
        );
        let _ = conn.authed.set(Ok(username.to_string()));
    }
    Ok(())
}

pub(crate) struct NotifyBuffer {
    pub(crate) notify: Sender<()>,
    pub(crate) buffer: Vec<Bytes>,
    /// When this pending slot was created or last restarted.
    pub(crate) created: tokio::time::Instant,
    /// Session generation token currently draining preludes before promoting this slot.
    pub(crate) claiming_owner: Option<u64>,
}

/// A datagram or unistream can overtake the control header that announces its
/// context id, so input for an unknown id is kept for a short time. The peer
/// decides how much of it arrives, so the backlog is bounded: at most
/// `PENDING_MAX_PACKETS` datagrams per connection, none older than `PENDING_TTL`.
const PENDING_MAX_PACKETS: usize = 2048;
const PENDING_TTL: Duration = Duration::from_secs(5);
const UNI_FRAME_READ_TIMEOUT: Duration = Duration::from_secs(5);
const UNI_FRAME_CHUNK_SIZE: usize = 4096;
#[cfg(target_os = "ios")]
const UNI_INFLIGHT_MAX_BYTES: usize = 2 * 1024 * 1024;
#[cfg(not(target_os = "ios"))]
const UNI_INFLIGHT_MAX_BYTES: usize = 8 * 1024 * 1024;

impl NotifyBuffer {
    fn new(notify: Sender<()>) -> Self {
        Self {
            notify,
            buffer: Vec::new(),
            created: tokio::time::Instant::now(),
            claiming_owner: None,
        }
    }
    fn expired(&self) -> bool {
        self.created.elapsed() > PENDING_TTL
    }
    /// The backlog to deliver once the id is announced. An expired backlog
    /// belongs to an earlier use of the id and is dropped.
    fn into_fresh_buffer(self) -> (Sender<()>, Vec<Bytes>) {
        let buffer = if self.expired() {
            Vec::new()
        } else {
            self.buffer
        };
        (self.notify, buffer)
    }
}

#[derive(Clone)]
pub(crate) struct OwnedSlot<T> {
    pub(crate) owner: u64,
    pub(crate) val: T,
}

// Use watch channel here. Notify is not suitable here
// see https://github.com/tokio-rs/tokio/issues/3757
type IDStoreVal<T> = Result<OwnedSlot<T>, NotifyBuffer>;
/// IDStore is a thread-safe store for managing UDP sockets and their associated ids.
/// It uses a `std::sync::RwLock<HashMap<...>>` (never held across `.await`) and
/// tracks a per-session generation token (`owner`) so synchronous `Drop` cleanup
/// only removes entries created by that session.
#[derive(Clone)]
pub(crate) struct IDStore<T = (AnyUdpSend, SocksAddr)> {
    pub(crate) id_counter: Arc<AtomicU16>,
    pub(crate) owner_counter: Arc<AtomicU64>,
    pub(crate) inner: Arc<RwLock<HashMap<u16, IDStoreVal<T>>>>,
    /// Datagrams held for unannounced ids, see `PENDING_MAX_PACKETS`.
    pending_packets: Arc<AtomicUsize>,
}

impl<T> Default for IDStore<T> {
    fn default() -> Self {
        Self {
            id_counter: Default::default(),
            owner_counter: Default::default(),
            inner: Default::default(),
            pending_packets: Default::default(),
        }
    }
}

impl<T> IDStore<T>
where
    T: Clone,
{
    pub(crate) fn next_owner(&self) -> u64 {
        self.owner_counter.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn read_inner(&self) -> std::sync::RwLockReadGuard<'_, HashMap<u16, IDStoreVal<T>>> {
        self.inner.read().unwrap_or_else(|e| e.into_inner())
    }

    fn write_inner(&self) -> std::sync::RwLockWriteGuard<'_, HashMap<u16, IDStoreVal<T>>> {
        self.inner.write().unwrap_or_else(|e| e.into_inner())
    }

    fn get_socket_or_notify(&self, id: u16) -> Result<T, Receiver<()>> {
        if let Some(r) = self.read_inner().get(&id) {
            return match r {
                Ok(slot) => Ok(slot.val.clone()),
                Err(x) => Err(x.notify.subscribe()),
            };
        }
        // Recheck under write lock.
        match self.write_inner().entry(id) {
            Entry::Occupied(occupied_entry) => match occupied_entry.get() {
                Ok(slot) => Ok(slot.val.clone()),
                Err(x) => Err(x.notify.subscribe()),
            },
            Entry::Vacant(vacant_entry) => {
                let (s, r) = channel(());
                vacant_entry.insert(Err(NotifyBuffer::new(s)));
                Err(r)
            }
        }
    }

    fn try_get_socket(&self, id: u16) -> Option<T> {
        match self.read_inner().get(&id) {
            Some(Ok(slot)) => Some(slot.val.clone()),
            _ => None,
        }
    }

    async fn get_socket_or_wait(&self, id: u16) -> Result<T, SError> {
        match self.get_socket_or_notify(id) {
            Ok(r) => Ok(r),
            Err(mut n) => {
                // This may fail if UDP session is closed right at this moment.
                match tokio::time::timeout(PENDING_TTL, n.changed()).await {
                    Ok(changed) => changed.map_err(|_| {
                        SError::UDPSessionClosed("notify sender dropped".to_string())
                    })?,
                    Err(_) => {
                        self.forget_pending(id);
                        return Err(SError::UDPSessionClosed(
                            "context id not announced in time".to_string(),
                        ));
                    }
                }
                let ret = self
                    .try_get_socket(id)
                    .ok_or(SError::UDPSessionClosed("UDP session closed".to_string()))?;
                Ok(ret)
            }
        }
    }

    /// Drops the slot of an id nobody announced, unless datagrams wait in it.
    fn forget_pending(&self, id: u16) {
        let mut h = self.write_inner();
        if matches!(h.get(&id), Some(Err(n)) if n.buffer.is_empty() && n.claiming_owner.is_none()) {
            h.remove(&id);
        }
    }

    fn release_pending(&self, packets: usize) {
        let _ = self
            .pending_packets
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |held| {
                Some(held.saturating_sub(packets))
            });
    }

    fn remove_owned(&self, ids: impl IntoIterator<Item = u16>, owner: u64) -> usize {
        let mut h = self.write_inner();
        let mut removed = 0;
        for id in ids {
            if matches!(h.get(&id), Some(Ok(slot)) if slot.owner == owner) {
                h.remove(&id);
                removed += 1;
            }
        }
        removed
    }

    #[allow(dead_code)]
    async fn store_socket(&self, id: u16, val: T) -> Option<Vec<Bytes>> {
        let owner = self.next_owner();
        let mut h = self.write_inner();
        trace!(
            event = "squic:receive_socket_count",
            "receiving side alive socket number: {}",
            h.len()
        );
        let r = h.get_mut(&id);
        if let Some(s) = r {
            match s {
                Ok(_) => {
                    error!(
                        event = "squic:context_id_conflict",
                        "id:{} already exists", id
                    );
                }
                Err(_) => {
                    let notify = replace(s, Ok(OwnedSlot { owner, val }));
                    match notify {
                        Ok(_) => unreachable!("should be notify"),
                        Err(n) => {
                            self.release_pending(n.buffer.len());
                            let (notify, buffer) = n.into_fresh_buffer();
                            notify.send(()).unwrap_or_else(|_| {
                                debug!(
                                    event = "squic:context_subscriber_missing",
                                    "id:{} notifier without subscriber", id
                                )
                            });
                            event!(
                                Level::TRACE,
                                event = "squic:context_notified",
                                "notify socket id:{}",
                                id
                            );
                            return Some(buffer);
                        }
                    }
                }
            }
        } else {
            h.insert(id, Ok(OwnedSlot { owner, val }));
        }
        None
    }

    fn fetch_new_id(&self, owner: u64, val: T) -> SResult<u16> {
        let mut inner = self.write_inner();
        // Every id is taken: searching for a free one would never end.
        if inner.len() > u16::MAX as usize {
            return Err(SError::UDPSessionClosed(
                "all udp context ids of this connection are in use".into(),
            ));
        }
        trace!(
            event = "squic:send_socket_count",
            "sending side socket number: {}",
            inner.len()
        );
        let mut r;
        loop {
            r = self
                .id_counter
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst); // Wrapping occurred if overflow
            if let Entry::Vacant(e) = inner.entry(r) {
                e.insert(Ok(OwnedSlot { owner, val }));
                break;
            }
        }
        Ok(r)
    }
}

impl IDStore {
    /// Delivers a datagram to its association. Returns `true` when the id is
    /// not announced yet and the datagram waits in the bounded backlog.
    async fn feed_datagram(&self, id: u16, packet: Bytes) -> SResult<bool> {
        let ready = {
            let lock = self.read_inner();
            match lock.get(&id) {
                Some(Ok(slot)) => Some(slot.val.clone()),
                _ => None,
            }
        };
        if let Some((socket, addr)) = ready {
            // Nonblocking sender
            socket.try_send_to(packet, addr).await?;
            return Ok(false);
        }

        let ready_target = {
            let mut lock = self.write_inner();
            // Recheck under write lock.
            if let Some(Ok(slot)) = lock.get(&id) {
                Some(slot.val.clone())
            } else {
                if let Some(Err(pending)) = lock.get_mut(&id)
                    && pending.expired()
                    && pending.claiming_owner.is_none()
                {
                    // Left over from an earlier use of this id.
                    self.release_pending(pending.buffer.len());
                    pending.buffer.clear();
                    pending.created = tokio::time::Instant::now();
                }
                if self.pending_packets.load(Ordering::Relaxed) >= PENDING_MAX_PACKETS {
                    debug!(
                        event = "squic:datagram_dropped",
                        context_id = id,
                        "backlog for unannounced context ids is full, dropping datagram"
                    );
                    return Ok(lock.contains_key(&id));
                }
                self.pending_packets.fetch_add(1, Ordering::Relaxed);
                match lock.entry(id) {
                    Entry::Occupied(mut entry) => {
                        if let Err(pending) = entry.get_mut() {
                            pending.buffer.push(packet);
                        }
                    }
                    Entry::Vacant(entry) => {
                        let (s, _r) = channel(());
                        let mut pending = NotifyBuffer::new(s);
                        pending.buffer.push(packet);
                        entry.insert(Err(pending));
                    }
                }
                return Ok(true);
            }
        };
        if let Some((socket, addr)) = ready_target {
            socket.try_send_to(packet, addr).await?;
            return Ok(false);
        }
        Ok(true)
    }

    /// Frees the slots of unannounced ids that are older than `PENDING_TTL`.
    /// Returns whether younger ones remain.
    fn purge_expired(&self) -> bool {
        let mut h = self.write_inner();
        h.retain(|_, slot| !matches!(slot, Err(n) if n.expired() && n.claiming_owner.is_none()));
        let mut packets = 0;
        let mut pending = false;
        for slot in h.values() {
            if let Err(n) = slot {
                pending = true;
                packets += n.buffer.len();
            }
        }
        self.pending_packets.store(packets, Ordering::Relaxed);
        pending
    }

    fn release_claim(&self, id: u16, owner: u64) {
        let mut h = self.write_inner();
        if let Some(Err(n)) = h.get_mut(&id)
            && n.claiming_owner == Some(owner)
        {
            n.claiming_owner = None;
        }
    }

    async fn store_socket_with_prelude(
        &self,
        id: u16,
        owner: u64,
        val: (Arc<dyn UdpSend>, SocksAddr),
    ) -> SResult<()> {
        enum GuardState {
            Disarmed,
            Claimed,
            Promoted,
        }
        struct ClaimGuard<'a> {
            store: &'a IDStore,
            id: u16,
            owner: u64,
            state: GuardState,
        }
        impl Drop for ClaimGuard<'_> {
            fn drop(&mut self) {
                match self.state {
                    GuardState::Disarmed => {}
                    GuardState::Claimed => self.store.release_claim(self.id, self.owner),
                    GuardState::Promoted => {
                        self.store.remove_owned([self.id], self.owner);
                    }
                }
            }
        }

        // Drain any early datagrams with the lock released while holding a generation-checked
        // RAII claim guard on `id` so cancellation or errors during `send_to` never strand it.
        const MAX_PRELUDE_ROUNDS: usize = 4;
        let mut claim_guard = ClaimGuard {
            store: self,
            id,
            owner,
            state: GuardState::Disarmed,
        };
        for round in 0..=MAX_PRELUDE_ROUNDS {
            enum Action {
                AlreadyOwned,
                Drain(Vec<Bytes>),
                Promoted(Option<Sender<()>>, Vec<Bytes>),
            }

            let action = {
                let mut h = self.write_inner();
                trace!(
                    event = "squic:receive_socket_count",
                    "receiving side alive socket number: {}",
                    h.len()
                );
                match h.get_mut(&id) {
                    Some(Ok(existing)) => {
                        if existing.owner == owner {
                            claim_guard.state = GuardState::Disarmed;
                            Action::AlreadyOwned
                        } else {
                            error!(
                                event = "squic:context_id_conflict",
                                "id:{} already exists", id
                            );
                            return Err(SError::UDPSessionClosed(format!(
                                "context id {id} already owned by another session"
                            )));
                        }
                    }
                    Some(Err(pending)) => {
                        if let Some(claiming) = pending.claiming_owner
                            && claiming != owner
                        {
                            error!(
                                event = "squic:context_id_conflict",
                                "id:{} is being claimed by another session", id
                            );
                            return Err(SError::UDPSessionClosed(format!(
                                "context id {id} already claimed by another session"
                            )));
                        }
                        if round < MAX_PRELUDE_ROUNDS
                            && !pending.buffer.is_empty()
                            && !pending.expired()
                        {
                            pending.claiming_owner = Some(owner);
                            claim_guard.state = GuardState::Claimed;
                            let batch = std::mem::take(&mut pending.buffer);
                            self.release_pending(batch.len());
                            Action::Drain(batch)
                        } else {
                            let Some(slot) = h.get_mut(&id) else {
                                unreachable!("checked present");
                            };
                            let prev = replace(
                                slot,
                                Ok(OwnedSlot {
                                    owner,
                                    val: val.clone(),
                                }),
                            );
                            match prev {
                                Ok(_) => unreachable!("checked pending"),
                                Err(n) => {
                                    self.release_pending(n.buffer.len());
                                    let (notify, overflow) = n.into_fresh_buffer();
                                    claim_guard.state = if overflow.is_empty() {
                                        GuardState::Disarmed
                                    } else {
                                        GuardState::Promoted
                                    };
                                    Action::Promoted(Some(notify), overflow)
                                }
                            }
                        }
                    }
                    None => {
                        h.insert(
                            id,
                            Ok(OwnedSlot {
                                owner,
                                val: val.clone(),
                            }),
                        );
                        claim_guard.state = GuardState::Disarmed;
                        Action::Promoted(None, Vec::new())
                    }
                }
            };

            match action {
                Action::AlreadyOwned => return Ok(()),
                Action::Drain(batch) => {
                    let (socket, addr) = &val;
                    for bytes in batch {
                        socket.send_to(bytes, addr.clone()).await?;
                    }
                }
                Action::Promoted(notify, overflow) => {
                    if !overflow.is_empty() {
                        let (socket, addr) = &val;
                        for bytes in overflow {
                            socket.send_to(bytes, addr.clone()).await?;
                        }
                        claim_guard.state = GuardState::Disarmed;
                    }
                    if let Some(notify) = notify {
                        notify.send(()).unwrap_or_else(|_| {
                            debug!(
                                event = "squic:context_subscriber_missing",
                                "id:{} notifier without subscriber", id
                            )
                        });
                        event!(
                            Level::TRACE,
                            event = "squic:context_notified",
                            "notify socket id:{}",
                            id
                        );
                    }
                    return Ok(());
                }
            }
        }
        unreachable!("loop terminates on round == MAX_PRELUDE_ROUNDS");
    }
}

/// AssociateSendSession is a session for sending UDP packets.
/// It is created for each association task
/// The local dst_map works as a inverse map from destination to id
/// When session ended, the ids created by this session will be removed from the IDStore.
struct AssociateSendSession<C: QuicConnection> {
    id_store: IDStore<()>,
    owner: u64,
    dst_map: HashMap<SocksAddr, u16>,
    conn: SQConn<C>,
    /// Key of this association's streams in the connection's stream pool.
    association: u64,
}
impl<C: QuicConnection> AssociateSendSession<C> {
    pub async fn get_id_or_insert(&mut self, addr: &SocksAddr) -> SResult<(u16, bool)> {
        if let Some(id) = self.dst_map.get(addr) {
            Ok((*id, false))
        } else {
            let id = self.id_store.fetch_new_id(self.owner, ())?;
            self.dst_map.insert(addr.clone(), id);
            debug!(event = "squic:send_context_id_created", context_id = id, dst = %addr, "send session insert");
            Ok((id, true))
        }
    }
}

impl<C: QuicConnection> Drop for AssociateSendSession<C> {
    fn drop(&mut self) {
        // Dropping a stream finishes it.
        drop(self.conn.uni_pool.remove_association(self.association));
        let decrease = self
            .id_store
            .remove_owned(self.dst_map.values().copied(), self.owner);
        event!(
            Level::TRACE,
            event = "squic:send_context_ids_removed",
            "AssociateSendSession dropped, session id size:{}, {} ids cleaned",
            self.dst_map.len(),
            decrease
        );
    }
}
/// AssociateRecvSession is a session for receiving UDP ctrl stream.
/// It is created for each association task
/// There are two usages for id_map
/// First, it works as local cache avoiding using global store repeatedly which is more expensive
/// Second. it records ids created by this session and clean those ids when session ended.
struct AssociateRecvSession {
    id_store: IDStore<(AnyUdpSend, SocksAddr)>,
    owner: u64,
    id_map: HashMap<u16, SocksAddr>,
}
impl AssociateRecvSession {
    fn new(id_store: IDStore<(AnyUdpSend, SocksAddr)>) -> Self {
        let owner = id_store.next_owner();
        Self {
            id_store,
            owner,
            id_map: Default::default(),
        }
    }

    pub async fn store_socket(
        &mut self,
        id: u16,
        dst: SocksAddr,
        socks: AnyUdpSend,
    ) -> SResult<()> {
        if let hash_map::Entry::Vacant(e) = self.id_map.entry(id) {
            self.id_store
                .store_socket_with_prelude(id, self.owner, (socks, dst.clone()))
                .await?;
            debug!(event = "squic:receive_context_id_created", context_id = id, dst = %dst, "recv session insert");
            e.insert(dst);
        }
        Ok(())
    }
}

impl Drop for AssociateRecvSession {
    fn drop(&mut self) {
        let decrease = self
            .id_store
            .remove_owned(self.id_map.keys().copied(), self.owner);
        event!(
            Level::TRACE,
            event = "squic:receive_context_ids_removed",
            "AssociateRecvSession dropped, session id size:{}, {} ids cleaned",
            self.id_map.len(),
            decrease
        );
    }
}

/// Handle udp packets send
/// It watches the udp socket and sends the packets to the quic connection.
/// This function is symetrical for both clients and servers.
pub async fn handle_udp_send<C: QuicConnection>(
    mut send: C::SendStream,
    udp_recv: AnyUdpRecv,
    conn: SQConn<C>,
    over_stream: bool,
) -> Result<(), SError> {
    let mut down_stream = udp_recv;
    let mut session = AssociateSendSession {
        owner: conn.send_id_store.next_owner(),
        id_store: conn.send_id_store.clone(),
        dst_map: Default::default(),
        association: conn.uni_pool.new_association(),
        conn: conn.clone(),
    };
    let quic_conn = conn.conn.clone();
    let mut trace_seq = 0_u64;
    loop {
        let (bytes, dst) = down_stream.recv_from().await?;
        if !dst.is_encodable() {
            // Only this datagram is lost: the association carries other
            // destinations too.
            static LIMIT: crate::utils::log::LogRateLimit = crate::utils::log::LogRateLimit::new();
            if let Some(held_back) = LIMIT.allow() {
                warn!(
                    event = "squic:datagram_dropped",
                    held_back, "udp datagram dropped: its destination name is too long"
                );
            }
            continue;
        }
        let should_trace = tracing::enabled!(target: "shadowquic::squic::udp", Level::TRACE) && {
            let n = trace_seq;
            trace_seq = trace_seq.wrapping_add(1);
            n & 1023 == 0 // Trace the first packet, then every 1,024 packets.
        };
        if should_trace {
            trace!(target: "shadowquic::squic::udp", event = "squic:downstream_datagram_received", dst = %dst, "udp datagram received from down_stream");
        }
        let (id, is_new) = session.get_id_or_insert(&dst).await?;
        if should_trace {
            trace!(target: "shadowquic::squic::udp", event = "squic:context_id_resolved", context_id = id, dst = %dst, "session id resolved,is_new_id:{}", is_new);
        }
        //let span = trace_span!("udp", id = id);
        let ctl_header = SQUdpControlHeader {
            dst: dst.clone(),
            id,
        };
        let dg_header = SQPacketDatagramHeader { id };
        // A destination without a stream gets a new one, which starts with
        // the context id, whether the id is new or not.
        let uni = if over_stream {
            match conn.uni_pool.take(session.association, &dst) {
                Some(uni) => Some((uni, false)),
                None => Some((open_uni_making_room(&conn).await?, true)),
            }
        } else {
            None
        };

        if is_new {
            // Need to be sent first to make it cancel safe
            // A lonely datagram without sending the control header will causing
            // memoryleak in the peer.
            ctl_header.encode(&mut send).await?;
            tracing::trace!(event = "squic:control_header_sent", context_id = id, dst = %dst, "udp control header sent");
        }
        {
            let mut head = Vec::<u8>::new();
            if let Some((mut uni, fresh)) = uni {
                if fresh {
                    dg_header.encode(&mut head).await?
                }
                (bytes.len() as u16).encode(&mut head).await?;
                uni.write_all(&head).await?;
                uni.write_all(&bytes).await?;
                for unused in conn.uni_pool.put(session.association, &dst, uni) {
                    close_uni(unused).await;
                }
            } else {
                dg_header.encode(&mut head).await?;
                let mut content = BytesMut::with_capacity(2000);
                content.put(Bytes::from(head));
                content.put(bytes);
                let content = content.freeze();
                quic_conn.send_datagram(content).await?;
                if should_trace {
                    trace!(target: "shadowquic::squic::udp", event = "squic:datagram_sent", context_id = id, dst = %dst, "quic unreliable datagram sent to upstream");
                }
            }
        };
    }
    #[allow(unreachable_code)]
    Ok(())
}

/// Opens a unidirectional stream. While the peer allows no more streams, room
/// is made by closing streams of the connection, the least recently used first.
async fn open_uni_making_room<C: QuicConnection>(conn: &SQConn<C>) -> SResult<C::SendStream> {
    let open = QuicConnection::open_uni(&conn.conn);
    tokio::pin!(open);
    let mut patience = uni_pool::RoomPatience::new();
    loop {
        tokio::select! {
            biased;
            opened = &mut open => return Ok(opened?.0),
            _ = patience.wait() => {
                for unused in conn.uni_pool.take_room() {
                    close_uni(unused).await;
                }
            }
        }
    }
}

/// Finishes a stream: the peer sees its end and allows a new one in its place.
async fn close_uni<S: AsyncWrite + Unpin>(mut stream: S) {
    let _ = stream.shutdown().await;
}

/// Handle udp ctrl stream receive task
/// it retrieves the dst id pair from the bistream and records related socket and address
/// This function is symetrical for both clients and servers.
pub async fn handle_udp_recv_ctrl<C: QuicConnection>(
    mut recv: C::RecvStream,
    udp_socket: AnyUdpSend,
    conn: SQConn<C>,
) -> Result<(), SError> {
    let mut session = AssociateRecvSession::new(conn.recv_id_store.clone());
    loop {
        let SQUdpControlHeader { id, dst } = SQUdpControlHeader::decode(&mut recv).await?;
        info!(event = "squic:control_header_received", context_id = id, dst = %dst, "udp control header received");
        let _ = session
            .store_socket(id, dst, udp_socket.clone())
            .await
            .map_err(|e| {
                error!(
                    event = "squic:datagram_write_failed",
                    "failed to writing data to udp socket:{e}"
                )
            });
    }
    #[allow(unreachable_code)]
    Ok(())
}

/// Handle udp packet receive task
/// It watches udp packets from quic connection and sends them to the udp socket.
/// The udp socket could be downstream(inbound) or upstream(outbound)
/// This function is symetrical for both clients and servers.
pub async fn handle_udp_packet_recv<C: QuicConnection>(conn: SQConn<C>) -> Result<(), SError> {
    let id_store = conn.recv_id_store.clone();
    wait_sunny_auth(&conn).await?;
    let mut trace_seq = 0_u64;
    // Armed while datagrams wait for an unannounced id, so that an idle
    // connection has no timer.
    let mut sweep_at: Option<tokio::time::Instant> = None;
    loop {
        tokio::select! {
            _ = async { tokio::time::sleep_until(sweep_at.unwrap_or_else(tokio::time::Instant::now)).await }, if sweep_at.is_some() => {
                sweep_at = id_store
                    .purge_expired()
                    .then(|| tokio::time::Instant::now() + PENDING_TTL);
            }
            b = conn.read_datagram() => {
                let b = b?;
                let b = BytesMut::from(b);
                let mut cur = Cursor::new(b);
                // A datagram too short for its header is the peer's mistake, not
                // a reason to stop UDP reception for the whole connection.
                let Ok(SQPacketDatagramHeader{id}) = SQPacketDatagramHeader::decode(&mut cur).await else {
                    debug!(event = "squic:datagram_dropped", "dropping malformed quic datagram");
                    continue;
                };

                let should_trace = tracing::enabled!(target: "shadowquic::squic::udp", Level::TRACE) && {
                    let n = trace_seq;
                    trace_seq = trace_seq.wrapping_add(1);
                    n & 1023 == 0 // Trace the first packet, then every 1,024 packets.
                };
                if should_trace {
                    trace!(target: "shadowquic::squic::udp", event = "squic:datagram_received", context_id = id, "quic unreliable datagram received");
                }

                let pos = cur.position() as usize;
                match id_store.feed_datagram(id, cur.into_inner().split_off(pos).freeze()).await {
                    Ok(buffered) => {
                        if buffered && sweep_at.is_none() {
                            sweep_at = Some(tokio::time::Instant::now() + PENDING_TTL);
                        }
                    }
                    // A failed association must not stop UDP reception for the
                    // other associations sharing this QUIC connection.
                    Err(error @ SError::UdpSenderBusy(_)) => {
                        tracing::warn!(event = "squic:datagram_dropped", context_id = id, %error, "dropping UDP datagram due to sender busy");
                        continue;
                    }
                    Err(error) => {
                        tracing::warn!(event = "squic:datagram_delivery_failed", context_id = id, %error, "dropping UDP datagram after delivery failure");
                        continue;
                    }
                }
                if should_trace {
                    trace!(target: "shadowquic::squic::udp", event = "squic:datagram_forwarded", context_id = id, "quic unreliable datagram received sent to upstream");
                }
            }

            r = conn.accept_uni() => {
                let (mut uni_stream, _id) = r?;
                trace!(event = "squic:unidirectional_stream_accepted", "unistream accepted");
                let id_store = id_store.clone();
                let budget = conn.uni_inflight_budget.clone();
                let peer_addr = conn.remote_address();
                // Each unistream gets its own task: one that never names its
                // context id, or names one that is never announced, must not
                // stall the datagrams and unistreams behind it.
                tokio::spawn(async move {
                    let SQPacketDatagramHeader{id} = tokio::time::timeout(PENDING_TTL, SQPacketDatagramHeader::decode(&mut uni_stream))
                        .await
                        .map_err(|_| SError::UDPSessionClosed("udp stream sent no context id".to_string()))??;
                    trace!(event = "squic:context_resolution_started", context_id = id, "resolving datagram id");
                    // Gives up after `PENDING_TTL` if the id is never announced.
                    let (udp, addr) = id_store.get_socket_or_wait(id).await?;
                    info!(event = "squic:udp_stream_started", context_id = id, peer_addr = %peer_addr, dst = %addr, "udp over stream");
                    loop {
                        let l: usize = u16::decode(&mut uni_stream).await? as usize;
                        let (packet, _permit) = read_framed_udp_packet(&mut uni_stream, l, &budget, UNI_FRAME_READ_TIMEOUT).await?;
                        udp.send_to(packet, addr.clone()).await?;
                    }
                    #[allow(unreachable_code)]
                    (Ok(()) as Result<(), SError>)
                }.in_current_span());
            }
        }
    }
    #[allow(unreachable_code)]
    Ok(())
}

/// Reads a single length-prefixed UDP payload with an atomic per-frame budget
/// reservation that starts only once payload bytes arrive and stays held by the
/// returned permit through downstream UDP delivery.
async fn read_framed_udp_packet<R: tokio::io::AsyncRead + Unpin>(
    stream: &mut R,
    len: usize,
    budget: &Arc<Semaphore>,
    deadline: Duration,
) -> SResult<(Bytes, Option<tokio::sync::OwnedSemaphorePermit>)> {
    if len == 0 {
        return Ok((Bytes::new(), None));
    }
    if len > UNI_INFLIGHT_MAX_BYTES {
        return Err(SError::ProtocolViolation);
    }
    let read_all = async {
        // Wait for the first payload bytes before reserving budget or allocating
        // heap so stalled headers hold zero permits and zero memory.
        let mut scratch = [0u8; UNI_FRAME_CHUNK_SIZE];
        let first_to_read = len.min(scratch.len());
        let first_n = stream.read(&mut scratch[..first_to_read]).await?;
        if first_n == 0 {
            return Err(SError::from(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "unexpected EOF reading udp stream frame",
            )));
        }

        // Reserve the entire frame's budget atomically in a single permit so
        // concurrent incomplete frames cannot deadlock each other and the
        // reservation remains held until `udp.send_to` completes.
        let permit = budget
            .clone()
            .acquire_many_owned(len as u32)
            .await
            .map_err(|_| SError::UDPSessionClosed("udp frame budget closed".into()))?;

        let mut out = BytesMut::with_capacity(first_n);
        out.extend_from_slice(&scratch[..first_n]);
        while out.len() < len {
            let to_read = (len - out.len()).min(scratch.len());
            let n = stream.read(&mut scratch[..to_read]).await?;
            if n == 0 {
                return Err(SError::from(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "unexpected EOF reading udp stream frame",
                )));
            }
            out.extend_from_slice(&scratch[..n]);
        }
        Ok((out.freeze(), Some(permit)))
    };
    tokio::time::timeout(deadline, read_all)
        .await
        .map_err(|_| SError::UDPSessionClosed("udp stream frame read timed out".into()))?
}
