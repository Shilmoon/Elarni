//! Elarni: one SOCKS5 UDP association per app socket (source address and port) for every destination
//! but DNS. ipstack has one stream per source and destination; an association for each gave every
//! destination of one socket its own outbound socket and public port, so a peer-to-peer app (STUN,
//! WebRTC) could not reach its peer through the port the STUN server had reported.
//!
//! Only the accept loop opens an association, for a stream whose socket has none open, and its task
//! goes into the same task set as the streams. Each stream's task sends what the app sends to its
//! destination through the association's relay; what comes back from any host reaches the socket
//! through the replier of the socket's first stream. The association ends when the proxy closes its
//! control connection, or after the UDP timeout without a datagram either way; the socket's next
//! datagram opens a new one. A new association holds a reference to its opening stream's session
//! guard until the association ends, so receive-only sockets stay counted against `udp_max_sessions`.

use crate::{
    SessionGuard, create_tcp_stream, create_udp_stream, datagram_buffer, handle_proxy_session,
    proxy_handler::ProxyHandlerManager,
    session_info::{IpProtocol, SessionInfo},
};
use ipstack::{IpStackUdpReplier, IpStackUdpStream};
use socks5_impl::protocol::{Address, StreamOperation, UdpHeader};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{io::AsyncReadExt, net::UdpSocket, sync::watch, task::JoinSet, time::Instant};

/// The open associations by app socket.
#[derive(Default)]
pub(crate) struct UdpSockets(Arc<Mutex<HashMap<SocketAddr, Association>>>);

impl UdpSockets {
    /// The association of the stream's app socket: the open one, or a new one whose task goes into
    /// `tasks`. One that ended counts as missing, also before its task has removed it.
    pub(crate) fn association(
        &self,
        udp: &IpStackUdpStream,
        mgr: &Arc<dyn ProxyHandlerManager>,
        timeout: Duration,
        guard: &Arc<SessionGuard>,
        tasks: &mut JoinSet<()>,
    ) -> Association {
        let socket = udp.local_addr();
        let mut table = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(association) = table.get(&socket).filter(|association| !association.closed()) {
            return association.clone();
        }
        let (state, receiver) = watch::channel(State::Opening);
        let association = Association {
            state: receiver,
            activity: Arc::new(Activity::new()),
        };
        table.insert(socket, association.clone());
        drop(table);
        let info = SessionInfo::new(socket, udp.peer_addr(), IpProtocol::Udp);
        let ending = Ending {
            state,
            table: self.0.clone(),
            socket,
            activity: association.activity.clone(),
            _session: guard.clone(),
        };
        let (mgr, replier) = (mgr.clone(), udp.replier());
        tasks.spawn(async move {
            if let Err(err) = associate(info, mgr, replier, &ending, timeout).await {
                log::info!("Ending {info} with \"{err}\"");
            } else {
                log::info!("Ending {info}");
            }
        });
        association
    }
}

/// An app socket's association, as the accept loop and its streams hold it.
#[derive(Clone)]
pub(crate) struct Association {
    state: watch::Receiver<State>,
    activity: Arc<Activity>,
}

impl Association {
    fn closed(&self) -> bool {
        matches!(*self.state.borrow(), State::Closed)
    }
}

enum State {
    Opening,
    Open(Arc<UdpSocket>),
    Closed,
}

/// When a datagram last passed either way: a stamp each one sets, not a timer each one resets.
struct Activity {
    started: Instant,
    // Milliseconds after `started`.
    last: AtomicU64,
}

impl Activity {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            last: AtomicU64::new(0),
        }
    }

    fn touch(&self) {
        let elapsed = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last.store(elapsed, Ordering::Relaxed);
    }

    fn last(&self) -> Instant {
        self.started + Duration::from_millis(self.last.load(Ordering::Relaxed))
    }
}

/// Closes the association when its task ends, also when it is aborted, and removes it from the table
/// unless a new association has replaced it there.
struct Ending {
    state: watch::Sender<State>,
    table: Arc<Mutex<HashMap<SocketAddr, Association>>>,
    socket: SocketAddr,
    activity: Arc<Activity>,
    _session: Arc<SessionGuard>,
}

impl Drop for Ending {
    fn drop(&mut self) {
        self.state.send_replace(State::Closed);
        let mut table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        if table
            .get(&self.socket)
            .is_some_and(|association| Arc::ptr_eq(&association.activity, &self.activity))
        {
            table.remove(&self.socket);
        }
    }
}

/// Opens the association, as a UDP session did before (its own control connection, which keeps it),
/// then hands what the relay sends to the app socket until the association ends. A datagram that
/// cannot be delivered is dropped alone: the association carries every destination of the socket.
async fn associate(
    info: SessionInfo,
    mgr: Arc<dyn ProxyHandlerManager>,
    replier: IpStackUdpReplier,
    ending: &Ending,
    timeout: Duration,
) -> crate::Result<()> {
    let proxy_handler = mgr.new_proxy_handler(info, true).await?;
    let server_addr = proxy_handler.lock().await.get_server_addr();
    log::info!("Beginning {info}");
    let mut control = create_tcp_stream(server_addr).await?;
    let relay_addr = handle_proxy_session(&mut control, proxy_handler)
        .await?
        .ok_or("udp associate failed")?;
    let relay = Arc::new(create_udp_stream(relay_addr).await?);
    let activity = &ending.activity;
    activity.touch();
    ending.state.send_replace(State::Open(relay.clone()));

    let idle = tokio::time::sleep_until(activity.last() + timeout);
    tokio::pin!(idle);
    let mut buffer = datagram_buffer();
    let mut control_buffer = [0_u8; 1];
    loop {
        buffer.clear();
        tokio::select! {
            () = &mut idle => {
                // The stamp moved since the timer was set: wait out the rest from the last datagram.
                let deadline = activity.last() + timeout;
                if deadline <= Instant::now() {
                    return Ok(());
                }
                idle.as_mut().reset(deadline);
            }
            len = control.read(&mut control_buffer) => {
                if len? == 0 {
                    return Ok(());
                }
            }
            len = relay.recv_buf(&mut buffer) => {
                let len = len?;
                activity.touch();
                crate::traffic_status::traffic_status_update(0, len)?;
                let header = match UdpHeader::retrieve_from_stream(&mut &buffer[..len]) {
                    Ok(header) => header,
                    Err(err) => {
                        log::debug!("{info}: dropped a relay datagram without a SOCKS UDP header: {err}");
                        continue;
                    }
                };
                let data = &buffer[header.len()..len];
                match reply_sender(&header.address, replier.local_addr()) {
                    Some(sender) => {
                        if let Err(err) = replier.send_from(sender, data) {
                            log::debug!("{info}: dropped a reply from {sender}: {err}");
                        }
                    }
                    None => log::debug!("{info}: dropped a reply from {}", header.address),
                }
            }
        }
    }
}

/// Sends what the app sends to the stream's destination through the socket's association, until the
/// stream ends, a send fails or the association ends. Replies reach the app through the association.
pub(crate) async fn relay_stream(mut udp: IpStackUdpStream, association: Association, info: SessionInfo) -> crate::Result<()> {
    let Association { mut state, activity } = association;
    // An association whose task is gone without a word ended too.
    let relay = match state.wait_for(|state| !matches!(state, State::Opening)).await.as_deref() {
        Ok(State::Open(relay)) => relay.clone(),
        _ => return Ok(()),
    };
    log::info!("Beginning {info}");
    // Each datagram goes out behind the SOCKS5 header of the stream's destination, read in after it.
    // Elarni (3.2): let the buffer grow to the actual datagram size instead of reserving 64 KiB
    // upfront for every live UDP flow, and trim back after occasional jumbo datagrams.
    let mut datagram = Vec::new();
    UdpHeader::new(0, udp.peer_addr().into()).write_to_stream(&mut datagram)?;
    let header = datagram.len();
    let closed = closed(&mut state);
    tokio::pin!(closed);
    loop {
        datagram.truncate(header);
        if datagram.capacity() > header + 4096 {
            datagram.shrink_to(header + 4096);
        }
        tokio::select! {
            res = udp.recv_datagram(&mut datagram) => {
                let Some(len) = res? else {
                    break;
                };
                crate::traffic_status::traffic_status_update(len, 0)?;
                relay.send(&datagram).await?;
                activity.touch();
            }
            () = &mut closed => break,
        }
    }
    log::info!("Ending {info}");
    Ok(())
}

/// Waits until the association has ended.
async fn closed(state: &mut watch::Receiver<State>) {
    let _ = state.wait_for(|state| matches!(state, State::Closed)).await;
}

/// The sender a relayed datagram reaches the app socket from: the one the relay names, the same host
/// the app knows (the core names a FakeDNS address the app sent to by it). None when that cannot be the
/// source of a packet to the socket: a domain, zeros, port 0, or the other address family.
fn reply_sender(reported: &Address, socket: SocketAddr) -> Option<SocketAddr> {
    let Address::SocketAddress(reported) = reported else {
        return None;
    };
    let sender = SocketAddr::new(reported.ip().to_canonical(), reported.port());
    let usable = sender.is_ipv4() == socket.is_ipv4() && !sender.ip().is_unspecified() && sender.port() != 0;
    usable.then_some(sender)
}

#[cfg(test)]
mod tests {
    use socks5_impl::protocol::Address;
    use std::net::SocketAddr;

    // A relayed datagram reaches the app socket from the sender the relay names, which may be another
    // port or another host than any the socket sent to. A name that cannot be the source of a packet to
    // the socket drops the datagram: a domain, zeros, port 0, or the other address family. FakeDNS
    // addresses are not special: the core names the address the app knows.
    #[test]
    fn a_reply_comes_from_the_sender_the_relay_names_when_it_can() {
        let socket = |text: &str| text.parse::<SocketAddr>().unwrap();
        let sent_by = |text: &str| Address::SocketAddress(socket(text));
        let domain = || Address::DomainAddress("example.com".into(), 5000);
        // The app socket, the sender the reply names, and the source the app sees it from.
        for (app, reported, source) in [
            ("10.0.0.2:40000", sent_by("192.0.2.77:5000"), Some("192.0.2.77:5000")),
            ("10.0.0.2:40000", sent_by("192.0.2.10:39002"), Some("192.0.2.10:39002")),
            ("10.0.0.2:40000", sent_by("198.18.5.5:39001"), Some("198.18.5.5:39001")),
            ("10.0.0.2:40000", sent_by("[::ffff:192.0.2.77]:5000"), Some("192.0.2.77:5000")),
            ("[fd00::2]:40000", sent_by("[2001:db8::77]:5000"), Some("[2001:db8::77]:5000")),
            ("[fd00::2]:40000", sent_by("[fc00::5]:443"), Some("[fc00::5]:443")),
            ("10.0.0.2:40000", domain(), None),
            ("[fd00::2]:40000", domain(), None),
            ("10.0.0.2:40000", sent_by("0.0.0.0:0"), None),
            ("10.0.0.2:40000", sent_by("0.0.0.0:5000"), None),
            ("10.0.0.2:40000", sent_by("[::ffff:0.0.0.0]:5000"), None),
            ("10.0.0.2:40000", sent_by("192.0.2.77:0"), None),
            ("[fd00::2]:40000", sent_by("[::]:5000"), None),
            ("[fd00::2]:40000", sent_by("[2001:db8::77]:0"), None),
            ("10.0.0.2:40000", sent_by("[2001:db8::77]:5000"), None),
            ("[fd00::2]:40000", sent_by("192.0.2.77:5000"), None),
            ("[fd00::2]:40000", sent_by("[::ffff:192.0.2.77]:5000"), None),
        ] {
            let message = format!("app socket {app}, the reply names {reported}");
            assert_eq!(super::reply_sender(&reported, socket(app)), source.map(socket), "{message}");
        }
    }
}
