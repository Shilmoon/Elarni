//! Elarni: a pooled connection can stop passing packets while new connections to the same
//! server work: a censor froze the flow, a NAT entry was lost, the server's process
//! restarted. Nothing tells of it, and every new request went to that connection until its
//! idle timeout. [`Doubt`] notices, and [`Pace`] spaces the connections that take over. It
//! follows `transport/internet/carrier_doubt.go` in Elarni's Xray core, with the same times.

use std::{
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};

use tokio::{
    sync::watch,
    time::{Instant, sleep, sleep_until},
};

/// Milliseconds a connection may owe an answer before it is asked, and milliseconds the
/// answer to that may take. Both grow with the round trip, where that is long.
static SILENCE: AtomicU64 = AtomicU64::new(2000);
static PATIENCE: AtomicU64 = AtomicU64::new(2000);

const SILENCE_ROUND_TRIPS: u32 = 3;
const PATIENCE_ROUND_TRIPS: u32 = 6;
const MAX_ROUND_TRIP: Duration = Duration::from_secs(2);
/// Questions in one patience.
const PROBES: u32 = 4;

/// Sets both times, for tests that cannot wait seconds.
#[doc(hidden)]
pub fn set_times(silence: Duration, patience: Duration) {
    SILENCE.store(silence.as_millis() as u64, Relaxed);
    PATIENCE.store(patience.as_millis() as u64, Relaxed);
}

/// What a [`Doubt`] needs of the connection it watches.
pub trait Carrier: Send + Sync + 'static {
    /// Counts what arrived from the server. A packet that anybody could have sent must not count.
    fn received(&self) -> u64;
    /// Sends something that the server acknowledges at once.
    fn probe(&self);
    fn rtt(&self) -> Duration;
    fn is_closed(&self) -> bool;
}

struct State {
    /// What had arrived at the latest send that followed an arrival.
    mark: u64,
    /// When the first send after that arrival was.
    since: Instant,
    /// The task that watches the debt runs.
    armed: bool,
    /// Of a frozen connection: what had arrived before the question it left unanswered.
    silent: Option<u64>,
}

struct Inner<C> {
    carrier: C,
    state: Mutex<State>,
    frozen: watch::Sender<bool>,
}

/// Watches one connection for silence. Its owner reports what it sends; if nothing at all has
/// arrived since, for `SILENCE`, the connection is asked, which a healthy server answers at
/// once however slow the sites behind it are. Only one that leaves this unanswered too is
/// frozen. It is not closed: it may be heard again. One that owes nothing has no timer.
pub struct Doubt<C>(Arc<Inner<C>>);

impl<C> Clone for Doubt<C> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<C: Carrier> Doubt<C> {
    pub fn new(carrier: C) -> Self {
        Self(Arc::new(Inner {
            carrier,
            state: Mutex::new(State {
                mark: 0,
                since: Instant::now(),
                armed: false,
                silent: None,
            }),
            frozen: watch::Sender::new(false),
        }))
    }

    /// Notes that something the server must react to was sent, or waits for the server's leave to
    /// be. An answer that comes before this note costs one question. A connection that heard
    /// nothing yet is still in its handshake, which has a limit of its own.
    pub fn sent(&self) {
        let mut state = self.state();
        let received = self.received(); // under the lock, so that the mark only grows
        if received == 0 || state.armed && state.mark == received {
            return;
        }
        state.mark = received;
        state.since = Instant::now();
        if !state.armed {
            state.armed = true;
            tokio::spawn(self.clone().watch());
        }
    }

    fn received(&self) -> u64 {
        self.0.carrier.received()
    }

    /// Whether the connection stopped passing packets: new requests should go elsewhere.
    pub fn is_frozen(&self) -> bool {
        let silent = self.state().silent;
        silent.is_some_and(|silent| self.received() == silent)
    }

    /// Returns when the connection is not frozen, or closed.
    pub async fn heard(&self) {
        let _ = self.0.frozen.subscribe().wait_for(|frozen| !frozen).await;
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn bound(&self, least: &AtomicU64, round_trips: u32) -> Duration {
        Duration::from_millis(least.load(Relaxed))
            .max(self.0.carrier.rtt().min(MAX_ROUND_TRIP) * round_trips)
    }

    /// Runs from the first send to the answer.
    async fn watch(self) {
        loop {
            let due = self.state().since + self.bound(&SILENCE, SILENCE_ROUND_TRIPS);
            if Instant::now() < due {
                sleep_until(due).await;
            }
            let received = {
                let mut state = self.state();
                if self.0.carrier.is_closed() || self.received() != state.mark {
                    state.armed = false; // the next send starts again
                    return;
                }
                if Instant::now() < state.since + self.bound(&SILENCE, SILENCE_ROUND_TRIPS) {
                    continue;
                }
                state.mark
            };
            if self.ask(received).await != Verdict::Silent {
                continue; // a send may have followed the answer
            }
            self.state().silent = Some(received);
            self.0.frozen.send_replace(true);
            // New requests go elsewhere, so without questions the open ones would learn only from a late
            // retransmission that the path is back. The idle timeout ends this.
            while self.ask(received).await == Verdict::Silent {}
            self.state().silent = None;
            self.0.frozen.send_replace(false);
            // Something may have been sent since it was heard.
        }
    }

    /// Asks the connection until more than `received` has arrived. The mark is no measure of
    /// that: a request that goes on sending moves it past each answer.
    async fn ask(&self, received: u64) -> Verdict {
        let pace = self.bound(&PATIENCE, PATIENCE_ROUND_TRIPS) / PROBES;
        let mut left = PROBES;
        while left > 0 {
            let asked = Instant::now();
            self.0.carrier.probe();
            sleep(pace).await;
            if self.0.carrier.is_closed() {
                return Verdict::Closed;
            }
            if self.received() != received {
                return Verdict::Heard;
            }
            // After a sleep of the process an answer may not have been read yet.
            left = if asked.elapsed() > 2 * pace {
                PROBES
            } else {
                left - 1
            };
        }
        Verdict::Silent
    }
}

#[derive(PartialEq)]
enum Verdict {
    Closed,
    Heard,
    Silent,
}

/// A censor cuts an address off after a burst of handshakes, and some freeze every connection
/// after a while. So the replacements keep a distance: `GAP` from the start of one that
/// worked, `RETRY` from the end of one that failed, doubled each time another follows within
/// `FORGET`, up to `FORGET`.
#[derive(Default)]
pub struct Pace {
    next: Option<Instant>,
    streak: u32,
}

const GAP: Duration = Duration::from_secs(5);
const RETRY: Duration = Duration::from_secs(15);
const FORGET: Duration = Duration::from_secs(60);

impl Pace {
    /// Whether a replacement may start now; it then counts as started.
    pub fn begin(&mut self) -> bool {
        let now = Instant::now();
        self.streak = match self.next {
            Some(next) if now < next => return false,
            Some(next) if now - next <= FORGET => self.streak + 1,
            _ => 0,
        };
        self.next = Some(now + self.distance(GAP));
        true
    }

    /// The replacement that began last failed.
    pub fn failed(&mut self) {
        self.next = Some(Instant::now() + self.distance(RETRY));
    }

    fn distance(&self, least: Duration) -> Duration {
        (least * (1 << self.streak.min(8))).min(FORGET)
    }
}
