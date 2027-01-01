//! When a connection that stays silent is given up, on a clock that the tests move.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::time::Duration;

use shadowquic::quic::doubt::{Carrier, Doubt, Pace};
use tokio::time::{Instant, advance, sleep};

/// A connection whose server answers questions while `answers` is set.
struct Fake {
    received: AtomicU64,
    asked: AtomicU64,
    answers: AtomicBool,
    closed: AtomicBool,
    rtt: Duration,
}

struct Connection(Arc<Fake>);

impl Carrier for Connection {
    fn received(&self) -> u64 {
        self.0.received.load(SeqCst)
    }
    fn probe(&self) {
        self.0.asked.fetch_add(1, SeqCst);
        if self.0.answers.load(SeqCst) {
            self.0.received.fetch_add(1, SeqCst);
        }
    }
    fn rtt(&self) -> Duration {
        self.0.rtt
    }
    fn is_closed(&self) -> bool {
        self.0.closed.load(SeqCst)
    }
}

fn watched(answers: bool, rtt: Duration) -> (Arc<Fake>, Doubt<Connection>) {
    let fake = Arc::new(Fake {
        received: AtomicU64::new(10),
        asked: AtomicU64::new(0),
        answers: AtomicBool::new(answers),
        closed: AtomicBool::new(false),
        rtt,
    });
    (fake.clone(), Doubt::new(Connection(fake)))
}

const RTT: Duration = Duration::from_millis(100);

fn send(doubt: &Doubt<Connection>) {
    doubt.sent();
}

async fn frozen_after(doubt: &Doubt<Connection>) -> Duration {
    let start = Instant::now();
    while !doubt.is_frozen() {
        assert!(start.elapsed() < Duration::from_secs(120), "never frozen");
        sleep(Duration::from_millis(10)).await;
    }
    start.elapsed()
}

#[tokio::test(start_paused = true)]
async fn silence_after_a_send_freezes_and_an_answer_ends_it() {
    let (fake, doubt) = watched(false, RTT);
    send(&doubt);
    let after = frozen_after(&doubt).await;
    assert!(
        (Duration::from_millis(3900)..Duration::from_millis(4200)).contains(&after),
        "{after:?}"
    );
    // It is asked on, so that its open requests learn that the path is back.
    let start = Instant::now();
    sleep(Duration::from_secs(10)).await;
    assert!(doubt.is_frozen());
    fake.answers.store(true, SeqCst);
    doubt.heard().await;
    assert!(!doubt.is_frozen());
    assert!(start.elapsed() < Duration::from_secs(11));
    // And it can freeze again.
    fake.answers.store(false, SeqCst);
    send(&doubt);
    frozen_after(&doubt).await;
}

#[tokio::test(start_paused = true)]
async fn a_slow_site_and_an_idle_connection_are_left_alone() {
    let (fake, doubt) = watched(true, RTT);
    sleep(Duration::from_secs(3600)).await;
    assert_eq!(fake.asked.load(SeqCst), 0, "nothing was owed");
    send(&doubt);
    for _ in 0..200 {
        sleep(Duration::from_millis(100)).await;
        assert!(!doubt.is_frozen());
    }
    assert_eq!(fake.asked.load(SeqCst), 1, "one question settles it");
    // An answer in time saves the question.
    send(&doubt);
    fake.received.fetch_add(1, SeqCst);
    sleep(Duration::from_secs(60)).await;
    assert_eq!(fake.asked.load(SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn an_answer_counts_although_a_send_follows_it() {
    let (fake, doubt) = watched(false, RTT);
    // Something arrives every 1.5 s, and a send follows each time at once.
    for _ in 0..20 {
        send(&doubt);
        sleep(Duration::from_millis(1500)).await;
        fake.received.fetch_add(1, SeqCst);
        assert!(!doubt.is_frozen());
    }
    // One during the question.
    send(&doubt);
    sleep(Duration::from_millis(3200)).await;
    assert!(fake.asked.load(SeqCst) > 0, "it was asked");
    fake.received.fetch_add(1, SeqCst);
    send(&doubt);
    sleep(Duration::from_millis(1900)).await;
    assert!(!doubt.is_frozen());
    // What follows it is a debt of its own.
    let after = frozen_after(&doubt).await;
    assert!(after < Duration::from_millis(2700), "{after:?}");
}

#[tokio::test(start_paused = true)]
async fn a_send_reported_late_does_not_hide_a_newer_one() {
    let (fake, doubt) = watched(false, RTT);
    // Sent before the answer, but its note comes after that of the next send.
    fake.received.fetch_add(1, SeqCst);
    send(&doubt);
    send(&doubt);
    frozen_after(&doubt).await;
}

#[tokio::test(start_paused = true)]
async fn a_send_right_after_a_frozen_connection_is_heard_is_a_debt() {
    let (fake, doubt) = watched(false, RTT);
    send(&doubt);
    frozen_after(&doubt).await;
    // The watch looks for the answer only at the end of its question.
    fake.received.fetch_add(1, SeqCst);
    send(&doubt);
    assert!(!doubt.is_frozen());
    let after = frozen_after(&doubt).await;
    assert!(after < Duration::from_secs(5), "{after:?}");
}

#[tokio::test(start_paused = true)]
async fn a_long_round_trip_gets_more_time() {
    let (_, doubt) = watched(false, Duration::from_secs(1));
    send(&doubt);
    let after = frozen_after(&doubt).await;
    assert!(
        (Duration::from_millis(8900)..Duration::from_millis(9200)).contains(&after),
        "{after:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_sleep_of_the_process_is_no_silence() {
    let (fake, doubt) = watched(false, RTT);
    send(&doubt);
    sleep(Duration::from_millis(3900)).await; // the last question is out
    advance(Duration::from_secs(600)).await;
    sleep(Duration::from_millis(100)).await;
    assert!(!doubt.is_frozen());
    fake.received.fetch_add(1, SeqCst);
    sleep(Duration::from_secs(60)).await;
    assert!(!doubt.is_frozen());
}

#[tokio::test(start_paused = true)]
async fn a_closed_connection_is_asked_no_more() {
    let (fake, doubt) = watched(false, RTT);
    send(&doubt);
    frozen_after(&doubt).await;
    fake.closed.store(true, SeqCst);
    doubt.heard().await;
    let asked = fake.asked.load(SeqCst);
    sleep(Duration::from_secs(60)).await;
    assert_eq!(fake.asked.load(SeqCst), asked);
}

#[tokio::test(start_paused = true)]
async fn a_connection_in_its_handshake_is_left_alone() {
    let (fake, doubt) = watched(false, RTT);
    fake.received.store(0, SeqCst);
    send(&doubt);
    sleep(Duration::from_secs(60)).await;
    assert!(!doubt.is_frozen());
    assert_eq!(fake.asked.load(SeqCst), 0);
}

/// How long after the start each replacement began, in five minutes of requests.
async fn replacements(works: bool) -> Vec<Duration> {
    let (start, mut pace, mut began) = (Instant::now(), Pace::default(), Vec::new());
    while start.elapsed() < Duration::from_secs(300) {
        if pace.begin() {
            began.push(start.elapsed());
            if !works {
                sleep(Duration::from_secs(10)).await;
                pace.failed();
            }
        }
        sleep(Duration::from_millis(100)).await;
    }
    began
}

#[tokio::test(start_paused = true)]
async fn replacements_keep_a_growing_distance() {
    for (works, least) in [(true, 5), (false, 25)] {
        let began = replacements(works).await;
        assert!((3..=9).contains(&began.len()), "{works}: {began:?}");
        assert!(began[1] >= Duration::from_secs(least), "{works}: {began:?}");
        let gaps: Vec<_> = began.windows(2).map(|pair| pair[1] - pair[0]).collect();
        // The clock of the loop ticks every 100 ms.
        assert!(
            gaps.windows(2)
                .all(|pair| pair[1] + Duration::from_millis(100) >= pair[0]),
            "{works}: {gaps:?}"
        );
    }
    // After a quiet time the distance is short again.
    let mut pace = Pace::default();
    assert!(pace.begin() && !pace.begin());
    advance(Duration::from_secs(5)).await;
    assert!(pace.begin());
    advance(Duration::from_secs(100)).await;
    assert!(pace.begin());
    advance(Duration::from_secs(5)).await;
    assert!(pace.begin());
}
