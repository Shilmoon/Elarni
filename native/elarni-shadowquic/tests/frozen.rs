//! A connection to the server that silently stops passing packets, behind a relay that knows
//! connections by the client's port, as a NAT or a censor does.

mod support;

use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use elarni_shadowquic::Client;
use support::{Server, config, socks, tcp_echo, tcp_round_trip, udp_echo};

/// A connection is frozen after about one second here, far from the 30 s of its idle timeout.
const SILENCE: Duration = Duration::from_millis(200);
const PATIENCE: Duration = Duration::from_millis(800);
const SOON: Duration = Duration::from_secs(10);

#[derive(Default)]
struct Path {
    /// The client's ports in the order they came, and whether their packets are dropped.
    ports: Vec<(u16, bool)>,
    /// Drops everything.
    down: bool,
}

impl Path {
    fn passes(&mut self, port: u16) -> bool {
        let known = self.ports.iter().find(|(known, _)| *known == port);
        let frozen = known.map(|(_, frozen)| *frozen);
        if frozen.is_none() {
            self.ports.push((port, false));
        }
        !self.down && frozen != Some(true)
    }
}

struct Relay {
    port: u16,
    path: Arc<Mutex<Path>>,
}

impl Relay {
    fn start(server: u16) -> Self {
        let front = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap());
        let port = front.local_addr().unwrap().port();
        let path = Arc::new(Mutex::new(Path::default()));
        let shared = path.clone();
        std::thread::spawn(move || {
            let mut backs: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
            let mut packet = [0u8; 65536];
            loop {
                // Windows reports an answer to a closed port as an error of the next call.
                let Ok((length, client)) = front.recv_from(&mut packet) else {
                    continue;
                };
                let back = backs.entry(client).or_insert_with(|| {
                    let back = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap());
                    back.connect((Ipv4Addr::LOCALHOST, server)).unwrap();
                    let (front, answers, path) = (front.clone(), back.clone(), shared.clone());
                    std::thread::spawn(move || {
                        let mut packet = [0u8; 65536];
                        loop {
                            if let Ok(length) = answers.recv(&mut packet)
                                && path.lock().unwrap().passes(client.port())
                            {
                                let _ = front.send_to(&packet[..length], client);
                            }
                        }
                    });
                    back
                });
                if shared.lock().unwrap().passes(client.port()) {
                    let _ = back.send(&packet[..length]);
                }
            }
        });
        Self { port, path }
    }

    /// Drops the packets of the connections that exist, or passes them again.
    fn freeze(&self, frozen: bool) {
        for (_, state) in &mut self.path.lock().unwrap().ports {
            *state = frozen;
        }
    }

    fn down(&self, down: bool) {
        self.path.lock().unwrap().down = down;
    }

    fn ports(&self) -> Vec<u16> {
        let path = self.path.lock().unwrap();
        path.ports.iter().map(|(port, _)| *port).collect()
    }
}

fn start(server: &Server, over_stream: bool) -> (Relay, Client) {
    shadowquic::quic::doubt::set_times(SILENCE, PATIENCE);
    let relay = Relay::start(server.port);
    let client = elarni_shadowquic::start(&config(relay.port, |value| {
        value["udpOverStream"] = over_stream.into();
    }))
    .unwrap();
    (relay, client)
}

fn open(client: &Client, target: u16) -> TcpStream {
    socks(client.port(), ("local", "secret"), 1, target)
        .unwrap()
        .0
}

fn echo(stream: &mut TcpStream, text: &[u8]) -> std::io::Result<()> {
    stream.write_all(text)?;
    let mut answer = vec![0; text.len()];
    stream.read_exact(&mut answer)?;
    assert_eq!(answer, text);
    Ok(())
}

/// Starts requests until one is answered. Returns how long that took.
fn new_request_works(client: &Client, target: u16) -> Duration {
    let start = Instant::now();
    while start.elapsed() < SOON {
        let mut stream = open(client, target);
        stream
            .set_read_timeout(Some(Duration::from_millis(250)))
            .unwrap();
        if echo(&mut stream, b"new").is_ok() {
            return start.elapsed();
        }
    }
    panic!("no new request was answered within {SOON:?}");
}

fn udp_works(client: &Client, target: u16) -> bool {
    let (_control, relay) = socks(client.port(), ("local", "secret"), 3, 0).unwrap();
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket.set_read_timeout(Some(SOON / 5)).unwrap();
    let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1];
    packet.extend_from_slice(&target.to_be_bytes());
    packet.extend_from_slice(b"datagram");
    (0..3).any(|_| {
        socket.send_to(&packet, relay).unwrap();
        socket.recv_from(&mut [0; 64]).is_ok()
    })
}

/// Whether nobody holds the UDP port: the system refuses a packet to it. Windows drops the packet
/// without a word and lets a second socket have a port that is held, so there netstat tells.
fn is_free(port: u16) -> bool {
    if cfg!(windows) {
        let netstat = Command::new("netstat").args(["-an", "-p", "UDP"]).output();
        let sockets = String::from_utf8_lossy(&netstat.unwrap().stdout).into_owned();
        assert!(sockets.contains("UDP"), "{sockets}");
        return !sockets.contains(&format!(":{port} "));
    }
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket.connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    socket.send(b"anybody").unwrap();
    let error = socket.recv(&mut [0; 64]).unwrap_err();
    matches!(
        error.kind(),
        ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset
    )
}

fn frozen_connection_is_replaced(over_stream: bool) {
    let server = Server::start();
    let (tcp, udp) = (tcp_echo(), udp_echo());
    let (relay, client) = start(&server, over_stream);
    let mut held = open(&client, tcp);
    echo(&mut held, b"before").unwrap();
    assert!(udp_works(&client, udp));
    let [old] = relay.ports()[..] else {
        panic!("one connection expected: {:?}", relay.ports());
    };

    relay.freeze(true);
    new_request_works(&client, tcp);
    assert!(udp_works(&client, udp));
    assert_eq!(relay.ports().len(), 2, "one connection takes over");

    // The old one carries what it has to the end, and is gone then.
    assert!(!is_free(old));
    relay.freeze(false);
    echo(&mut held, b"after").unwrap();
    drop(held);
    let start = Instant::now();
    while !is_free(old) {
        assert!(start.elapsed() < SOON, "the old connection stays");
        std::thread::sleep(Duration::from_millis(50));
    }
    new_request_works(&client, tcp);
    assert_eq!(relay.ports().len(), 2);
}

#[test]
fn a_frozen_connection_is_replaced_with_udp_in_datagrams() {
    frozen_connection_is_replaced(false);
}

#[test]
fn a_frozen_connection_is_replaced_with_udp_over_streams() {
    frozen_connection_is_replaced(true);
}

/// The server acknowledges the request at once, only the answer is late.
#[test]
fn a_slow_site_keeps_the_connection() {
    let server = Server::start();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let slow = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            stream.read_exact(&mut [0; 4]).unwrap();
            std::thread::sleep(3 * (SILENCE + PATIENCE));
            stream.write_all(b"late").unwrap();
        }
    });
    let (relay, client) = start(&server, false);
    let mut stream = open(&client, slow);
    stream.write_all(b"slow").unwrap();
    let mut answer = [0; 4];
    stream.read_exact(&mut answer).unwrap();
    assert_eq!(&answer, b"late");
    tcp_round_trip(client.port(), tcp_echo(), b"quick");
    assert_eq!(relay.ports().len(), 1);
}

/// An outage of the whole path ends no request: the old connection goes on after it.
#[test]
fn an_outage_ends_no_open_request() {
    let server = Server::start();
    let tcp = tcp_echo();
    let (relay, client) = start(&server, false);
    let mut held = open(&client, tcp);
    echo(&mut held, b"before").unwrap();
    relay.down(true);
    held.write_all(b"during").unwrap();
    std::thread::sleep(2 * (SILENCE + PATIENCE));
    // One that comes now waits for the path.
    let mut waiting = open(&client, tcp);
    waiting.write_all(b"waits").unwrap();
    std::thread::sleep(SILENCE + PATIENCE);
    relay.down(false);
    let mut answer = [0; 6];
    held.read_exact(&mut answer).unwrap();
    assert_eq!(&answer, b"during");
    waiting.read_exact(&mut answer[..5]).unwrap();
    assert_eq!(&answer[..5], b"waits");
    echo(&mut held, b"after").unwrap();
}

/// A request that has to wait for another one to end is a debt too: a healthy server answers the
/// question, so the full connection stays, and one that is dead is replaced.
#[test]
fn a_request_that_waits_for_a_stream_finds_a_dead_connection() {
    let server = Server::limited(&[("TEST_STREAMS", "1")]);
    let tcp = tcp_echo();
    let (relay, client) = start(&server, false);
    let mut held = open(&client, tcp);
    echo(&mut held, b"held").unwrap();
    let mut waiting = open(&client, tcp);
    waiting.write_all(b"waits").unwrap();
    std::thread::sleep(3 * (SILENCE + PATIENCE));
    assert_eq!(relay.ports().len(), 1, "a full connection was replaced");
    drop(held);
    let mut answer = [0; 5];
    waiting.read_exact(&mut answer).unwrap();
    assert_eq!(&answer, b"waits");

    // The one that waited holds the stream now, and everything sent is acknowledged.
    std::thread::sleep(2 * SILENCE);
    relay.freeze(true);
    new_request_works(&client, tcp);
    assert_eq!(relay.ports().len(), 2);
}

/// The same with a request whose first bytes wait for the server to read those of another one.
#[test]
fn a_request_that_waits_to_send_finds_a_dead_connection() {
    let server = Server::limited(&[("TEST_WINDOW", "65536")]);
    let unread = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let (relay, client) = start(&server, false);
    let mut upload = open(&client, unread.local_addr().unwrap().port());
    upload.set_write_timeout(Some(3 * SILENCE)).unwrap();
    while upload.write(&[0; 65536]).is_ok() {}
    std::thread::sleep(3 * (SILENCE + PATIENCE));
    assert_eq!(relay.ports().len(), 1, "a full connection was replaced");

    relay.freeze(true);
    new_request_works(&client, tcp_echo());
    assert_eq!(relay.ports().len(), 2);
}
