//! The client carries TCP and UDP to a loopback ShadowQUIC server and stops cleanly.

mod support;

use std::io::{Read, Write};
#[cfg(target_os = "linux")]
use std::net::TcpListener;
use std::net::{Ipv4Addr, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::time::Duration;

use support::{Server, config, read_port, socks, tcp_echo, tcp_round_trip, udp_echo};

fn udp_round_trip(socks_port: u16, target: u16, payload: &[u8]) {
    let (_control, relay) = socks(socks_port, ("local", "secret"), 3, 0).unwrap();
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1];
    packet.extend_from_slice(&target.to_be_bytes());
    packet.extend_from_slice(payload);
    let mut answer = [0u8; 4096];
    // The first datagrams may be sent before the QUIC connection exists.
    for _ in 0..5 {
        socket.send_to(&packet, relay).unwrap();
        if let Ok((length, _)) = socket.recv_from(&mut answer) {
            assert_eq!(&answer[..10], &packet[..10], "reply header");
            assert!(
                &answer[10..length] == payload,
                "the echoed datagram differs"
            );
            return;
        }
    }
    panic!("no UDP reply through the client");
}

#[test]
fn tcp_and_udp_reach_their_targets_through_the_server() {
    let server = Server::start();
    let (tcp, udp) = (tcp_echo(), udp_echo());
    let client = elarni_shadowquic::start(&config(server.port, |_| {})).unwrap();
    assert!(client.is_running());

    tcp_round_trip(client.port(), tcp, b"hello");
    let large: Vec<u8> = (0..2_000_000u32).map(|i| (i % 251) as u8).collect();
    tcp_round_trip(client.port(), tcp, &large);
    udp_round_trip(client.port(), udp, b"datagram");
    udp_round_trip(client.port(), udp, &[7u8; 1100]);

    assert!(
        socks(client.port(), ("local", "wrong"), 1, tcp).is_err(),
        "a wrong login was accepted"
    );
    let port = client.port();
    client.stop();
    assert!(
        TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_err(),
        "the listener is still open after stop"
    );
}

#[test]
fn udp_over_stream_and_other_options_work() {
    let server = Server::start();
    let (tcp, udp) = (tcp_echo(), udp_echo());
    let client = elarni_shadowquic::start(&config(server.port, |value| {
        value["udpOverStream"] = true.into();
        value["zeroRtt"] = false.into();
        value["congestionControl"] = "cubic".into();
        value["initialMtu"] = 1280.into();
        value["minMtu"] = 1280.into();
    }))
    .unwrap();
    tcp_round_trip(client.port(), tcp, b"hello");
    udp_round_trip(client.port(), udp, b"datagram");
}

#[test]
fn a_wrong_password_carries_nothing() {
    let server = Server::start();
    let tcp = tcp_echo();
    let client = elarni_shadowquic::start(&config(server.port, |value| {
        value["password"] = "wrong".into();
    }))
    .unwrap();
    let (mut stream, _) = socks(client.port(), ("local", "secret"), 1, tcp).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let _ = stream.write_all(b"hello");
    let mut echoed = [0u8; 5];
    assert!(
        stream.read_exact(&mut echoed).is_err(),
        "data passed with a wrong password"
    );
}

/// A server answers and closes with the rest of the upload unread. Its reset drops an answer that waits in the
/// kernel on macOS and Windows, so there the test would depend on who is faster.
#[cfg(target_os = "linux")]
#[test]
fn the_answer_to_a_refused_upload_arrives() {
    let server = Server::start();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            stream.read_exact(&mut [0; 100]).unwrap();
            stream.write_all(b"too large").unwrap();
        }
    });
    let client = elarni_shadowquic::start(&config(server.port, |_| {})).unwrap();
    for _ in 0..20 {
        let (mut stream, _) = socks(client.port(), ("local", "secret"), 1, target).unwrap();
        let mut upload = stream.try_clone().unwrap();
        let uploads = std::thread::spawn(move || while upload.write_all(&[1; 4096]).is_ok() {});
        let mut answer = [0u8; 9];
        stream.read_exact(&mut answer).unwrap();
        assert_eq!(&answer, b"too large");
        let _ = stream.shutdown(std::net::Shutdown::Both);
        uploads.join().unwrap();
    }
}

#[test]
fn two_clients_run_side_by_side_and_stop_independently() {
    let server = Server::start();
    let tcp = tcp_echo();
    let first = elarni_shadowquic::start(&config(server.port, |_| {})).unwrap();
    let second = elarni_shadowquic::start(&config(server.port, |_| {})).unwrap();
    assert_ne!(first.port(), second.port());
    tcp_round_trip(first.port(), tcp, b"one");
    first.stop();
    tcp_round_trip(second.port(), tcp, b"two");
}

/// The helper program answers with its port, serves, and exits when its input ends.
#[test]
fn the_program_serves_until_its_input_ends() {
    let server = Server::start();
    let tcp = tcp_echo();
    let mut child = Command::new(env!("CARGO_BIN_EXE_elarni-shadowquic"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    input.write_all(&config(server.port, |_| {})).unwrap();
    input.write_all(b"\n").unwrap();
    input.flush().unwrap();
    let port = read_port(child.stdout.take().unwrap());
    tcp_round_trip(port, tcp, b"hello");
    drop(input);
    let status = child.wait().unwrap();
    assert!(status.success(), "{status}");
    assert!(TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_err());
}

#[test]
fn the_program_reports_a_bad_configuration() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_elarni-shadowquic"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"{}\n").unwrap();
    let mut answer = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut answer)
        .unwrap();
    assert!(!child.wait().unwrap().success());
    let answer: serde_json::Value = serde_json::from_str(&answer).expect(&answer);
    assert!(
        answer["error"]
            .as_str()
            .unwrap()
            .contains("invalid configuration"),
        "{answer}"
    );
}
