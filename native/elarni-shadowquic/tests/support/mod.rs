//! A ShadowQUIC test server, echo targets and a SOCKS5 client.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

pub const TIMEOUT: Duration = Duration::from_secs(10);

/// The test server example, built by cargo next to the test binaries.
pub struct Server {
    child: Child,
    pub port: u16,
}

impl Server {
    pub fn start() -> Self {
        Self::limited(&[])
    }

    /// With the limits of a connection that the example reads from its environment.
    pub fn limited(limits: &[(&str, &str)]) -> Self {
        let mut child = Command::new(example_path("shadowquic-test-server"))
            .envs(limits.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("cannot start the test server; build it with `cargo build --examples`");
        let port = read_port(child.stdout.take().unwrap());
        Self { child, port }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.wait();
    }
}

fn example_path(name: &str) -> std::path::PathBuf {
    // target/<profile>/deps/traffic-<hash> -> target/<profile>/examples/<name>
    let mut path = std::env::current_exe().unwrap();
    path.pop();
    path.pop();
    path.push("examples");
    path.push(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    path
}

pub fn read_port(output: impl Read) -> u16 {
    let mut line = String::new();
    BufReader::new(output).read_line(&mut line).unwrap();
    let answer: serde_json::Value = serde_json::from_str(&line).expect(&line);
    answer["port"].as_u64().expect(&line) as u16
}

pub fn config(server_port: u16, change: impl FnOnce(&mut serde_json::Value)) -> Vec<u8> {
    let mut value = serde_json::json!({
        "server": format!("127.0.0.1:{server_port}"),
        "serverName": "localhost",
        "username": "user",
        "password": "pass",
        "socksUsername": "local",
        "socksPassword": "secret",
    });
    change(&mut value);
    serde_json::to_vec(&value).unwrap()
}

pub fn tcp_echo() -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut reader = stream.try_clone().unwrap();
                let mut writer = stream;
                let _ = std::io::copy(&mut reader, &mut writer);
            });
        }
    });
    port
}

pub fn udp_echo() -> u16 {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = socket.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut packet = [0u8; 2048];
        while let Ok((length, from)) = socket.recv_from(&mut packet) {
            let _ = socket.send_to(&packet[..length], from);
        }
    });
    port
}

/// Opens a SOCKS5 session with the login and sends `command` for 127.0.0.1:`port`.
/// Returns the stream and the address in the reply.
pub fn socks(
    socks_port: u16,
    login: (&str, &str),
    command: u8,
    port: u16,
) -> std::io::Result<(TcpStream, SocketAddr)> {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port))?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    stream.write_all(&[5, 1, 2])?;
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply)?;
    assert_eq!(reply, [5, 2], "the listener must ask for the login");
    let mut auth = vec![1, login.0.len() as u8];
    auth.extend_from_slice(login.0.as_bytes());
    auth.push(login.1.len() as u8);
    auth.extend_from_slice(login.1.as_bytes());
    stream.write_all(&auth)?;
    stream.read_exact(&mut reply)?;
    if reply[1] != 0 {
        return Err(std::io::Error::other("login refused"));
    }
    let mut request = vec![5, command, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request)?;
    let mut answer = [0u8; 10];
    stream.read_exact(&mut answer)?;
    assert_eq!(&answer[..2], [5, 0], "request refused");
    assert_eq!(answer[3], 1, "expected an IPv4 address in the reply");
    let address = SocketAddr::from((
        [answer[4], answer[5], answer[6], answer[7]],
        u16::from_be_bytes([answer[8], answer[9]]),
    ));
    Ok((stream, address))
}

pub fn tcp_round_trip(socks_port: u16, target: u16, payload: &[u8]) {
    let (mut stream, _) = socks(socks_port, ("local", "secret"), 1, target).unwrap();
    stream.write_all(payload).unwrap();
    let mut echoed = vec![0u8; payload.len()];
    stream.read_exact(&mut echoed).unwrap();
    assert!(echoed == payload, "the echoed bytes differ");
}
