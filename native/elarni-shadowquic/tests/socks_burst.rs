//! The loopback SOCKS listener with as many unfinished handshakes as it allows
//! (SOCKS_MAX_INFLIGHT_HANDSHAKES).

use std::net::SocketAddr;
use std::time::Duration;

use shadowquic::Inbound;
use shadowquic::config::SocksServerCfg;
use shadowquic::socks::inbound::SocksServer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const HANDSHAKE_LIMIT: usize = 64;
const TCP_CONNECT: u8 = 1;
const UDP_ASSOCIATE: u8 = 3;

/// A SOCKS client's handshake, up to a successful reply.
async fn socks_request(proxy: SocketAddr, command: u8) -> std::io::Result<TcpStream> {
    let mut stream = TcpStream::connect(proxy).await?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await?;
    stream
        .write_all(&[5, command, 0, 1, 0, 0, 0, 0, 0, 0])
        .await?;
    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).await?;
    if reply[1] != 0 {
        return Err(std::io::Error::other(format!("reply {}", reply[1])));
    }
    Ok(stream)
}

async fn serve() -> (SocksServer, SocketAddr) {
    let server = SocksServer::new(SocksServerCfg {
        tag: "test-socks".to_owned(),
        default_outbound: None,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        users: vec![],
    })
    .await
    .unwrap();
    server.init().await.unwrap();
    let proxy = server.bound_addr.borrow().expect("bound addr published");
    (server, proxy)
}

// A connection past the limit was closed at once.
#[tokio::test]
async fn a_connection_past_the_handshake_limit_waits_for_its_turn() {
    let (_server, proxy) = serve().await;
    let mut unfinished = Vec::new();
    for _ in 0..HANDSHAKE_LIMIT {
        unfinished.push(TcpStream::connect(proxy).await.unwrap());
    }
    let mut next = tokio::spawn(socks_request(proxy, TCP_CONNECT));
    let early = tokio::time::timeout(Duration::from_millis(300), &mut next).await;
    assert!(early.is_err(), "the connection did not wait: {early:?}");
    drop(unfinished); // their places are free again
    let result = tokio::time::timeout(Duration::from_secs(5), next).await;
    let result = result.expect("the connection still waits").unwrap();
    assert!(result.is_ok(), "{result:?}");
}

// A UDP association kept its place until its first datagram, a request until the core took it.
#[tokio::test]
async fn a_finished_handshake_frees_its_place() {
    let (_server, proxy) = serve().await; // takes no request
    let mut open = Vec::new();
    // Twenty requests fit the queue to the core, so that many more leave every place taken by one that waits.
    for (command, count) in [
        (UDP_ASSOCIATE, HANDSHAKE_LIMIT + 1),
        (TCP_CONNECT, HANDSHAKE_LIMIT + 21),
    ] {
        for _ in 0..count {
            let request =
                tokio::time::timeout(Duration::from_secs(5), socks_request(proxy, command));
            open.push(request.await.expect("no reply").unwrap());
        }
    }
}
