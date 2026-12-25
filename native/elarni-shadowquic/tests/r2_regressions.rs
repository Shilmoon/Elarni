//! Workspace-level regression tests for ShadowQUIC Round-2 audit fixes (`R2-6.4`, `R2-6.10`).

use std::io::Cursor;
use std::sync::Arc;
use std::time::Duration;

use shadowquic::config::SocksServerCfg;
use shadowquic::error::SError;
use shadowquic::msgs::socks5::UdpReqHeader;
use shadowquic::msgs::{MAX_DECODE_VEC_ELEMS, SDecode, SEncode};
use shadowquic::socks::UdpSocksWrap;
use shadowquic::socks::inbound::SocksServer;
use shadowquic::{Inbound, UdpRecv};
use tokio::net::{TcpStream, UdpSocket};

#[tokio::test]
async fn r2_6_4_vec_and_string_decode_enforce_hard_cap() {
    for bad_len in [(MAX_DECODE_VEC_ELEMS + 1) as u32, u32::MAX] {
        let wire = bad_len.to_be_bytes();
        assert!(matches!(
            Vec::<u8>::decode(&mut Cursor::new(&wire)).await,
            Err(SError::ProtocolViolation)
        ));
        assert!(matches!(
            String::decode(&mut Cursor::new(&wire)).await,
            Err(SError::ProtocolViolation)
        ));
    }

    // Nested Vec<String> (e.g. ListUsers reply) exceeding shared 1 MiB per-message budget is rejected.
    let nested: Vec<String> = (0..32).map(|_| "z".repeat(48 * 1024)).collect();
    let mut nested_wire = Vec::new();
    nested.encode(&mut nested_wire).await.unwrap();
    assert!(matches!(
        Vec::<String>::decode(&mut Cursor::new(&nested_wire)).await,
        Err(SError::ProtocolViolation)
    ));
}

#[tokio::test]
async fn r2_6_10_udp_socks_wrap_enforces_expected_peer_and_socks_server_exits_on_drop() {
    let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let relay_addr = relay.local_addr().unwrap();
    let authorized = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let authorized_addr = authorized.local_addr().unwrap();
    let rogue = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let mut wrap = UdpSocksWrap::for_client(
        relay,
        Some(authorized_addr.ip()),
        Some(authorized_addr.port()),
    );

    async fn udp_packet(payload: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        UdpReqHeader {
            rsv: 0,
            frag: 0,
            dst: "1.1.1.1:53".parse().unwrap(),
        }
        .encode(&mut buf)
        .await
        .unwrap();
        buf.extend_from_slice(payload);
        buf
    }

    rogue
        .send_to(&udp_packet(b"spoof").await, relay_addr)
        .await
        .unwrap();
    authorized
        .send_to(&udp_packet(b"valid").await, relay_addr)
        .await
        .unwrap();

    let (got, _) = tokio::time::timeout(Duration::from_secs(2), wrap.recv_from())
        .await
        .expect("recv_from timed out")
        .unwrap();
    assert_eq!(&got[..], b"valid");

    let server = SocksServer::new(SocksServerCfg {
        tag: "r2-socks".to_owned(),
        default_outbound: None,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        users: vec![],
    })
    .await
    .unwrap();
    server.init().await.unwrap();
    let bound = server.bound_addr.borrow().expect("bound addr");
    drop(server);

    let mut closed = false;
    for _ in 0..50 {
        if TcpStream::connect(bound).await.is_err() {
            closed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(closed, "SocksServer accept loop did not exit on drop");
}
