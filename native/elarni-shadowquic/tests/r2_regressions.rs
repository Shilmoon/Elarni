//! Workspace-level regression tests for ShadowQUIC Round-2 audit fixes (`R2-6.3`, `R2-6.4`, `R2-6.10`).

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::io::Cursor;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use shadowquic::config::{
    AuthUser, CongestionControl, JlsUpstream, ShadowQuicClientCfg, ShadowQuicServerCfg,
    SocksServerCfg,
};
use shadowquic::direct::outbound::DirectOut;
use shadowquic::dns::ResolverManager;
use shadowquic::error::SError;
use shadowquic::msgs::socks5::UdpReqHeader;
use shadowquic::msgs::{MAX_DECODE_VEC_ELEMS, SDecode, SEncode};
use shadowquic::quic::QuicConnection;
use shadowquic::shadowquic::inbound::ShadowQuicServer;
use shadowquic::shadowquic::outbound::ShadowQuicClient;
use shadowquic::socks::UdpSocksWrap;
use shadowquic::socks::inbound::SocksServer;
use shadowquic::{Inbound, Manager, UdpRecv};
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

    let cfg = ShadowQuicClientCfg {
        addr: "127.0.0.1:443".to_owned(),
        server_name: "localhost".to_owned(),
        datagram_receive_buffer_size: Some(512 * 1024),
        ..Default::default()
    };
    let client = ShadowQuicClient::new(cfg, Arc::new(ResolverManager::new()));
    assert!(client.init_endpoint().await.is_ok());

    // Nested Vec<String> (e.g. ListUsers reply) exceeding shared 1 MiB per-message budget is rejected.
    let nested: Vec<String> = (0..32).map(|_| "z".repeat(48 * 1024)).collect();
    let mut nested_wire = Vec::new();
    nested.encode(&mut nested_wire).await.unwrap();
    assert!(matches!(
        Vec::<String>::decode(&mut Cursor::new(&nested_wire)).await,
        Err(SError::ProtocolViolation)
    ));
}

fn runtime_test_secret(tag: u64) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let a = RandomState::new().hash_one((tag, nanos, 1u8));
    let b = RandomState::new().hash_one((tag, nanos, 2u8));
    format!("{a:016x}{b:016x}")
}

#[tokio::test]
async fn r2_6_3_jls_client_accepts_valid_jls_and_rejects_wrong_password() {
    let test_user = runtime_test_secret(1);
    let valid_secret = runtime_test_secret(2);
    let mut invalid_secret = runtime_test_secret(3);
    while invalid_secret == valid_secret {
        invalid_secret = runtime_test_secret(4);
    }
    let bind_addr: SocketAddr = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let server_cfg = ShadowQuicServerCfg {
        tag: "r2-jls-test".to_owned(),
        bind_addr,
        users: vec![AuthUser {
            username: test_user.clone(),
            password: valid_secret.clone(),
        }],
        server_name: Some("localhost".to_owned()),
        jls_upstream: JlsUpstream {
            addr: "127.0.0.1:1".to_owned(),
            ..Default::default()
        },
        alpn: vec!["h3".to_owned()],
        zero_rtt: false,
        congestion_control: CongestionControl::Bbr,
        ..Default::default()
    };
    let server = ShadowQuicServer::new(server_cfg).await.unwrap();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let manager = Manager::single(Box::new(server), Arc::new(DirectOut::default()));
    let server_task = tokio::spawn(async move {
        let _ = manager
            .run_until(async {
                let _ = stop_rx.await;
            })
            .await;
    });
    // Give the inbound listener a moment to finish init().
    tokio::time::sleep(Duration::from_millis(50)).await;

    let good_cfg = ShadowQuicClientCfg {
        addr: bind_addr.to_string(),
        server_name: "localhost".to_owned(),
        username: test_user.clone(),
        password: valid_secret.clone(),
        alpn: vec!["h3".to_owned()],
        zero_rtt: false,
        ..Default::default()
    };
    let good_client = ShadowQuicClient::new(good_cfg, Arc::new(ResolverManager::new()));
    let conn = tokio::time::timeout(Duration::from_secs(5), good_client.get_conn())
        .await
        .expect("valid JLS connect timed out")
        .expect("valid JLS connect failed");
    assert!(QuicConnection::open_bi(&**conn).await.is_ok());
    QuicConnection::close(&**conn, 0, b"done");

    let bad_cfg = ShadowQuicClientCfg {
        addr: bind_addr.to_string(),
        server_name: "localhost".to_owned(),
        username: test_user,
        password: invalid_secret,
        alpn: vec!["h3".to_owned()],
        zero_rtt: false,
        ..Default::default()
    };
    let bad_client = ShadowQuicClient::new(bad_cfg, Arc::new(ResolverManager::new()));
    let res = tokio::time::timeout(Duration::from_secs(1), bad_client.get_conn()).await;
    assert!(
        !matches!(res, Ok(Ok(_))),
        "wrong password must never yield an authenticated connection"
    );

    let _ = stop_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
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
