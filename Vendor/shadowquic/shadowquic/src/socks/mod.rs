use std::{io::Cursor, net::SocketAddr, sync::Arc};

use async_trait::async_trait;
use bytes::{BufMut, Bytes, BytesMut};
use tokio::{net::UdpSocket, sync::OnceCell};
use tracing::debug;

use crate::{
    UdpRecv, UdpSend,
    error::SError,
    msgs::socks5::{self, SocksAddr, UdpReqHeader},
};

use crate::msgs::{SDecode, SEncode};
pub mod inbound;
pub mod outbound;
#[cfg(test)]
mod outbound_tests;

#[derive(Clone)]
pub struct UdpSocksWrap {
    socket: Arc<UdpSocket>,
    peer: Arc<OnceCell<SocketAddr>>,
    expected_client_ip: Option<std::net::IpAddr>,
    expected_client_port: Option<u16>,
}

impl UdpSocksWrap {
    pub fn connected(socket: Arc<UdpSocket>, peer_addr: SocketAddr) -> Self {
        Self {
            socket,
            peer: Arc::new(OnceCell::new_with(Some(peer_addr))),
            expected_client_ip: Some(peer_addr.ip().to_canonical()),
            expected_client_port: Some(peer_addr.port()),
        }
    }

    pub fn for_client(
        socket: Arc<UdpSocket>,
        expected_client_ip: Option<std::net::IpAddr>,
        expected_client_port: Option<u16>,
    ) -> Self {
        Self {
            socket,
            peer: Arc::new(OnceCell::new()),
            expected_client_ip: expected_client_ip.map(|ip| ip.to_canonical()),
            expected_client_port: expected_client_port.filter(|&port| port != 0),
        }
    }
}

#[async_trait]
impl UdpRecv for UdpSocksWrap {
    async fn recv_from(&mut self) -> Result<(Bytes, SocksAddr), SError> {
        // A datagram that is truncated, fragmented or carries an unknown address
        // type is dropped (RFC 1928 section 7); the association goes on.
        loop {
            let (datagram, dst) = crate::utils::recv_udp_datagram(&self.socket).await?;
            if let Some(expected_ip) = self.expected_client_ip
                && dst.ip().to_canonical() != expected_ip
            {
                debug!(
                    event = "socks:unauthorized_udp_peer_dropped",
                    %dst,
                    %expected_ip,
                    "dropping udp datagram from unexpected client IP"
                );
                continue;
            }
            if let Some(expected_port) = self.expected_client_port
                && dst.port() != expected_port
            {
                debug!(
                    event = "socks:unauthorized_udp_peer_dropped",
                    %dst,
                    expected_port,
                    "dropping udp datagram from unexpected client port"
                );
                continue;
            }
            if let Some(bound_peer) = self.peer.get()
                && *bound_peer != dst
            {
                debug!(
                    event = "socks:unauthorized_udp_peer_dropped",
                    %dst,
                    %bound_peer,
                    "dropping udp datagram from non-bound peer"
                );
                continue;
            }
            let mut cur = Cursor::new(&datagram[..]);
            let Ok(mut req) = socks5::UdpReqHeader::decode(&mut cur).await else {
                debug!(
                    event = "socks:malformed_datagram_dropped",
                    "dropping malformed udp datagram"
                );
                continue;
            };
            req.dst.canonicalize_ip();
            if req.frag != 0 {
                debug!(
                    event = "socks:fragmented_datagram_dropped",
                    "dropping fragmented udp datagram "
                );
                continue;
            }
            let headsize: usize = cur
                .position()
                .try_into()
                .map_err(|_| SError::ProtocolViolation)?;
            self.peer
                .get_or_try_init(|| async {
                    self.socket.connect(dst).await?;
                    Ok::<SocketAddr, SError>(dst)
                })
                .await?;
            return Ok((datagram.slice(headsize..), req.dst));
        }
    }
}
#[async_trait]
impl UdpSend for UdpSocksWrap {
    async fn send_to(&self, buf: Bytes, addr: SocksAddr) -> Result<usize, SError> {
        let payload_len = buf.len();
        let reply = UdpReqHeader {
            rsv: 0,
            frag: 0,
            dst: addr,
        };
        let mut buf_new = BytesMut::with_capacity(1600);
        let header = Vec::new();
        let mut cur = Cursor::new(header);
        reply.encode(&mut cur).await?;
        let header = cur.into_inner();
        buf_new.put(Bytes::from(header));
        buf_new.put(buf);

        match self.socket.send(&buf_new).await {
            Ok(_) => Ok(payload_len),
            // Does not fit a datagram once the header is added: drop it, as a
            // UDP relay does, instead of ending the association.
            Err(error) if crate::utils::is_datagram_too_large(&error) => {
                debug!(
                    event = "socks:oversized_datagram_dropped",
                    "dropping udp datagram of {} bytes", payload_len
                );
                Ok(0)
            }
            Err(error) => Err(error.into()),
        }
    }
}
