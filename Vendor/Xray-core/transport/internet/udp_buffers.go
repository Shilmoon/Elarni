package internet

import "net"

// udpSocketBuffer is what wireguard-go's own bind asks for, and nearly what quic-go does.
const udpSocketBuffer = 7 << 20

// EnlargeUDPBuffers gives a system UDP socket room for the datagrams that arrive while its reader is busy. Elarni: the
// defaults (64 KiB on Windows, 208 KiB on Linux, 768 KiB on macOS) hold a few milliseconds of a fast download. quic-go
// asks for more on a socket it is given, but cannot see the one behind a mask.
func EnlargeUDPBuffers(conn net.PacketConn) {
	if listener, ok := conn.(*windowsUDPConn); ok {
		conn = listener.UDPConn
	}
	if udp, ok := conn.(*net.UDPConn); ok {
		_ = udp.SetReadBuffer(udpSocketBuffer)
		_ = udp.SetWriteBuffer(udpSocketBuffer)
		forceUDPBuffers(udp)
	}
}
