//go:build darwin && !ios

package net

import (
	"net"
	"net/netip"
	"os"
	"slices"
	"testing"
)

const nettopSample = `,state,arch,
Google Chrome H.501,,
tcp4 192.0.2.10:50000<->198.51.100.1:443,Established,so,
tcp4 192.0.2.10:50001<->198.51.100.1:443,SynSent,so,
udp4 *:50002<->*:*,so,
udp6 *.50003<->*.*,so,
udp6 *.50022<->*.*,so,
tcp6 2001:db8::10.50004<->2001:db8::1.443,Established,so,
tcp6 fe80::10%en0.50005<->fe80::1%en0.8080,Established,so,
v2.0, beta.502,,
udp4 *:50003<->*:*,so,
tcp4 192.0.2.10:50000<->198.51.100.2:443,Established,so,
udp4 192.0.2.10:50006<->198.51.100.1:443,so,
quic4 192.0.2.10:50010<->198.51.100.1:443,ch,
quic6 2001:db8::10.50011<->2001:db8::1.443,ch,
udp4 *:50007<->*:*,so,
python3.12.503,,
udp4 *:50007<->*:*,so,
tcp4 *:50008<->*:*,Listen,so,
broken row
tcp4 192.0.2.10:50009<->198.51.100.1:443,Established,so,
a<->b.504,,
udp4 *:50012<->*:*,so,
tcp4 1<->2.505,,
udp4 *:50013<->*:*,so,
python3.12.503,,
udp4 *:50014<->*:*,so,
udp4 *:9<->*:*,.506,,
udp4 *:50015<->*:*,so,
python3.12.503,,
line
break.507,,
udp4 *:50016<->*:*,so,
1
udp6 *.9<->*.508,,
udp4 *:50017<->*:*,so,
python3.12.503,,
udp6 *.9<->*.509,,
udp4 *:50018<->*:*,so,
python3.12.503,,
.1
udp6 *.9<->*.510,,
udp4 *:50019<->*:*,so,
a,so,b.511,,
udp4 *:50020<->*:*,so,
python3.12.503,,
udp *:9<->*:*,
.512,,
udp4 *:50021<->*:*,so,
python3.12.503,,
udp4 *:8<->*:*,
.513,,
python3.12.503,,
unreadable.514,
udp4 *:50023<->*:*,so,
tcp4 192.0.2.10:50024<->198.51.100.1:443,Established,so,
python3.12.503,,
udp4 x,y.515,
udp4 *:50025<->*:*,so,
tcp4 192.0.2.10:50026<->198.51.100.1:443,Established,so,
`

func TestNettopOwner(t *testing.T) {
	const v4, v4b, v6 = "198.51.100.1", "198.51.100.2", "2001:db8::1"
	for _, test := range []struct {
		name, network, src string
		port               uint16
		dst                string
		dstPort            uint16
		want               int32
		wantErr            bool
	}{
		{"established", "tcp", "192.0.2.10", 50000, v4, 443, 501, false},
		{"same port, another destination, a comma in the name", "tcp", "192.0.2.10", 50000, v4b, 443, 502, false},
		{"still connecting", "tcp", "192.0.2.10", 50001, v4, 443, 501, false},
		{"another destination port", "tcp", "192.0.2.10", 50001, v4, 80, 0, false},
		{"unconnected UDP", "udp", "192.0.2.10", 50002, v4, 443, 501, false},
		{"IPv4 of a dual-stack socket or of another program's IPv4 socket", "udp", "192.0.2.10", 50003, v4, 443, 0, true},
		{"IPv4 of a dual-stack socket", "udp", "192.0.2.10", 50022, v4, 443, 501, false},
		{"IPv6 of the dual-stack socket", "udp", "2001:db8::10", 50003, v6, 443, 501, false},
		{"IPv6 is not an IPv4 socket's", "udp", "2001:db8::10", 50002, v6, 443, 0, false},
		{"IPv6", "tcp", "2001:db8::10", 50004, v6, 443, 501, false},
		{"scoped IPv6", "tcp", "fe80::10", 50005, "fe80::1", 8080, 501, false},
		{"connected UDP", "udp", "192.0.2.10", 50006, v4, 443, 502, false},
		{"connected UDP, another destination", "udp", "192.0.2.10", 50006, v4b, 443, 0, false},
		{"QUIC of Apple's library", "udp", "192.0.2.10", 50010, v4, 443, 502, false},
		{"QUIC of Apple's library over IPv6", "udp", "2001:db8::10", 50011, v6, 443, 502, false},
		{"QUIC is no TCP", "tcp", "192.0.2.10", 50010, v4, 443, 0, false},
		{"two programs on one port", "udp", "192.0.2.10", 50007, v4, 443, 0, true},
		{"a listener is no connection", "tcp", "192.0.2.10", 50008, v4, 443, 0, false},
		{"a row without a process", "tcp", "192.0.2.10", 50009, v4, 443, 0, false},
		{"a name like a pair of addresses", "udp", "192.0.2.10", 50012, v4, 443, 504, false},
		{"a name like a broken socket", "udp", "192.0.2.10", 50013, v4, 443, 505, false},
		{"the program after it", "udp", "192.0.2.10", 50014, v4, 443, 503, false},
		{"a name like a socket", "udp", "192.0.2.10", 50015, v4, 443, 506, false},
		{"a line break in the name", "udp", "192.0.2.10", 50016, v4, 443, 507, false},
		{"a line break and a name like a socket", "udp", "192.0.2.10", 50017, v4, 443, 508, false},
		{"a name like an IPv6 socket", "udp", "192.0.2.10", 50018, v4, 443, 509, false},
		{"a name like a process and a socket", "udp", "192.0.2.10", 50019, v4, 443, 510, false},
		{"a name with the column of a socket", "udp", "192.0.2.10", 50020, v4, 443, 511, false},
		{"a name with a line like a socket", "udp", "192.0.2.10", 50021, v4, 443, 512, false},
		{"the socket in that name", "udp", "192.0.2.10", 9, v4, 443, 0, false},
		{"a socket without its last column", "udp", "192.0.2.10", 8, v4, 443, 0, false},
		{"a program's row that cannot be read", "udp", "192.0.2.10", 50023, v4, 443, 0, false},
		{"such a row that begins like a socket", "udp", "192.0.2.10", 50025, v4, 443, 0, false},
		{"unknown port", "tcp", "192.0.2.10", 1, v4, 443, 0, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			pid, err := darwinNettopOwner(nettopSample, test.network, netip.MustParseAddr(test.src), test.port, netip.MustParseAddr(test.dst), test.dstPort)
			if pid != test.want || (err != nil) != test.wantErr {
				t.Fatalf("got %d, %v; want %d, error %v", pid, err, test.want, test.wantErr)
			}
		})
	}
}

func TestNettopConnections(t *testing.T) {
	want := []TCPConnection{
		{Local: netip.MustParseAddrPort("192.0.2.10:50000"), Remote: netip.MustParseAddrPort("198.51.100.1:443"), PID: 501},
		{Local: netip.MustParseAddrPort("[2001:db8::10]:50004"), Remote: netip.MustParseAddrPort("[2001:db8::1]:443"), PID: 501},
		{Local: netip.MustParseAddrPort("[fe80::10%en0]:50005"), Remote: netip.MustParseAddrPort("[fe80::1%en0]:8080"), PID: 501},
		{Local: netip.MustParseAddrPort("192.0.2.10:50000"), Remote: netip.MustParseAddrPort("198.51.100.2:443"), PID: 502},
	}
	if got := darwinNettopConnections(nettopSample); !slices.Equal(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

// The real nettop: its output keeps the form the parser reads.
func TestNettopNamesThisProcess(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	for _, network := range []string{"tcp", "udp"} {
		conn, err := net.Dial(network, listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		src, dst := netip.MustParseAddrPort(conn.LocalAddr().String()), netip.MustParseAddrPort(conn.RemoteAddr().String())
		pid, err := darwinNettopSocketPID(network, src.Addr(), src.Port(), dst.Addr(), dst.Port())
		if err != nil || int(pid) != os.Getpid() {
			t.Fatalf("%s: got %d, %v; want %d", network, pid, err, os.Getpid())
		}
	}
}
