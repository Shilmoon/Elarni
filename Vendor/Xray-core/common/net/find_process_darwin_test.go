//go:build darwin && !ios

package net

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestDarwinSocketTableBoundsAndOwnership(t *testing.T) {
	// Synthetic XNU xinpgen, xinpcb_n, padded xsocket_n, xinpgen.
	fixture := make([]byte, 24+104+80+24)
	put32 := binary.NativeEndian.PutUint32
	put64 := binary.NativeEndian.PutUint64
	put32(fixture, 24)
	put64(fixture[8:], 10)
	pcb, socket := fixture[24:128], fixture[128:208]
	put32(pcb, 104)
	put32(pcb[4:], 0x10)
	put64(pcb[8:], 7)
	binary.BigEndian.PutUint16(pcb[16:], 443)
	binary.BigEndian.PutUint16(pcb[18:], 0x1234)
	put64(pcb[28:], 10)
	pcb[44] = 1
	copy(pcb[60:64], []byte{198, 51, 100, 9})
	copy(pcb[76:80], []byte{192, 0, 2, 2})
	put32(socket, 76)
	put32(socket[4:], 1)
	put64(socket[28:], 7)
	put32(socket[36:], unix.IPPROTO_TCP)
	put32(socket[40:], unix.AF_INET)
	put32(socket[68:], 123)
	put32(fixture[208:], 24)
	src, dst := netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("198.51.100.9")
	for _, tc := range []struct {
		name    string
		edit    func([]byte)
		pid     int32
		invalid bool
	}{
		{"ordinary owner", func([]byte) {}, 123, false},
		{"delegated owner", func(b []byte) { put32(b[128+72:], 456) }, 456, false},
		{"byte-swapped port", func(b []byte) { binary.LittleEndian.PutUint16(b[24+18:], 0x1234) }, 0, false},
		{"other peer", func(b []byte) { b[24+63]++ }, 0, false},
		{"new generation", func(b []byte) { put64(b[24+28:], 11) }, 0, false},
		{"unrelated PCB", func(b []byte) { put64(b[128+28:], 8) }, 0, false},
		{"short header", func(b []byte) { put32(b, 8) }, 0, true},
		{"zero record", func(b []byte) { put32(b[24:], 0) }, 0, true},
		{"short socket", func(b []byte) { put32(b[128:], 64) }, 0, true},
		{"oversized record", func(b []byte) { put32(b[24:], 0xffffffff) }, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := append([]byte(nil), fixture...)
			tc.edit(data)
			pid, err := darwinSocketPID(data, "tcp", src, 0x1234, dst, 443)
			if pid != tc.pid || (err != nil) != tc.invalid {
				t.Fatalf("pid=%d err=%v", pid, err)
			}
		})
	}
	for _, end := range []int{len(fixture) - 1, 208} {
		if _, err := darwinSocketPID(fixture[:end], "tcp", src, 0x1234, dst, 443); err == nil {
			t.Fatal("truncated footer accepted")
		}
	}
}

// darwinIPv6Table is a socket table with one IPv6 socket of process 123, from local to foreign.
func darwinIPv6Table(protocol uint32, local, foreign [16]byte, localPort, foreignPort uint16) []byte {
	table := make([]byte, 24+104+80+24)
	put32 := binary.NativeEndian.PutUint32
	put64 := binary.NativeEndian.PutUint64
	put32(table, 24)
	put64(table[8:], 10)
	pcb, socket := table[24:128], table[128:208]
	put32(pcb, 104)
	put32(pcb[4:], 0x10)
	put64(pcb[8:], 7)
	binary.BigEndian.PutUint16(pcb[16:], foreignPort)
	binary.BigEndian.PutUint16(pcb[18:], localPort)
	put64(pcb[28:], 10)
	pcb[44] = 2 // INP_IPV6
	copy(pcb[48:64], foreign[:])
	copy(pcb[64:80], local[:])
	put32(socket, 76)
	put32(socket[4:], 1)
	put64(socket[28:], 7)
	put32(socket[36:], protocol)
	put32(socket[40:], unix.AF_INET6)
	put32(socket[68:], 123)
	put32(table[208:], 24)
	return table
}

// linkLocalLoopback returns lo0, which macOS gives the link-local address fe80::1.
func linkLocalLoopback(t *testing.T) *net.Interface {
	t.Helper()
	lo0, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	addresses, err := lo0.Addrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range addresses {
		if prefix, ok := address.(*net.IPNet); ok && prefix.IP.Equal(net.ParseIP("fe80::1")) {
			return lo0
		}
	}
	t.Skip("lo0 has no fe80::1 here, so no link-local socket can be opened on it")
	return nil
}

// otherInterface returns an interface of this Mac other than lo0.
func otherInterface(t *testing.T, lo0 *net.Interface) net.Interface {
	t.Helper()
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, other := range interfaces {
		if other.Index != lo0.Index {
			return other
		}
	}
	t.Fatal("no interface besides lo0")
	return net.Interface{}
}

// XNU keeps the interface index of a link-local or interface/link-local multicast address in
// the address's bytes 2-3, so fe80::1 on lo0 (index 1) is fe80:1::1 in the socket table. The
// owner of such a socket is found for the address as the system reports it, and for that address
// on its own interface, not on another; every other address compares whole.
func TestDarwinSocketTableScopedAddresses(t *testing.T) {
	lo0 := linkLocalLoopback(t)
	other := otherInterface(t, lo0)
	index := uint16(lo0.Index)
	embedded := func(address string, index uint16) [16]byte {
		ip := netip.MustParseAddr(address).As16()
		binary.BigEndian.PutUint16(ip[2:], index)
		return ip
	}
	plain := func(address string) [16]byte { return netip.MustParseAddr(address).As16() }
	local := darwinIPv6Table(unix.IPPROTO_TCP, embedded("fe80::1", index), plain("2001:db8::9"), 0x1234, 443)
	foreign := darwinIPv6Table(unix.IPPROTO_TCP, plain("2001:db8::2"), embedded("fe80::9", index), 0x1234, 443)
	for _, tc := range []struct {
		name     string
		table    []byte
		src, dst string
		pid      int32
	}{
		{"local without a zone", local, "fe80::1", "2001:db8::9", 123},
		{"local on its interface", local, "fe80::1%lo0", "2001:db8::9", 123},
		{"local on its interface by number", local, "fe80::1%" + strconv.Itoa(lo0.Index), "2001:db8::9", 123},
		{"local on another interface", local, "fe80::1%" + other.Name, "2001:db8::9", 0},
		{"local on another interface by number", local, "fe80::1%" + strconv.Itoa(other.Index), "2001:db8::9", 0},
		{"local with a zone that names no interface", local, "fe80::1%elarni-none0", "2001:db8::9", 123},
		{"another local address", local, "fe80::2", "2001:db8::9", 0},
		{"global foreign compares whole", local, "fe80::1", "2001::9", 0},
		{"foreign without a zone", foreign, "2001:db8::2", "fe80::9", 123},
		{"foreign on its interface", foreign, "2001:db8::2", "fe80::9%lo0", 123},
		{"foreign on another interface", foreign, "2001:db8::2", "fe80::9%" + other.Name, 0},
		{"another foreign address", foreign, "2001:db8::2", "fe80::8", 0},
		{"global local compares whole", foreign, "2001::2", "fe80::9", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pid, err := darwinSocketPID(tc.table, "tcp", netip.MustParseAddr(tc.src), 0x1234, netip.MustParseAddr(tc.dst), 443)
			if pid != tc.pid || err != nil {
				t.Fatalf("pid=%d err=%v; want pid=%d", pid, err, tc.pid)
			}
		})
	}
	// A UDP socket connected to a multicast group: link-local and interface-local groups carry
	// the index (IN6_IS_SCOPE_EMBED in XNU's bsd/netinet6/in6.h); a unicast-prefix-based group
	// (ff32::/16) does not, and its bytes 2-3 are its own.
	for _, tc := range []struct {
		name, group string
		foreign     [16]byte
		pid         int32
	}{
		{"link-local group", "ff02::fb", embedded("ff02::fb", index), 123},
		{"link-local group on another interface", "ff02::fb%" + other.Name, embedded("ff02::fb", index), 0},
		{"transient link-local group", "ff12::1:3", embedded("ff12::1:3", index), 123},
		{"interface-local group", "ff01::1", embedded("ff01::1", index), 123},
		{"unicast-prefix-based group", "ff32:40:fd00::1", plain("ff32:40:fd00::1"), 123},
		{"unicast-prefix-based group compares whole", "ff32:0:fd00::1", plain("ff32:40:fd00::1"), 0},
		{"site-local group compares whole", "ff05::1", embedded("ff05::1", index), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			table := darwinIPv6Table(unix.IPPROTO_UDP, embedded("fe80::1", index), tc.foreign, 0x1234, 5353)
			pid, err := darwinSocketPID(table, "udp", netip.MustParseAddr("fe80::1"), 0x1234, netip.MustParseAddr(tc.group), 5353)
			if pid != tc.pid || err != nil {
				t.Fatalf("pid=%d err=%v; want pid=%d", pid, err, tc.pid)
			}
		})
	}
}

// TestFindProcessLinkLocalChild holds a TCP connection, a connected UDP socket and an unconnected
// UDP socket bound to fe80::1%lo0 while its parent looks up their owner.
func TestFindProcessLinkLocalChild(t *testing.T) {
	input := os.Getenv("ELARNI_LINK_LOCAL_PROCESS_FIXTURE")
	if input == "" {
		return
	}
	var targets []string // the TCP listener, the UDP socket
	if err := json.Unmarshal([]byte(input), &targets); err != nil || len(targets) != 2 {
		t.Fatalf("fixture %q: %v", input, err)
	}
	tcp, err := net.Dial("tcp", targets[0])
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	connected, err := net.Dial("udp", targets[1])
	if err != nil {
		t.Fatal(err)
	}
	defer connected.Close()
	if _, err := connected.Write([]byte("connected")); err != nil {
		t.Fatal(err)
	}
	unconnected, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("fe80::1"), Zone: "lo0"})
	if err != nil {
		t.Fatal(err)
	}
	defer unconnected.Close()
	target, err := net.ResolveUDPAddr("udp", targets[1])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unconnected.WriteTo([]byte("unconnected"), target); err != nil {
		t.Fatal(err)
	}
	sources := []string{tcp.LocalAddr().String(), connected.LocalAddr().String(), unconnected.LocalAddr().String()}
	if err := json.NewEncoder(os.Stdout).Encode(sources); err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
}

// Another program's sockets on the link-local fe80::1%lo0 belong to it: a TCP connection, a
// connected UDP socket and an unconnected UDP socket bound to that address.
func TestFindProcessOfLinkLocalSockets(t *testing.T) {
	lo0 := linkLocalLoopback(t)
	other := otherInterface(t, lo0)
	listener, err := net.Listen("tcp", "[fe80::1%lo0]:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	server, err := net.ListenPacket("udp", "[fe80::1%lo0]:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	targets, err := json.Marshal([]string{listener.Addr().String(), server.LocalAddr().String()})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, executable, "-test.run=^TestFindProcessLinkLocalChild$")
	cmd.Env = append(os.Environ(), "ELARNI_LINK_LOCAL_PROCESS_FIXTURE="+string(targets))
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { in.Close(); cancel(); cmd.Wait() }()
	var sources []string
	if err := json.NewDecoder(out).Decode(&sources); err != nil || len(sources) != 3 {
		t.Fatalf("fixture sockets %v: %v", sources, err)
	}
	// Both datagrams arrived, so each UDP socket has its address in the table.
	if err := server.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	received := map[string]string{}
	for range 2 {
		buf := make([]byte, 64)
		n, from, err := server.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		received[from.String()] = string(buf[:n])
	}
	if received[sources[1]] != "connected" || received[sources[2]] != "unconnected" {
		t.Fatalf("datagrams %v from sockets %v", received, sources[1:])
	}
	targetPort := map[string]uint16{
		"tcp": uint16(listener.Addr().(*net.TCPAddr).Port),
		"udp": uint16(server.LocalAddr().(*net.UDPAddr).Port),
	}
	for i, c := range []struct{ name, network string }{
		{"TCP", "tcp"}, {"connected UDP", "udp"}, {"unconnected UDP bound to fe80::1", "udp"},
	} {
		source, err := netip.ParseAddrPort(sources[i])
		if err != nil {
			t.Fatal(err)
		}
		// Routing asks with the address of the packet, which has no zone.
		pid, name, _, err := FindProcess(c.network, source.Addr().WithZone("").String(), source.Port(), "fe80::1", targetPort[c.network])
		if err != nil || pid != cmd.Process.Pid || name != filepath.Base(executable) {
			t.Errorf("%s from %s attributed to pid=%d name=%s err=%v; want pid=%d name=%s",
				c.name, source, pid, name, err, cmd.Process.Pid, filepath.Base(executable))
			continue
		}
		// With the zone: the socket's own interface finds it, another does not.
		table, err := darwinSocketTables[c.network].get()
		if err != nil {
			t.Fatal(err)
		}
		target := netip.MustParseAddr("fe80::1%lo0")
		if pid, err := darwinSocketPID(table, c.network, source.Addr(), source.Port(), target, targetPort[c.network]); err != nil || pid != int32(cmd.Process.Pid) {
			t.Errorf("%s from %s: pid=%d err=%v; want %d", c.name, source, pid, err, cmd.Process.Pid)
		}
		elsewhere := source.Addr().WithZone(other.Name)
		if pid, err := darwinSocketPID(table, c.network, elsewhere, source.Port(), target, targetPort[c.network]); err != nil || pid != 0 {
			t.Errorf("%s from %s found on %s: pid=%d err=%v", c.name, source, other.Name, pid, err)
		}
	}
}

// The connections that were open before the tunnel are listed with their addresses as the
// system reports them: fe80::1 on lo0, not the socket table's fe80:1::1.
func TestEstablishedTCPConnectionsOnLinkLocal(t *testing.T) {
	linkLocalLoopback(t)
	client, server := loopbackPair(t, "tcp6", "[fe80::1%lo0]:0")
	want := map[TCPConnection]bool{
		{Local: addrPort(client.LocalAddr()), Remote: addrPort(client.RemoteAddr()), PID: os.Getpid()}: false,
		{Local: addrPort(server.LocalAddr()), Remote: addrPort(server.RemoteAddr()), PID: os.Getpid()}: false,
	}
	connections, err := EstablishedTCPConnections()
	if err != nil {
		t.Fatal(err)
	}
	var ours []TCPConnection
	for _, connection := range connections {
		if _, ok := want[connection]; ok {
			want[connection] = true
		}
		if connection.PID == os.Getpid() {
			ours = append(ours, connection)
		}
	}
	for connection, found := range want {
		if !found {
			t.Errorf("%+v is not among this program's %+v", connection, ours)
		}
	}
}
