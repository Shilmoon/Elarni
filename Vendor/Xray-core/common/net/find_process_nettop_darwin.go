//go:build darwin && !ios

package net

import (
	"context"
	"encoding/binary"
	"iter"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/xtls/xray-core/common/errors"
)

// Elarni: macOS 27 shows a signed third-party program its own sockets alone in pcblist_n, and the App
// Sandbox denies libproc's look into other programs, so the packet tunnel finds no owner there. Apple's
// nettop may still see every socket, also when a sandboxed program starts it.

// darwinNettopLimit ends a nettop that hangs: the connection that asked waits for it.
const darwinNettopLimit = 2 * time.Second

// darwinNettopTables shares nettop's answers between concurrent lookups, as darwinSocketTables does: one run
// takes 5 to 40 ms.
var darwinNettopTables = map[string]*processTable{
	"tcp": {fetch: func(uint32) ([]byte, error) { return darwinNettop("tcp") }},
	"udp": {fetch: func(uint32) ([]byte, error) { return darwinNettop("udp") }},
}

func darwinNettop(network string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), darwinNettopLimit)
	defer cancel()
	// One sample as comma-separated values, without names for addresses.
	command := exec.CommandContext(ctx, "/usr/bin/nettop", "-L", "1", "-n", "-x", "-J", "state,arch", "-m", network)
	command.Env = []string{}
	return command.Output()
}

// darwinTableHidesOthers reports whether a socket table has no socket of another process. Every Mac has some, so
// the system hides them.
func darwinTableHidesOthers(table []byte) bool {
	_, records, err := darwinSocketRecords(table)
	if err != nil {
		return false
	}
	self := uint32(os.Getpid())
	for record, err := range records {
		if err != nil {
			return false
		}
		if binary.NativeEndian.Uint32(record[4:8]) == darwinRecordSocket && binary.NativeEndian.Uint32(record[68:72]) != self {
			return false
		}
	}
	return true
}

func darwinNettopSocketPID(network string, src netip.Addr, srcPort uint16, dst netip.Addr, dstPort uint16) (int32, error) {
	output, err := darwinNettopTables[network].get()
	if err != nil {
		return 0, errors.New("nettop failed").Base(err)
	}
	return darwinNettopOwner(string(output), network, src, srcPort, dst, dstPort)
}

// darwinNettopEstablishedTCP lists every program's established TCP connections.
func darwinNettopEstablishedTCP() ([]TCPConnection, error) {
	output, err := darwinNettopTables["tcp"].get()
	if err != nil {
		return nil, errors.New("nettop failed").Base(err)
	}
	return darwinNettopConnections(string(output)), nil
}

func darwinNettopConnections(output string) []TCPConnection {
	var connections []TCPConnection
	for socket := range darwinNettopSockets(output) {
		if darwinNettopCarries(socket.kind, "tcp") && socket.state == "Established" && socket.local.IsValid() && socket.remote.IsValid() {
			connections = append(connections, TCPConnection{
				Local:  netip.AddrPortFrom(socket.local, socket.localPort),
				Remote: netip.AddrPortFrom(socket.remote, socket.remotePort),
				PID:    int(socket.pid),
			})
		}
	}
	return connections
}

// darwinNettopSocket is one socket in nettop's output. An address that is not valid stands for any.
type darwinNettopSocket struct {
	pid                   int32
	kind, state           string
	local, remote         netip.Addr
	localPort, remotePort uint16
}

var darwinNettopKinds = []string{"tcp4", "tcp6", "udp4", "udp6", "quic4", "quic6"}

// darwinNettopSockets reads nettop's output: a row "name.pid,,," for each process, then its sockets, such as
// "tcp4 192.0.2.1:50000<->192.0.2.2:443,Established,so," or "udp6 *.50000<->*.*,so,". A program chooses its name,
// line breaks and "<->" included, so only the last column, arch, tells the rows apart: it is blank for a process
// alone. The row right before a process's sockets thus always names it. nettop cuts a name to 15 bytes, and
// the shortest line that passes for a socket has 17: "udp4 *:9<->*:*,s,".
func darwinNettopSockets(output string) iter.Seq[darwinNettopSocket] {
	return func(yield func(darwinNettopSocket) bool) {
		var owner int32
		for line := range strings.Lines(output) {
			row, ended := strings.CutSuffix(strings.TrimSuffix(line, "\n"), ",")
			if !ended || strings.HasSuffix(row, ",") {
				owner = darwinNettopPID(row)
				continue
			}
			columns := strings.Split(row, ",") // the addresses, the state for TCP, arch
			kind, addresses, _ := strings.Cut(columns[0], " ")
			if len(columns) < 2 || !slices.Contains(darwinNettopKinds, kind) {
				owner = 0
				continue
			}
			local, remote, _ := strings.Cut(addresses, "<->")
			socket := darwinNettopSocket{pid: owner, kind: kind, state: columns[1]}
			six := strings.HasSuffix(kind, "6")
			var localOK, remoteOK bool
			socket.local, socket.localPort, localOK = darwinNettopEndpoint(six, local)
			socket.remote, socket.remotePort, remoteOK = darwinNettopEndpoint(six, remote)
			if !localOK || !remoteOK {
				owner = 0
				continue
			}
			if owner > 0 && !yield(socket) {
				return
			}
		}
	}
}

// darwinNettopOwner finds the process of a socket in nettop's output. As in darwinSocketPID, two processes whose
// sockets may both have sent the packet are an error.
func darwinNettopOwner(output, network string, src netip.Addr, srcPort uint16, dst netip.Addr, dstPort uint16) (int32, error) {
	var found int32
	for socket := range darwinNettopSockets(output) {
		if !darwinNettopCarries(socket.kind, network) || !darwinNettopMatches(socket, network, src, srcPort, dst, dstPort) {
			continue
		}
		if found != 0 && found != socket.pid {
			return 0, errors.New("ambiguous process match")
		}
		found = socket.pid
	}
	return found, nil
}

// darwinNettopCarries reports whether a row's kind, such as "tcp4" or "udp6", is of the network. Apple's own network
// library speaks QUIC without a UDP socket, and nettop calls that "quic4" or "quic6".
func darwinNettopCarries(kind, network string) bool {
	return strings.HasPrefix(kind, network) || network == "udp" && strings.HasPrefix(kind, "quic")
}

// darwinNettopPID reads the process ID of a row such as "Google Chrome H.1234,,".
func darwinNettopPID(row string) int32 {
	row = strings.TrimRight(row, ",")
	pid, err := strconv.ParseInt(row[strings.LastIndexByte(row, '.')+1:], 10, 32)
	if err != nil {
		return 0
	}
	return int32(pid)
}

// darwinNettopMatches reports whether a connection may be the socket's. An IPv6 socket bound to no address may carry
// IPv4 as well: nettop does not tell.
func darwinNettopMatches(socket darwinNettopSocket, network string, src netip.Addr, srcPort uint16, dst netip.Addr, dstPort uint16) bool {
	local, remote := socket.local.WithZone(""), socket.remote.WithZone("")
	if socket.localPort != srcPort || local.IsValid() && local != src || src.Is6() && !strings.HasSuffix(socket.kind, "6") {
		return false
	}
	return !dst.IsValid() || remote == dst && socket.remotePort == dstPort ||
		network == "udp" && !remote.IsValid() && socket.remotePort == 0
}

// darwinNettopEndpoint reads "192.0.2.1:443", "2001:db8::1.443" or "fe80::1%en0.443"; "*" stands for any address,
// which is no address here, or for port 0.
func darwinNettopEndpoint(six bool, text string) (netip.Addr, uint16, bool) {
	separator := byte(':')
	if six {
		separator = '.'
	}
	at := strings.LastIndexByte(text, separator)
	if at < 0 {
		return netip.Addr{}, 0, false
	}
	host, portText := text[:at], text[at+1:]
	var port uint64
	if portText != "*" {
		var err error
		if port, err = strconv.ParseUint(portText, 10, 16); err != nil {
			return netip.Addr{}, 0, false
		}
	}
	if host == "*" {
		return netip.Addr{}, uint16(port), true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	return addr.Unmap(), uint16(port), true
}
