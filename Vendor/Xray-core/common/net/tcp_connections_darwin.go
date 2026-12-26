//go:build darwin && !ios

package net

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"slices"

	"golang.org/x/sys/unix"

	"github.com/xtls/xray-core/common/errors"
)

// EstablishedTCPConnections lists every program's established TCP connections from the socket
// table, which the App Sandbox lets the app and its extension read, or from nettop.
func EstablishedTCPConnections() ([]TCPConnection, error) {
	table, err := unix.SysctlRaw("net.inet.tcp.pcblist_n")
	if err != nil {
		return nil, errors.New("failed to read socket table").Base(err)
	}
	connections, err := darwinTCPConnections(table)
	if err != nil {
		return nil, err
	}
	// macOS 27 hides the other programs' sockets: see FindProcess.
	if darwinIsSandboxed() {
		if darwinTableHidesOthers(table) {
			return darwinNettopEstablishedTCP()
		}
	} else if !darwinHasForeignPID(connections, os.Getpid()) {
		if extra := darwinLibprocEstablishedTCP(); len(extra) > 0 {
			connections = darwinMergeTCPConnections(connections, extra)
		}
	}
	return connections, nil
}

func darwinHasForeignPID(connections []TCPConnection, self int) bool {
	for _, c := range connections {
		if c.PID != self {
			return true
		}
	}
	return false
}

func darwinMergeTCPConnections(base, extra []TCPConnection) []TCPConnection {
	seen := make(map[TCPConnection]struct{}, len(base)+len(extra))
	merged := make([]TCPConnection, 0, len(base)+len(extra))
	for _, c := range slices.Concat(base, extra) {
		if _, ok := seen[c]; !ok {
			seen[c] = struct{}{}
			merged = append(merged, c)
		}
	}
	return merged
}

func darwinLibprocEstablishedTCP() []TCPConnection {
	zones := map[uint16]string{}
	var connections []TCPConnection
	for pid, sbuf := range darwinProcessSockets {
		if int32(binary.NativeEndian.Uint32(sbuf[256:260])) != darwinSockInfoTCP ||
			int32(binary.NativeEndian.Uint32(sbuf[180:184])) != unix.IPPROTO_TCP ||
			int32(binary.NativeEndian.Uint32(sbuf[344:348])) != darwinTCPSIEstablished {
			continue
		}
		var local, remote netip.Addr
		switch {
		case sbuf[288]&1 != 0: // INI_IPV4
			local, remote = netip.AddrFrom4([4]byte(sbuf[324:328])), netip.AddrFrom4([4]byte(sbuf[308:312]))
		case sbuf[288]&2 != 0: // INI_IPV6
			local, remote = darwinTableAddr(sbuf[312:328], zones), darwinTableAddr(sbuf[296:312], zones)
		default:
			continue
		}
		connections = append(connections, TCPConnection{
			Local:  netip.AddrPortFrom(local, binary.BigEndian.Uint16(sbuf[268:270])),
			Remote: netip.AddrPortFrom(remote, binary.BigEndian.Uint16(sbuf[264:266])),
			PID:    int(pid),
		})
	}
	return connections
}

// darwinTCPConnections reads net.inet.tcp.pcblist_n, as darwinSocketPID does. Each connection's
// records are xinpcb_n, xsocket_n, two xsockbuf_n, xsockstat_n, then xtcpcb_n with its state
// (bsd/netinet/in_pcblist.c, tcp_pcblist_n).
func darwinTCPConnections(table []byte) ([]TCPConnection, error) {
	generation, records, err := darwinSocketRecords(table)
	if err != nil {
		return nil, err
	}
	var pcb, socket []byte
	var connections []TCPConnection
	zones := map[uint16]string{}
	for record, err := range records {
		if err != nil {
			return nil, err
		}
		switch binary.NativeEndian.Uint32(record[4:8]) {
		case darwinRecordPCB:
			pcb, socket = record, nil
		case darwinRecordSocket:
			socket = record
		case 0x020: // XSO_TCPCB / xtcpcb_n: t_state follows t_segq, t_dupacks and four timers
			if len(record) < 40 {
				return nil, errors.New("invalid Darwin socket table")
			}
			entry, owner := pcb, socket
			pcb, socket = nil, nil
			if entry == nil || owner == nil || int32(binary.NativeEndian.Uint32(record[36:40])) != 4 { // TCPS_ESTABLISHED
				continue
			}
			if binary.NativeEndian.Uint64(entry[8:16]) != binary.NativeEndian.Uint64(owner[28:36]) ||
				binary.NativeEndian.Uint64(entry[28:36]) > generation ||
				binary.NativeEndian.Uint32(owner[36:40]) != unix.IPPROTO_TCP {
				continue
			}
			var local, remote netip.Addr
			switch {
			case entry[44]&1 != 0: // INP_IPV4
				local, remote = netip.AddrFrom4([4]byte(entry[76:80])), netip.AddrFrom4([4]byte(entry[60:64]))
			case entry[44]&2 != 0: // INP_IPV6
				local, remote = darwinTableAddr(entry[64:80], zones), darwinTableAddr(entry[48:64], zones)
			default:
				continue
			}
			pid := int32(binary.NativeEndian.Uint32(owner[72:76]))
			if pid == 0 {
				pid = int32(binary.NativeEndian.Uint32(owner[68:72]))
			}
			if pid <= 0 {
				continue
			}
			connections = append(connections, TCPConnection{
				Local:  netip.AddrPortFrom(local, binary.BigEndian.Uint16(entry[18:20])),
				Remote: netip.AddrPortFrom(remote, binary.BigEndian.Uint16(entry[16:18])),
				PID:    int(pid),
			})
		}
	}
	return connections, nil
}

// darwinTableAddr returns an IPv6 socket table address as the system reports it (Elarni): a
// scoped address without the interface index XNU keeps in its bytes 2-3, with the interface's
// name for its zone. zones holds the names already looked up.
func darwinTableAddr(raw []byte, zones map[uint16]string) netip.Addr {
	ip := [16]byte(raw)
	if !darwinScopeEmbedded(raw) {
		return netip.AddrFrom16(ip)
	}
	index := binary.BigEndian.Uint16(ip[2:4])
	ip[2], ip[3] = 0, 0
	if index == 0 {
		return netip.AddrFrom16(ip)
	}
	zone, known := zones[index]
	if !known {
		if ifi, err := net.InterfaceByIndex(int(index)); err == nil {
			zone = ifi.Name
		}
		zones[index] = zone
	}
	return netip.AddrFrom16(ip).WithZone(zone)
}

// ResetTCPConnection: macOS lets no program reset another's connection.
func ResetTCPConnection(TCPConnection) error { return ErrResetUnsupported }
