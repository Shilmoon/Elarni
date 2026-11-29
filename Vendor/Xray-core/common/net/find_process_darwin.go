//go:build darwin && !ios

package net

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/xtls/xray-core/common/errors"
)

func FindProcess(network, srcIP string, srcPort uint16, destIP string, destPort uint16) (PID int, Name string, AbsolutePath string, err error) {
	isLocal, err := IsLocal(net.ParseIP(srcIP))
	if err != nil {
		return 0, "", "", errors.New("failed to determine if address is local: ", err)
	}
	if !isLocal {
		return 0, "", "", ErrNotLocal
	}
	if network != "tcp" && network != "udp" {
		panic("Unsupported network type for process lookup.")
	}
	srcAddr, err := netip.ParseAddr(srcIP)
	if err != nil {
		return 0, "", "", errors.New("invalid source IP address: ", srcIP)
	}
	var dstAddr netip.Addr
	if destIP != "" && destPort != 0 {
		dstAddr, err = netip.ParseAddr(destIP)
		if err != nil {
			return 0, "", "", errors.New("invalid destination IP address: ", destIP)
		}
		dstAddr = dstAddr.Unmap()
	}
	// App Sandbox denies proc_pidfdinfo for foreign processes. The socket tables
	// expose ownership without a per-process scan (and its sandbox denial storm).
	table, err := darwinSocketTables[network].get()
	if err != nil {
		return 0, "", "", errors.New("failed to read socket table").Base(err)
	}
	pid, err := darwinSocketPID(table, network, srcAddr.Unmap(), srcPort, dstAddr, destPort)
	if err != nil {
		return 0, "", "", err
	}
	if pid <= 0 {
		return 0, "", "", errors.New("process not found for ", network, " connection")
	}
	absPath, err := darwinProcessPath(pid)
	if err != nil {
		return 0, "", "", errors.New("could not get process path for PID ", pid, ": ", err)
	}
	absPath = filepath.ToSlash(absPath)
	return int(pid), filepath.Base(absPath), absPath, nil
}

// darwinSocketTables shares socket-table reads between concurrent lookups (Elarni): a read
// copies every socket of the host, about 1 ms with a browser's, and a burst of new
// connections made one each. The tables are only read, so lookups share one copy.
var darwinSocketTables = map[string]*processTable{
	"tcp": {fetch: func(uint32) ([]byte, error) { return unix.SysctlRaw("net.inet.tcp.pcblist_n") }},
	"udp": {fetch: func(uint32) ([]byte, error) { return unix.SysctlRaw("net.inet.udp.pcblist_n") }},
}

// pcblist_n uses length/kind records aligned to 8 bytes, with pack(4) fields.
// Layout: Apple's bsd/{netinet/in_pcb.h,sys/socketvar.h}; export/grouping:
// https://github.com/apple/darwin-xnu/blob/main/bsd/netinet/in_pcblist.c
// These are private ABI records: validate lengths and the PCB handle before use.
func darwinSocketPID(table []byte, network string, src netip.Addr, srcPort uint16, dst netip.Addr, dstPort uint16) (int32, error) {
	invalid := errors.New("invalid Darwin socket table")
	if len(table) < 24 {
		return 0, invalid
	}
	headerSize := int(binary.NativeEndian.Uint32(table[:4]))
	if headerSize < 24 || (headerSize+7)&^7 > len(table) {
		return 0, invalid
	}
	generation := binary.NativeEndian.Uint64(table[8:16])
	protocol := uint32(unix.IPPROTO_TCP)
	if network == "udp" {
		protocol = unix.IPPROTO_UDP
	}
	srcScope, dstScope := darwinZoneIndex(src), darwinZoneIndex(dst)
	var pcb, socket []byte
	var found int32
	complete := headerSize == len(table) // an empty kernel table has no footer
	for offset := (headerSize + 7) &^ 7; offset < len(table); {
		if len(table)-offset < 8 {
			return 0, invalid
		}
		size := int(binary.NativeEndian.Uint32(table[offset:]))
		aligned := (size + 7) &^ 7
		if size < 8 || aligned > len(table)-offset {
			return 0, invalid
		}
		if size == 24 && offset+size == len(table) { // final xinpgen
			complete = true
			break
		}
		record := table[offset : offset+size]
		offset += aligned
		switch binary.NativeEndian.Uint32(record[4:8]) {
		case 0x010: // XSO_INPCB / xinpcb_n
			if size < 104 {
				return 0, invalid
			}
			pcb = record
		case 0x001: // XSO_SOCKET / xsocket_n
			if size < 76 {
				return 0, invalid
			}
			socket = record
		default:
			continue
		}
		if pcb == nil || socket == nil {
			continue
		}
		entry, owner := pcb, socket
		pcb, socket = nil, nil
		if binary.NativeEndian.Uint64(entry[8:16]) != binary.NativeEndian.Uint64(owner[28:36]) ||
			binary.NativeEndian.Uint64(entry[28:36]) > generation ||
			binary.NativeEndian.Uint32(owner[36:40]) != protocol {
			continue
		}
		family := binary.NativeEndian.Uint32(owner[40:44])
		if family != unix.AF_INET && family != unix.AF_INET6 {
			continue
		}
		flag := byte(2) // INP_IPV6
		if src.Is4() {
			flag = 1 // INP_IPV4
		}
		if entry[44]&flag == 0 || binary.BigEndian.Uint16(entry[18:20]) != srcPort ||
			!darwinAddrMatchesOrUnspecified(entry[64:80], src, srcScope) {
			continue
		}
		foreignPort := binary.BigEndian.Uint16(entry[16:18])
		if dst.IsValid() && !(network == "udp" && foreignPort == 0 && darwinBytesAreZero(entry[48:64])) &&
			(foreignPort != dstPort || !darwinAddrMatches(entry[48:64], dst, dstScope)) {
			continue
		}
		// e_pid is populated only for delegated sockets; ordinary sockets use last_pid.
		pid := int32(binary.NativeEndian.Uint32(owner[72:76]))
		if pid == 0 {
			pid = int32(binary.NativeEndian.Uint32(owner[68:72]))
		}
		if pid <= 0 {
			continue
		}
		if found != 0 && found != pid {
			return 0, errors.New("ambiguous process match")
		}
		found = pid
	}
	if !complete {
		return 0, invalid
	}
	return found, nil
}

// darwinAddrMatches compares a socket table address with addr (Elarni: scoped addresses). XNU
// keeps the interface index of a scoped IPv6 address in its bytes 2-3: fe80::1 on lo0 is
// fe80:1::1 in the table. Such an address matches addr without those bytes, and only on the
// interface scope names when it names one (0: any interface).
func darwinAddrMatches(raw []byte, addr netip.Addr, scope uint16) bool {
	if addr.Is4() {
		ip := addr.As4()
		return bytes.Equal(raw[12:16], ip[:])
	}
	ip := addr.As16()
	if !darwinScopeEmbedded(raw) {
		return bytes.Equal(raw, ip[:])
	}
	return bytes.Equal(raw[:2], ip[:2]) && ip[2] == 0 && ip[3] == 0 && bytes.Equal(raw[4:16], ip[4:]) &&
		(scope == 0 || binary.BigEndian.Uint16(raw[2:4]) == scope)
}

// darwinScopeEmbedded reports whether XNU keeps the interface index in bytes 2-3 of this IPv6
// address, as IN6_IS_SCOPE_EMBED in bsd/netinet6/in6.h tells: a link-local unicast address
// (fe80::/10), an interface-local multicast group (ff01::/16, also with flags: ff11::/16 ...),
// or a link-local group (ff02::/16, ff12::/16 ...) that is not unicast-prefix-based (ff32::/16).
func darwinScopeEmbedded(raw []byte) bool {
	switch {
	case raw[0] == 0xfe:
		return raw[1]&0xc0 == 0x80
	case raw[0] != 0xff:
		return false
	case raw[1]&0x0f == 0x01:
		return true
	default:
		return raw[1]&0x0f == 0x02 && raw[1]&0xf0 != 0x30
	}
}

// darwinZoneIndex returns the interface index addr's zone names, by name or by number as
// package net reads a zone, or 0 when addr has no zone or it names no interface.
func darwinZoneIndex(addr netip.Addr) uint16 {
	zone := addr.Zone()
	if zone == "" {
		return 0
	}
	ifi, err := net.InterfaceByName(zone)
	if err != nil {
		index, numberErr := strconv.Atoi(zone)
		if numberErr != nil {
			return 0
		}
		if ifi, err = net.InterfaceByIndex(index); err != nil {
			return 0
		}
	}
	if ifi.Index <= 0 || ifi.Index > 0xffff {
		return 0
	}
	return uint16(ifi.Index)
}

func darwinAddrMatchesOrUnspecified(raw []byte, addr netip.Addr, scope uint16) bool {
	if darwinAddrMatches(raw, addr, scope) {
		return true
	}
	if addr.Is4() {
		return darwinBytesAreZero(raw[12:16])
	}
	return darwinBytesAreZero(raw)
}

func darwinBytesAreZero(raw []byte) bool {
	for _, value := range raw {
		if value != 0 {
			return false
		}
	}
	return true
}

func darwinProcessPath(pid int32) (string, error) {
	buf := make([]byte, unix.PathMax)
	n, err := darwinProcPIDPath(pid, buf)
	if err != nil {
		return "", err
	}
	if n <= 0 {
		return "", errors.New("empty process path")
	}
	return strings.TrimRight(string(buf[:n]), "\x00"), nil
}

func darwinProcPIDPath(pid int32, buf []byte) (int, error) {
	r0, _, errno := syscall_syscall6(libc_proc_pidpath_trampoline_addr, uintptr(pid), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0, 0, 0)
	if errno != 0 {
		return 0, errno
	}
	return int(r0), nil
}

var libc_proc_pidpath_trampoline_addr uintptr

//go:cgo_import_dynamic libc_proc_pidpath proc_pidpath "/usr/lib/libproc.dylib"

// Implemented in the runtime package (runtime/sys_darwin.go).
func syscall_syscall6(fn, a1, a2, a3, a4, a5, a6 uintptr) (r1, r2 uintptr, err syscall.Errno)

//go:linkname syscall_syscall6 syscall.syscall6
