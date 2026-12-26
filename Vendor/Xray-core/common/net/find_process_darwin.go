//go:build darwin && !ios

package net

import (
	"bytes"
	"encoding/binary"
	"iter"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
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
	// macOS 27 shows a signed program only its own sockets in pcblist_n. Outside the App Sandbox
	// libproc still finds the owner; inside it, as in the packet tunnel, Apple's nettop does.
	if pid <= 0 {
		if !darwinIsSandboxed() {
			pid, err = darwinLibprocSocketPID(network, srcAddr.Unmap(), srcPort, dstAddr, destPort)
		} else if darwinTableHidesOthers(table) {
			pid, err = darwinNettopSocketPID(network, srcAddr.Unmap(), srcPort, dstAddr, destPort)
		}
		if err != nil {
			return 0, "", "", err
		}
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

// darwinSocketRecords reads the records of a socket table, with the table's generation.
// pcblist_n uses length/kind records aligned to 8 bytes, with pack(4) fields.
// Layout: Apple's bsd/{netinet/in_pcb.h,sys/socketvar.h}; export/grouping:
// https://github.com/apple/darwin-xnu/blob/main/bsd/netinet/in_pcblist.c
// These are private ABI records: validate lengths and the PCB handle before use.
func darwinSocketRecords(table []byte) (generation uint64, records iter.Seq2[[]byte, error], err error) {
	invalid := errors.New("invalid Darwin socket table")
	if len(table) < 24 {
		return 0, nil, invalid
	}
	headerSize := int(binary.NativeEndian.Uint32(table[:4]))
	if headerSize < 24 || (headerSize+7)&^7 > len(table) {
		return 0, nil, invalid
	}
	return binary.NativeEndian.Uint64(table[8:16]), func(yield func([]byte, error) bool) {
		if headerSize == len(table) { // an empty kernel table has no footer
			return
		}
		for offset := (headerSize + 7) &^ 7; len(table)-offset >= 8; {
			size := int(binary.NativeEndian.Uint32(table[offset:]))
			aligned := (size + 7) &^ 7
			if size < 8 || aligned > len(table)-offset {
				break
			}
			if size == 24 && offset+size == len(table) { // final xinpgen
				return
			}
			record := table[offset : offset+size]
			kind := binary.NativeEndian.Uint32(record[4:8])
			if kind == darwinRecordPCB && size < 104 || kind == darwinRecordSocket && size < 76 {
				break
			}
			if !yield(record, nil) {
				return
			}
			offset += aligned
		}
		yield(nil, invalid)
	}, nil
}

const (
	darwinRecordSocket = 0x001 // XSO_SOCKET / xsocket_n
	darwinRecordPCB    = 0x010 // XSO_INPCB / xinpcb_n
)

func darwinSocketPID(table []byte, network string, src netip.Addr, srcPort uint16, dst netip.Addr, dstPort uint16) (int32, error) {
	generation, records, err := darwinSocketRecords(table)
	if err != nil {
		return 0, err
	}
	protocol := uint32(unix.IPPROTO_TCP)
	if network == "udp" {
		protocol = unix.IPPROTO_UDP
	}
	var pcb, socket []byte
	var found int32
	for record, err := range records {
		if err != nil {
			return 0, err
		}
		switch binary.NativeEndian.Uint32(record[4:8]) {
		case darwinRecordPCB:
			pcb = record
		case darwinRecordSocket:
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
			!darwinAddrMatchesOrUnspecified(entry[64:80], src) {
			continue
		}
		foreignPort := binary.BigEndian.Uint16(entry[16:18])
		if dst.IsValid() && !(network == "udp" && foreignPort == 0 && darwinBytesAreZero(entry[48:64])) &&
			(foreignPort != dstPort || !darwinAddrMatches(entry[48:64], dst)) {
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
	return found, nil
}

// darwinAddrMatches compares a socket table address with addr (Elarni: scoped addresses). XNU
// keeps the interface index of a scoped IPv6 address in its bytes 2-3: fe80::1 on lo0 is
// fe80:1::1 in the table. Such an address matches addr without those bytes, on any interface:
// routing asks with the address of a packet, which names no interface.
func darwinAddrMatches(raw []byte, addr netip.Addr) bool {
	if addr.Is4() {
		ip := addr.As4()
		return bytes.Equal(raw[12:16], ip[:])
	}
	ip := addr.As16()
	if !darwinScopeEmbedded(raw) {
		return bytes.Equal(raw, ip[:])
	}
	return bytes.Equal(raw[:2], ip[:2]) && ip[2] == 0 && ip[3] == 0 && bytes.Equal(raw[4:16], ip[4:])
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

func darwinAddrMatchesOrUnspecified(raw []byte, addr netip.Addr) bool {
	if darwinAddrMatches(raw, addr) {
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

const (
	darwinProcPIDListFDs     = 1
	darwinProcPIDFDSocketInf = 3
	darwinProxFDTypeSocket   = 2
	darwinProcFDInfoSize     = 8
	darwinSocketFDInfoSize   = 792
	darwinSockInfoIn         = 1
	darwinSockInfoTCP        = 2
	darwinTCPSIEstablished   = 4
)

var (
	darwinSandboxOnce sync.Once
	darwinSandboxed   bool
)

func darwinIsSandboxed() bool {
	darwinSandboxOnce.Do(func() {
		r0, _, _ := syscall_syscall6(libc_sandbox_check_trampoline_addr, uintptr(os.Getpid()), 0, 0, 0, 0, 0)
		darwinSandboxed = int32(r0) != 0
	})
	return darwinSandboxed
}

func darwinProcPIDListFDBytes(pid int32) ([]byte, bool) {
	needed, _, errno := syscall_syscall6(libc_proc_pidinfo_trampoline_addr, uintptr(pid), darwinProcPIDListFDs, 0, 0, 0, 0)
	if errno != 0 || int32(needed) <= 0 {
		return nil, false
	}
	size := int(int32(needed)) + 64*darwinProcFDInfoSize
	if size > 65536*darwinProcFDInfoSize {
		size = 65536 * darwinProcFDInfoSize
	}
	buf := make([]byte, size)
	n, _, errno := syscall_syscall6(libc_proc_pidinfo_trampoline_addr, uintptr(pid), darwinProcPIDListFDs, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0)
	if errno != 0 || int32(n) <= 0 {
		return nil, false
	}
	return buf[:int(int32(n))], true
}

func darwinProcPIDFDSocketInfo(pid, fd int32, buf []byte) bool {
	n, _, errno := syscall_syscall6(libc_proc_pidfdinfo_trampoline_addr, uintptr(pid), uintptr(fd), darwinProcPIDFDSocketInf, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0)
	return errno == 0 && int32(n) >= darwinSocketFDInfoSize
}

// darwinProcessSockets gives the pid and the socket_fdinfo of every socket of the processes this
// one may look into. The next socket overwrites the info.
func darwinProcessSockets(yield func(pid int32, info []byte) bool) {
	procs, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return
	}
	euid := uint32(os.Geteuid())
	var info [darwinSocketFDInfoSize]byte
	for _, proc := range procs {
		pid := proc.Proc.P_pid
		if pid <= 0 {
			continue
		}
		if euid != 0 && proc.Eproc.Ucred.Uid != euid {
			continue
		}
		fds, ok := darwinProcPIDListFDBytes(pid)
		if !ok {
			continue
		}
		for off := 0; off+darwinProcFDInfoSize <= len(fds); off += darwinProcFDInfoSize {
			if binary.NativeEndian.Uint32(fds[off+4:off+8]) != darwinProxFDTypeSocket {
				continue
			}
			fd := int32(binary.NativeEndian.Uint32(fds[off : off+4]))
			if darwinProcPIDFDSocketInfo(pid, fd, info[:]) && !yield(pid, info[:]) {
				return
			}
		}
	}
}

func darwinLibprocSocketPID(network string, src netip.Addr, srcPort uint16, dst netip.Addr, dstPort uint16) (int32, error) {
	wantProto := int32(unix.IPPROTO_TCP)
	wantKind := int32(darwinSockInfoTCP)
	if network == "udp" {
		wantProto = unix.IPPROTO_UDP
		wantKind = darwinSockInfoIn
	}
	wantFlag := byte(2) // INI_IPV6
	if src.Is4() {
		wantFlag = 1 // INI_IPV4
	}
	var found int32
	for pid, sbuf := range darwinProcessSockets {
		if int32(binary.NativeEndian.Uint32(sbuf[256:260])) != wantKind ||
			int32(binary.NativeEndian.Uint32(sbuf[180:184])) != wantProto {
			continue
		}
		fam := int32(binary.NativeEndian.Uint32(sbuf[184:188]))
		if fam != unix.AF_INET && fam != unix.AF_INET6 {
			continue
		}
		if sbuf[288]&wantFlag == 0 || binary.BigEndian.Uint16(sbuf[268:270]) != srcPort ||
			!darwinAddrMatchesOrUnspecified(sbuf[312:328], src) {
			continue
		}
		foreignPort := binary.BigEndian.Uint16(sbuf[264:266])
		if dst.IsValid() && !(network == "udp" && foreignPort == 0 && darwinBytesAreZero(sbuf[296:312])) &&
			(foreignPort != dstPort || !darwinAddrMatches(sbuf[296:312], dst)) {
			continue
		}
		if found != 0 && found != pid {
			return 0, errors.New("ambiguous process match")
		}
		found = pid
	}
	return found, nil
}

var (
	libc_proc_pidpath_trampoline_addr   uintptr
	libc_proc_pidinfo_trampoline_addr   uintptr
	libc_proc_pidfdinfo_trampoline_addr uintptr
	libc_sandbox_check_trampoline_addr  uintptr
)

//go:cgo_import_dynamic libc_proc_pidpath proc_pidpath "/usr/lib/libproc.dylib"
//go:cgo_import_dynamic libc_proc_pidinfo proc_pidinfo "/usr/lib/libproc.dylib"
//go:cgo_import_dynamic libc_proc_pidfdinfo proc_pidfdinfo "/usr/lib/libproc.dylib"
//go:cgo_import_dynamic libc_sandbox_check sandbox_check "/usr/lib/libSystem.B.dylib"

// Implemented in the runtime package (runtime/sys_darwin.go).
func syscall_syscall6(fn, a1, a2, a3, a4, a5, a6 uintptr) (r1, r2 uintptr, err syscall.Errno)

//go:linkname syscall_syscall6 syscall.syscall6
