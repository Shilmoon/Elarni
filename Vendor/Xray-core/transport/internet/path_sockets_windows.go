package internet

import (
	goerrors "errors"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// deadPeerSettings are a socket's own keepalive and retransmission limit, put back after the check.
// TCP_KEEPIDLE, TCP_KEEPINTVL and TCP_KEEPCNT need Windows 10 1709: before it only TCP_MAXRT is used, and a
// socket that only receives keeps its keepalive (SIO_KEEPALIVE_VALS sets but cannot read it back).
type deadPeerSettings struct {
	keepAlive, idle, interval, count, limit int32
	keepAliveRead                           bool
}

func isAddressNotAvailable(err error) bool { return goerrors.Is(err, windows.WSAEADDRNOTAVAIL) }

// isNoRoute reports a probe that found no path to the server.
func isNoRoute(err error) bool {
	for _, no := range []error{windows.WSAENETUNREACH, windows.WSAEHOSTUNREACH, windows.WSAENETDOWN, windows.WSAEADDRNOTAVAIL} {
		if goerrors.Is(err, no) {
			return true
		}
	}
	return false
}

const deadPeerMonitored = false

func peerState(uintptr) (retransmits, probes uint8, sinceAck time.Duration, ok bool) { return }

type deadPeerOption struct {
	level, name, check int32
	saved              *int32
}

func (saved *deadPeerSettings) keepAliveOptions() []deadPeerOption {
	return []deadPeerOption{
		{windows.SOL_SOCKET, windows.SO_KEEPALIVE, 1, &saved.keepAlive},
		{windows.IPPROTO_TCP, windows.TCP_KEEPIDLE, int32(deadPeerIdle.Seconds()), &saved.idle},
		{windows.IPPROTO_TCP, windows.TCP_KEEPINTVL, int32(deadPeerIdle.Seconds()), &saved.interval},
		{windows.IPPROTO_TCP, windows.TCP_KEEPCNT, deadPeerCount, &saved.count},
	}
}

// TCP_MAXRT ends a connection that retransmitted that many seconds (0 = the system's default).
func (saved *deadPeerSettings) limitOption() deadPeerOption {
	return deadPeerOption{windows.IPPROTO_TCP, windows.TCP_MAXRT, int32(deadPeerTimeout.Seconds()), &saved.limit}
}

func getsockopt(fd uintptr, option deadPeerOption) (int32, error) {
	var value int32
	size := int32(unsafe.Sizeof(value))
	err := windows.Getsockopt(windows.Handle(fd), option.level, option.name, (*byte)(unsafe.Pointer(&value)), &size)
	return value, err
}

func setsockopt(fd uintptr, option deadPeerOption, value int32) error {
	return windows.Setsockopt(windows.Handle(fd), option.level, option.name, (*byte)(unsafe.Pointer(&value)), int32(unsafe.Sizeof(value)))
}

// armDeadPeer saves the socket's settings and sets those of the check.
func armDeadPeer(fd uintptr) (deadPeerSettings, error) {
	var saved deadPeerSettings
	limit := saved.limitOption()
	value, err := getsockopt(fd, limit)
	if err != nil {
		return saved, err
	}
	*limit.saved = value
	saved.keepAliveRead = true
	for _, option := range saved.keepAliveOptions() {
		value, err := getsockopt(fd, option)
		if err != nil {
			saved.keepAliveRead = false
			break
		}
		*option.saved = value
	}
	if err := setsockopt(fd, limit, limit.check); err != nil {
		return saved, err
	}
	if saved.keepAliveRead {
		for _, option := range saved.keepAliveOptions() {
			if err := setsockopt(fd, option, option.check); err != nil {
				saved.restore(fd)
				return saved, err
			}
		}
	}
	return saved, nil
}

func (saved deadPeerSettings) restore(fd uintptr) {
	limit := saved.limitOption()
	setsockopt(fd, limit, *limit.saved)
	if saved.keepAliveRead {
		for _, option := range saved.keepAliveOptions() {
			setsockopt(fd, option, *option.saved)
		}
	}
}
