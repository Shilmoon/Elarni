//go:build linux || darwin

package internet

import (
	goerrors "errors"
	"syscall"

	"golang.org/x/sys/unix"
)

// deadPeerSettings are a socket's own keepalive and retransmission limit, put back after the check.
type deadPeerSettings struct {
	keepAlive, idle, interval, count, limit int
}

func isAddressNotAvailable(err error) bool { return goerrors.Is(err, syscall.EADDRNOTAVAIL) }

// isNoRoute reports a probe that found no path to the server.
func isNoRoute(err error) bool {
	for _, no := range []syscall.Errno{syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.ENETDOWN, syscall.EADDRNOTAVAIL} {
		if goerrors.Is(err, no) {
			return true
		}
	}
	return false
}

// armDeadPeer saves the socket's settings and sets those of the check.
func armDeadPeer(fd uintptr) (deadPeerSettings, error) {
	var saved deadPeerSettings
	for _, option := range deadPeerOptions(&saved) {
		value, err := unix.GetsockoptInt(int(fd), option.level, option.name)
		if err != nil {
			return saved, err
		}
		*option.saved = value
	}
	for _, option := range deadPeerOptions(&saved) {
		if err := unix.SetsockoptInt(int(fd), option.level, option.name, option.check); err != nil {
			saved.restore(fd)
			return saved, err
		}
	}
	return saved, nil
}

func (saved deadPeerSettings) restore(fd uintptr) {
	for _, option := range deadPeerOptions(&saved) {
		unix.SetsockoptInt(int(fd), option.level, option.name, *option.saved)
	}
}

type deadPeerOption struct {
	level, name, check int
	saved              *int
}

func deadPeerOptions(saved *deadPeerSettings) []deadPeerOption {
	options := []deadPeerOption{
		{unix.SOL_SOCKET, unix.SO_KEEPALIVE, 1, &saved.keepAlive},
		{unix.IPPROTO_TCP, tcpKeepIdle, int(deadPeerIdle.Seconds()), &saved.idle},
		{unix.IPPROTO_TCP, unix.TCP_KEEPINTVL, int(deadPeerIdle.Seconds()), &saved.interval},
		{unix.IPPROTO_TCP, unix.TCP_KEEPCNT, deadPeerCount, &saved.count},
	}
	if !deadPeerMonitored {
		options = append(options, deadPeerOption{unix.IPPROTO_TCP, tcpRetransmitLimit, retransmitLimitValue(), &saved.limit})
	}
	return options
}
