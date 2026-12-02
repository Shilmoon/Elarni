package internet

import (
	"time"

	"golang.org/x/sys/unix"
)

// TCP_USER_TIMEOUT would bound the retransmissions, but since Linux 5.11 it also ends a live peer that
// keeps its window shut longer (a server that stops reading): the check reads TCP_INFO instead and leaves
// the socket's limit as it is.
const (
	tcpKeepIdle        = unix.TCP_KEEPIDLE
	tcpRetransmitLimit = unix.TCP_USER_TIMEOUT
	deadPeerMonitored  = true
)

// peerState reads the socket's TCP state for silentPeer.
func peerState(fd uintptr) (retransmits, probes uint8, sinceAck time.Duration, ok bool) {
	info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
	if err != nil {
		return 0, 0, 0, false
	}
	return info.Retransmits, info.Probes, time.Duration(info.Last_ack_recv) * time.Millisecond, true
}

func retransmitLimitValue() int { return 0 } // not set, see deadPeerMonitored
