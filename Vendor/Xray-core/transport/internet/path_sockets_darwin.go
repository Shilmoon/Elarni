package internet

import (
	"time"

	"golang.org/x/sys/unix"
)

// TCP_RXT_CONNDROPTIME drops a connection that retransmitted that many seconds (window probes are not
// retransmissions: a live peer that keeps its window shut stays); keepalives end after TCP_KEEPCNT probes.
// A socket on the same source is left alone (Apple systems are not part of the same-source check).
const (
	tcpKeepIdle        = unix.TCP_KEEPALIVE
	tcpRetransmitLimit = unix.TCP_RXT_CONNDROPTIME
	deadPeerMonitored  = false
	sameSourceChecked  = false
	downAddressSends   = false // an address whose interface is down ends its sockets at once
)

func retransmitLimitValue() int { return int(deadPeerTimeout.Seconds()) }

// peerWatch: the system's own limits end the socket.
type peerWatch struct{}

func newPeerWatch(uintptr, checkKind) peerWatch { return peerWatch{} }

func (*peerWatch) renew(uintptr, time.Time) bool { return false }

func (*peerWatch) silent(uintptr, time.Duration, time.Time) bool { return false }

func (*peerWatch) lossContinues() bool { return false }
