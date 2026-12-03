package internet

import (
	"time"

	"golang.org/x/sys/unix"
)

// TCP_RXT_CONNDROPTIME drops a connection that retransmitted that many seconds (window probes are not
// retransmissions: a live peer that keeps its window shut stays); keepalives end after TCP_KEEPCNT probes.
const (
	tcpKeepIdle        = unix.TCP_KEEPALIVE
	tcpRetransmitLimit = unix.TCP_RXT_CONNDROPTIME
	deadPeerMonitored  = false
)

func retransmitLimitValue() int { return int(deadPeerTimeout.Seconds()) }

func peerState(uintptr) (retransmits, probes uint8, sinceAck time.Duration, ok bool) { return }
