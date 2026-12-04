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
	// Elarni: a socket on the same source gets checkSameSource, which TCP_INFO and keepalives decide.
	sameSourceChecked = true
	// Elarni: Linux and Android send from an address whose interface is down (the weak host model): the
	// packets leave by whatever route reaches the server and its replies are taken. Such a source is not gone.
	downAddressSends = true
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

// peerWatch reads the TCP state for a check: silentPeer for checkMoved, freshEvidence for checkSameSource.
type peerWatch struct {
	kind  checkKind
	fresh freshEvidence
}

func newPeerWatch(fd uintptr, kind checkKind) peerWatch {
	retransmits, probes, _, _ := peerState(fd)
	return peerWatch{kind: kind, fresh: newFreshEvidence(retransmits, probes, time.Now())}
}

// lossContinues reports a sender's loss episode under checkSameSource that the check must see to its end.
func (w *peerWatch) lossContinues() bool { return w.kind == checkSameSource && w.fresh.lossContinues() }

func (w *peerWatch) renew(fd uintptr, now time.Time) bool {
	retransmits, probes, sinceAck, ok := peerState(fd)
	if !ok {
		return false
	}
	if w.kind == checkMoved {
		return retransmits == 0 && probes == 0
	}
	return w.fresh.renew(retransmits, probes, sinceAck, now)
}

func (w *peerWatch) silent(fd uintptr, timeout time.Duration, now time.Time) bool {
	retransmits, probes, sinceAck, ok := peerState(fd)
	if !ok {
		return false
	}
	if w.kind == checkMoved {
		return silentPeer(retransmits, probes, sinceAck, timeout)
	}
	return w.fresh.silent(retransmits, probes, sinceAck, timeout, now)
}
