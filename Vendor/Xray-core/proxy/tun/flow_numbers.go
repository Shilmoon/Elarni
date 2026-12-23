package tun

import (
	"slices"
	"sync/atomic"

	"github.com/xtls/xray-core/common/net"
)

// flowNumbers numbers the flows of one app socket (Elarni). A proxy server keeps the outbound socket of a UDP
// flow for about a minute under an id that the client makes of the app socket's address (common/xudp), so that a
// flow which lost its connection finds its port again. It ends the flow that has an id when another comes with
// the same one. A socket can have several flows here (udp_moves.go), so the id of each is made of its number too.
//
// No two flows that live have the same number, and a flow that starts takes the number of an ended one only
// where the socket's peers tell which: a new number costs the flow no more than its port, one that belongs to
// another flow would cost that one its answers. The handler's lock guards it.
type flowNumbers struct {
	// ended are the socket's flows that are over, the last one last, whose numbers no flow has taken since:
	// at most maxSocketFlows of them, and for as long as the socket is open.
	ended []endedFlow
	// begun says that the socket has had its first flow, whose number is 0: the id is then made of the socket's
	// address alone. split says that it has had one with another number.
	begun, split bool
}

type endedFlow struct {
	number uint64
	first  net.Destination
	names  *fakeNames // its other peers
}

// lastFlowNumber is the last number given to a flow that is not the first of its socket. Sockets do not share
// numbers, as the system gives the address of a closed socket to another.
var lastFlowNumber atomic.Uint64

// take returns the number of a new flow to dst.
func (n *flowNumbers) take(dst net.Destination, isNamed bool) uint64 {
	if !n.begun {
		n.begun = true
		return 0
	}
	at := -1
	for i, flow := range slices.Backward(n.ended) { // a peer knows the port of the last flow it was in
		if hasPeer(flow.first, flow.names, dst, isNamed) {
			at = i
			break
		}
	}
	if at < 0 && !n.split && len(n.ended) == 1 {
		at = 0 // the only flow the socket has had, which every peer has joined so far
	}
	if at < 0 {
		n.split = true
		return lastFlowNumber.Add(1)
	}
	number := n.ended[at].number
	n.ended = slices.Delete(n.ended, at, at+1)
	return number
}

// end keeps the number of a flow that its outbound has let go of, for one of its peers to come back.
func (n *flowNumbers) end(flow *udpConn) {
	if len(n.ended) >= maxSocketFlows {
		n.ended = slices.Delete(n.ended, 0, 1)
	}
	n.ended = append(n.ended, endedFlow{flow.number, flow.dst, flow.names.Load()})
}

// hasPeer reports whether a flow whose first peer is first and whose others are in names talks to dst.
func hasPeer(first net.Destination, names *fakeNames, dst net.Destination, isNamed bool) bool {
	if dst == first {
		return true
	}
	if names == nil {
		return false
	}
	names.Lock()
	defer names.Unlock()
	peer := udpPeer{dst.Address, dst.Port}
	if isNamed {
		return names.alike[peer]
	}
	_, known := names.peers[peer]
	return known
}
