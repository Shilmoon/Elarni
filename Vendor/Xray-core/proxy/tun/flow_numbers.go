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
	// live are the numbers of the flows whose outbound has not let go of them.
	live []uint64
	// ended are the socket's last flows that are over, the newest last: at most maxSocketFlows of them, and for as
	// long as the socket is open. A flow stays here when another takes its number, for its other peers.
	ended []endedFlow
	// split says that the socket has had a flow with another number than 0. Before that every peer was in a flow
	// with the number 0: the id is then made of the socket's address alone.
	split bool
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
	number, known := uint64(0), !n.split
	for _, flow := range slices.Backward(n.ended) { // a peer knows the port of the last flow it was in
		if hasPeer(flow.first, flow.names, dst, isNamed) {
			number, known = flow.number, true
			break
		}
	}
	if !known || slices.Contains(n.live, number) {
		n.split = true
		number = lastFlowNumber.Add(1)
	}
	n.live = append(n.live, number)
	return number
}

// end notes that the outbound of a flow has let go of it: another may take its number, for one of its peers to
// come back.
func (n *flowNumbers) end(flow *udpConn) {
	if at := slices.Index(n.live, flow.number); at >= 0 {
		n.live = slices.Delete(n.live, at, at+1)
	}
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
