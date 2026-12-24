package xudp

import (
	"slices"
	"sync/atomic"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

// FlowNumbers numbers the flows of one source (Elarni), for session.ContextWithUDPFlow: an app socket has a flow
// for each way the rules send its datagrams. A proxy server keeps the outbound socket of a UDP flow for a while
// after the flow is gone and gives it to the flow that comes with the same id (GetGlobalID); the flow's peers then
// find the source at the port they know. Of two flows that live with one id the server ends the first.
//
// No two flows that live have the same number, and a flow that starts takes the number of an ended one only
// where the source's peers tell which: a new number costs the flow no more than its port, one that belongs to
// another flow would cost that one its answers. The zero value is ready, and a lock of its owner guards it.
type FlowNumbers struct {
	// live are the numbers of the flows that have not ended.
	live []uint64
	// ended are the source's last flows that are over, the newest last: at most maxEndedFlows of them. A flow stays
	// here when another takes its number, for its other peers.
	ended []endedFlow
	// split says that the source has had a flow with another number than 0. Before that every peer was in a flow
	// with the number 0: the id is then made of the source's address alone.
	split bool
}

// maxEndedFlows is how many flows the owners let one source have at a time.
const maxEndedFlows = 8

type endedFlow struct {
	number uint64
	first  net.Destination
	target *net.Destination // what the server calls first; nil when the flow's id went to none
	peer   func(net.Destination) (net.Destination, bool)
}

// Flow is a flow of a source, with the number it has.
type Flow struct {
	session.UDPFlow
	// earlier are the ended flows that had the number and whose id went to a server. They do not change and need no
	// lock of the FlowNumbers.
	earlier []endedFlow
}

// Sender returns the peer of an ended flow that a server's answer is from, as the source knows it: a server that kept
// the socket of such a flow gives it to this one, which then gets what those peers still send. No other server does.
func (f *Flow) Sender(answer net.Destination) (net.Destination, bool) {
	if f == nil {
		return answer, false
	}
	target := f.Target.Load()
	if target == nil || answer.Address == target.Address { // no server has the id, or it is this flow's own first peer
		return answer, false
	}
	for _, ended := range slices.Backward(f.earlier) {
		if peer, had := ended.peer(answer); had {
			return peer, true
		}
		if answer.Address == ended.target.Address {
			if peer, had := ended.peer(net.UDPDestination(ended.first.Address, answer.Port)); had {
				return peer, true
			}
		}
	}
	return answer, false
}

var lastFlowNumber atomic.Uint64

// NewFlow returns a flow with a number that no other has or had. Sources do not share numbers, as the system gives
// the address of a closed socket to another.
func NewFlow() *Flow {
	return &Flow{UDPFlow: session.UDPFlow{Number: lastFlowNumber.Add(1)}}
}

// Take returns a new flow to peer.
func (n *FlowNumbers) Take(peer net.Destination) *Flow {
	number, known := uint64(0), !n.split
	for _, flow := range slices.Backward(n.ended) { // a peer knows the port of the last flow it was in
		if sent, had := flow.peer(peer); had && sent == peer { // a name that has this address is another peer
			number, known = flow.number, true
			break
		}
	}
	taken := &Flow{UDPFlow: session.UDPFlow{Number: number}}
	if !known || slices.Contains(n.live, number) {
		n.split = true
		taken = NewFlow()
	}
	n.live = append(n.live, taken.Number)
	for _, flow := range n.ended {
		if flow.number == taken.Number && flow.target != nil {
			taken.earlier = append(taken.earlier, flow)
		}
	}
	return taken
}

// End notes that a flow is over, and nothing more leaves by it: another may take its number, for one of its peers
// to come back. first is its first peer. peer returns one of its peers as the source knows it, also by the address
// that this core looked up for its name, and whether the flow had it, for as long as the flow is remembered.
func (n *FlowNumbers) End(flow *Flow, first net.Destination, peer func(net.Destination) (net.Destination, bool)) {
	if at := slices.Index(n.live, flow.Number); at >= 0 {
		n.live = slices.Delete(n.live, at, at+1)
	}
	if len(n.ended) >= maxEndedFlows {
		n.ended = slices.Delete(n.ended, 0, 1)
	}
	n.ended = append(n.ended, endedFlow{flow.Number, first, flow.Target.Load(), peer})
}
