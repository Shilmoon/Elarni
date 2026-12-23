package xudp

import (
	"slices"
	"sync/atomic"

	"github.com/xtls/xray-core/common/net"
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
	had    func(peer net.Destination) bool
}

// EarlierFlows are the ended flows whose number another flow has taken. A server that kept their socket gives it to
// that flow, which then gets what their peers still send. They do not change and need no lock of the FlowNumbers.
type EarlierFlows []endedFlow

// Had reports whether one of the flows had peer.
func (e EarlierFlows) Had(peer net.Destination) bool {
	return slices.ContainsFunc(e, func(flow endedFlow) bool { return flow.had(peer) })
}

// Named returns the peer that sent an answer a server gives by a name and port, where the source sent to it: only the
// first peer of a flow goes to the server by its name. isNamed tells whether an address stands for the name.
func (e EarlierFlows) Named(port net.Port, isNamed func(net.Address) bool) (net.Destination, bool) {
	for _, flow := range slices.Backward(e) {
		if peer := net.UDPDestination(flow.first.Address, port); isNamed(peer.Address) && e.Had(peer) {
			return peer, true
		}
	}
	return net.Destination{}, false
}

var lastFlowNumber atomic.Uint64

// NewFlowNumber returns a number that no other flow has or had. Sources do not share numbers, as the system gives
// the address of a closed socket to another.
func NewFlowNumber() uint64 { return lastFlowNumber.Add(1) }

// Take returns the number of a new flow to peer, and the flows that had it.
func (n *FlowNumbers) Take(peer net.Destination) (uint64, EarlierFlows) {
	number, known := uint64(0), !n.split
	for _, flow := range slices.Backward(n.ended) { // a peer knows the port of the last flow it was in
		if flow.had(peer) {
			number, known = flow.number, true
			break
		}
	}
	if !known || slices.Contains(n.live, number) {
		n.split = true
		number = NewFlowNumber()
	}
	n.live = append(n.live, number)
	var earlier EarlierFlows
	for _, flow := range n.ended {
		if flow.number == number {
			earlier = append(earlier, flow)
		}
	}
	return number, earlier
}

// End notes that a flow is over, and nothing more leaves by it: another may take its number, for one of its peers
// to come back. first is its first peer, and had tells all of them for as long as the flow is remembered.
func (n *FlowNumbers) End(number uint64, first net.Destination, had func(peer net.Destination) bool) {
	if at := slices.Index(n.live, number); at >= 0 {
		n.live = slices.Delete(n.live, at, at+1)
	}
	if len(n.ended) >= maxEndedFlows {
		n.ended = slices.Delete(n.ended, 0, 1)
	}
	n.ended = append(n.ended, endedFlow{number, first, had})
}
