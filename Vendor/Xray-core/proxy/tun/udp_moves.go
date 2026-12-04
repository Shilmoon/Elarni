package tun

import (
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

// Elarni: the tunnel may move to another server, with other rules and another DNS, while an app's UDP
// socket is open (app/router/rule_sets.go). The socket's flow was routed once, by its first datagram, by
// what was in use then, and every peer the socket sent to later rode it: after a move also a peer that the
// rules in use block or send elsewhere. Open connections keep their route over a move, so the peers the
// socket talks to keep the flow. The first peer it sends to after the move is one decision by what is in
// use now, as the first datagram of a new socket would be: when the rules in use send it to the outbound
// the flow went to, the flow goes on as the socket's, and takes the next peers as it ever did; otherwise
// the datagram starts the socket's new flow, which takes the new peers from then, from one port, while
// the old one keeps the peers it has until it ends.

const (
	// peerLimit bounds the peers a flow remembers it talks to; the ones over it are new ones after a move.
	peerLimit = 1024
	// formerFlows bounds the flows of one socket that keep their peers beside its newest.
	formerFlows = 3
)

// stale reports that the tunnel has moved since the flow was routed, or last found to go the way the
// rules in use send it.
func (c *udpConn) stale() bool {
	return c.route != nil && c.handler.moves != nil && c.handler.moves() != c.confirmed.Load()
}

// confirm notes that the rules in use at move send a new peer the flow's way.
func (c *udpConn) confirm(move uint64) {
	for {
		old := c.confirmed.Load()
		if move <= old || c.confirmed.CompareAndSwap(old, move) {
			return
		}
	}
}

// follow makes c the socket's flow after former, which keeps the peers it has. The flows that ended leave
// the line, and so does the oldest over formerFlows: its peers are new ones of c from then.
func (c *udpConn) follow(former *udpConn) {
	c.former.Store(former)
	kept := 0
	for flow := c; flow != nil; kept++ {
		next := flow.former.Load()
		for next != nil && next.over.Load() {
			next = next.former.Load()
		}
		if kept == formerFlows {
			next = nil
		}
		flow.former.Store(next)
		flow = next
	}
}

// openFormer is the newest of the socket's flows before c that has not ended.
func (c *udpConn) openFormer() *udpConn {
	for flow := c.former.Load(); flow != nil; flow = flow.former.Load() {
		if !flow.over.Load() {
			return flow
		}
	}
	return nil
}

// formerKeeps hands a datagram for dst to the flow before c that talks to dst, or is finding out whether
// it does; kept is false when there is none.
func (c *udpConn) formerKeeps(dst net.Destination, b *buf.Buffer) (kept, queued bool) {
	peer := udpPeer{dst.Address, dst.Port}
	for flow := c.former.Load(); flow != nil; flow = flow.former.Load() {
		if flow.over.Load() {
			continue
		}
		if dst == flow.dst {
			queued, _ = flow.enqueue(b)
			return true, queued
		}
		names := flow.names.Load()
		if names == nil {
			continue
		}
		names.Lock()
		if _, known := names.peers[peer]; known || names.alike[peer] {
			queued, _ = flow.enqueueFor(names, dst.Address, b)
			names.Unlock()
			return true, queued
		}
		if held, settling := names.waiting[peer]; settling {
			if queued = len(held) < fakeNameBacklog; queued {
				names.waiting[peer] = append(held, b)
			}
			names.Unlock()
			return true, queued
		}
		names.Unlock()
	}
	return false, false
}
