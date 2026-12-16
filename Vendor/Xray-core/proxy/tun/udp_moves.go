package tun

import (
	"context"
	"slices"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	routing_session "github.com/xtls/xray-core/features/routing/session"
)

// Elarni: the tunnel may route different UDP peers of one app socket to different outbounds or
// policy groups, and policy groups or Recovery may switch while the socket is open
// (app/router/rule_sets.go). Established peers keep the live flow they were routed onto without
// transport migration. Every new peer is evaluated once under the current F5 routeGeneration
// snapshot: peers whose logical owner and selected outbound match an existing live flow of the
// socket share that flow (preserving full-cone NAT and one public port per compatible decision),
// while incompatible peers start a separate route-tracked flow in the socket's bounded flow chain.

const (
	// peerLimit bounds the peers a flow remembers it talks to; the ones over it are new ones after a move.
	peerLimit = 1024
	// formerFlows bounds the flows of one socket that keep their peers beside its newest when
	// legacy move-only mode (!checkPeers) is used.
	formerFlows = 3
	// maxSocketFlows bounds the total concurrent non-DNS flows one socket keeps across distinct
	// routing decisions and policy generations in per-peer mode (checkPeers).
	maxSocketFlows = 8
	// maxPendingPerSocket bounds distinct peers concurrently settling on one socket so peer
	// scanning cannot grow pending maps or goroutines without bound.
	maxPendingPerSocket = fakeNameLimit
)

type pendingPeer struct {
	held []*buf.Buffer
}

func (u *udpConnectionHandler) currentGen() uint64 {
	if u.moves != nil {
		return u.moves()
	}
	return 0
}

// compatibleAddressFamily reports whether a peer can share an outbound UDP socket dialed for flowDst.
// Dual-stack sockets (e.g. SOCKS5 associations) keep IPv4 and IPv6 peers on separate flows so a
// udp4 socket never attempts to write an IPv6 datagram or vice versa.
func compatibleAddressFamily(flowDst, peerDst net.Destination) bool {
	if flowDst.Address.Family().IsIP() && peerDst.Address.Family().IsIP() {
		return flowDst.Address.Family() == peerDst.Address.Family()
	}
	return true
}

// handlePeerPacket routes one non-DNS UDP datagram in per-peer mode (checkPeers && alike != nil):
// established peers stay on their existing live flow without re-evaluation, while new peers are
// evaluated under the current F5 routeGeneration snapshot and either join a compatible live flow
// or start a new bounded flow on the socket.
func (u *udpConnectionHandler) handlePeerPacket(key, own udpFlowKey, src, dst net.Destination, data *buf.Buffer) {
	isFake := u.real != nil && u.fake != nil && u.fake(dst.Address)

	// Fast path: established peer on an existing live flow of this socket.
	u.RLock()
	if u.closed {
		u.RUnlock()
		data.Release()
		return
	}
	if head := u.udpConns[key]; head != nil {
		if handled, queued, retired := head.takeEstablishedChain(dst, isFake, data); handled && !retired {
			if !queued {
				errors.LogDebug(context.Background(), "drop udp with size ", data.Len(), " to ", dst.NetAddr(), " > queue full")
				data.Release()
			}
			u.RUnlock()
			return
		}
	}
	u.RUnlock()

	// Slow path: first datagram of socket, already-settling peer, or new peer requiring evaluation.
	u.Lock()
	defer u.Unlock()
	if u.closed {
		data.Release()
		return
	}
	head := u.udpConns[key]
	if head != nil {
		if handled, queued, retired := head.takeEstablishedChain(dst, isFake, data); handled {
			if retired {
				u.pruneFlowChainLocked(key)
				head = u.udpConns[key]
			} else {
				if !queued {
					errors.LogDebug(context.Background(), "drop udp with size ", data.Len(), " to ", dst.NetAddr(), " > queue full 2")
					data.Release()
				}
				return
			}
		}
	}
	if entry := u.pending[own]; entry != nil {
		if len(entry.held) >= fakeNameBacklog {
			errors.LogDebug(context.Background(), "drop udp with size ", data.Len(), " to ", dst.NetAddr(), " > pending backlog full")
			data.Release()
			return
		}
		entry.held = append(entry.held, data)
		return
	}
	if head == nil {
		u.startSocketFlowLocked(key, src, dst, u.currentGen(), []*buf.Buffer{data})
		return
	}
	if u.socketPending[src] >= maxPendingPerSocket {
		errors.LogDebug(context.Background(), "drop udp with size ", data.Len(), " to ", dst.NetAddr(), " > pending peer limit")
		data.Release()
		return
	}
	if u.pending == nil {
		u.pending = make(map[udpFlowKey]*pendingPeer)
	}
	if u.socketPending == nil {
		u.socketPending = make(map[net.Destination]int)
	}
	entry := &pendingPeer{held: []*buf.Buffer{data}}
	u.pending[own] = entry
	u.socketPending[src]++
	go u.settlePeer(key, own, src, dst, isFake, entry)
}

// takeEstablishedChain delivers b to whichever live flow in c's socket chain already owns dst,
// preserving established peer stickiness across policy switches and Recovery moves.
func (c *udpConn) takeEstablishedChain(dst net.Destination, isFake bool, b *buf.Buffer) (handled, queued, retired bool) {
	peer := udpPeer{dst.Address, dst.Port}
	for flow := c; flow != nil; flow = flow.former.Load() {
		if flow.over.Load() {
			continue
		}
		if dst == flow.dst {
			queued, retired = flow.enqueue(b)
			return true, queued, retired
		}
		names := flow.names.Load()
		if names == nil {
			continue
		}
		names.Lock()
		if isFake {
			if alike, settled := names.alike[peer]; settled && alike {
				queued, retired = flow.enqueueFor(names, dst.Address, b)
				names.Unlock()
				return true, queued, retired
			}
			names.Unlock()
			continue
		}
		if _, known := names.peers[peer]; known {
			flow.noteLiteralLocked(names, dst)
			queued, retired = flow.enqueue(b)
			names.Unlock()
			return true, queued, retired
		}
		names.Unlock()
	}
	return false, false, false
}

func (c *udpConn) fakeNamesFull() bool {
	names := c.names.Load()
	if names == nil {
		return false
	}
	names.Lock()
	full := len(names.alike) >= fakeNameLimit
	names.Unlock()
	return full
}

// settlePeer evaluates a new peer against the socket's live flows under one coherent F5
// routeGeneration snapshot: if a live flow has a compatible logical owner and selected outbound,
// the peer joins it (resolving FakeDNS first if needed); otherwise it starts a new bounded flow
// on the socket.
func (u *udpConnectionHandler) settlePeer(key, own udpFlowKey, src, dst net.Destination, isFake bool, entry *pendingPeer) {
	peer := udpPeer{dst.Address, dst.Port}
	ctx, gen := context.Background(), uint64(0)
	if u.inUse != nil {
		ctx, gen = u.inUse()
	}
	var checked []*udpConn
	const maxChecks = maxSocketFlows * 2

	for len(checked) < maxChecks {
		u.RLock()
		if u.closed {
			u.RUnlock()
			return
		}
		var candidates []*udpConn
		for flow := u.udpConns[key]; flow != nil; flow = flow.former.Load() {
			if flow.over.Load() || flow.route == nil || slices.Contains(checked, flow) {
				continue
			}
			if !compatibleAddressFamily(flow.dst, dst) {
				checked = append(checked, flow)
				continue
			}
			candidates = append(candidates, flow)
		}
		u.RUnlock()

		var matched *udpConn
		for _, flow := range candidates {
			checked = append(checked, flow)
			if flow.over.Load() {
				continue
			}
			if u.alike(ctx, flow.route, dst) {
				if isFake && flow.fakeNamesFull() {
					continue
				}
				matched = flow
				break
			}
		}

		if matched != nil {
			var real net.Address
			var err error
			if isFake && dst.Address != matched.dst.Address {
				names := matched.loadNames()
				names.Lock()
				real = names.real[dst.Address]
				names.Unlock()
				if real == nil {
					real, err = u.real(ctx, dst.Address)
				}
			}

			u.Lock()
			if u.closed || u.pending[own] != entry {
				u.Unlock()
				return
			}
			if err != nil {
				held := u.takePendingLocked(own, src, entry)
				u.Unlock()
				errors.LogInfoInner(context.Background(), err, "drop ", len(held), " udp to ", dst.NetAddr(), " from ", src.NetAddr())
				buf.ReleaseMulti(held)
				return
			}
			if matched.over.Load() {
				u.Unlock()
				continue
			}
			names := matched.loadNames()
			names.Lock()
			if isFake && len(names.alike) >= fakeNameLimit {
				names.Unlock()
				u.Unlock()
				continue
			}
			held := u.takePendingLocked(own, src, entry)
			if isFake {
				names.alike[peer] = true
				if real != nil {
					names.real[dst.Address] = real
				}
				for _, b := range held {
					if queued, _ := matched.enqueueFor(names, dst.Address, b); !queued {
						b.Release()
					}
				}
			} else {
				if len(names.peers) < peerLimit {
					names.peers[peer] = struct{}{}
				}
				matched.noteLiteralLocked(names, dst)
				for _, b := range held {
					if queued, _ := matched.enqueue(b); !queued {
						b.Release()
					}
				}
			}
			names.Unlock()
			u.Unlock()
			return
		}

		u.Lock()
		if u.closed || u.pending[own] != entry {
			u.Unlock()
			return
		}
		hasUnchecked := false
		for flow := u.udpConns[key]; flow != nil; flow = flow.former.Load() {
			if !flow.over.Load() && flow.route != nil && !slices.Contains(checked, flow) && compatibleAddressFamily(flow.dst, dst) {
				hasUnchecked = true
				break
			}
		}
		if hasUnchecked && len(checked) < maxChecks {
			u.Unlock()
			continue
		}
		held := u.takePendingLocked(own, src, entry)
		u.startSocketFlowLocked(key, src, dst, gen, held)
		u.Unlock()
		return
	}

	u.Lock()
	if u.closed || u.pending[own] != entry {
		u.Unlock()
		return
	}
	held := u.takePendingLocked(own, src, entry)
	u.startSocketFlowLocked(key, src, dst, gen, held)
	u.Unlock()
}

func (u *udpConnectionHandler) takePendingLocked(own udpFlowKey, src net.Destination, entry *pendingPeer) []*buf.Buffer {
	delete(u.pending, own)
	if n := u.socketPending[src]; n <= 1 {
		delete(u.socketPending, src)
	} else {
		u.socketPending[src] = n - 1
	}
	held := entry.held
	entry.held = nil
	return held
}

// startSocketFlowLocked creates and launches a new route-tracked flow on socket key's chain,
// bounding concurrent flows per socket to maxSocketFlows via least-recently-active eviction.
func (u *udpConnectionHandler) startSocketFlowLocked(key udpFlowKey, src, dst net.Destination, gen uint64, held []*buf.Buffer) {
	if len(held) == 0 {
		return
	}
	conn := &udpConn{
		handler: u,
		queue:   newPacketQueue(udpQueueLimit),
		key:     key,
		src:     src,
		dst:     dst,
	}
	conn.touch()
	if u.alike != nil && !key.dst.IsValid() {
		conn.route = routing_session.NewFlowRoute()
	}
	conn.confirmed.Store(gen)
	if prev := u.udpConns[key]; prev != nil {
		conn.followBounded(prev, maxSocketFlows)
	}
	u.udpConns[key] = conn
	queuedAny := false
	for _, b := range held {
		if queued, _ := conn.enqueue(b); queued {
			queuedAny = true
		} else {
			errors.LogDebug(context.Background(), "drop udp with size ", b.Len(), " to ", dst.NetAddr(), " > queue full")
			b.Release()
		}
	}
	if !queuedAny {
		conn.over.Store(true)
		conn.queue.close()
		if conn.route != nil {
			conn.route.End()
		}
		u.pruneFlowChainLocked(key)
		return
	}
	go u.handleConnection(conn, dst)
}

// followBounded links c ahead of prev, pruning closed flows and evicting least-recently-active
// flows if the socket would exceed limit concurrent flows. Caller holds u.Lock().
func (c *udpConn) followBounded(prev *udpConn, limit int) {
	var live []*udpConn
	for flow := prev; flow != nil; flow = flow.former.Load() {
		if !flow.over.Load() {
			live = append(live, flow)
		}
	}
	for len(live) >= limit {
		victimIdx := len(live) - 1
		victimLast := live[victimIdx].last.Load()
		for i := len(live) - 2; i >= 0; i-- {
			if last := live[i].last.Load(); last < victimLast {
				victimLast = last
				victimIdx = i
			}
		}
		victim := live[victimIdx]
		live = append(live[:victimIdx], live[victimIdx+1:]...)
		victim.over.Store(true)
		victim.former.Store(nil)
		victim.queue.close()
		if victim.route != nil {
			victim.route.End()
		}
	}
	cur := c
	for _, flow := range live {
		cur.former.Store(flow)
		cur = flow
	}
	cur.former.Store(nil)
}

// pruneFlowChainLocked unlinks closed flows from key's chain and deletes key when none remain.
// Caller holds u.Lock().
func (u *udpConnectionHandler) pruneFlowChainLocked(key udpFlowKey) {
	head, ok := u.udpConns[key]
	if !ok {
		return
	}
	var first, last *udpConn
	for flow := head; flow != nil; {
		next := flow.former.Load()
		if flow.over.Load() {
			flow.former.Store(nil)
			flow = next
			continue
		}
		if first == nil {
			first = flow
		} else {
			last.former.Store(flow)
		}
		last = flow
		flow = next
	}
	if last != nil {
		last.former.Store(nil)
	}
	if first == nil || u.closed {
		delete(u.udpConns, key)
		return
	}
	u.udpConns[key] = first
}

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
			for evict := next; evict != nil; {
				after := evict.former.Load()
				evict.over.Store(true)
				evict.former.Store(nil)
				evict.queue.close()
				if evict.route != nil {
					evict.route.End()
				}
				evict = after
			}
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
