package tun

import (
	"context"
	goerrors "errors"
	"slices"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/quic"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	routing_session "github.com/xtls/xray-core/features/routing/session"
)

// flowLookupContext enriches base (pinned snapshot) with the flow's logical ownership and selected
// outbound tag so secondary FakeDNS/domain lookups run inside the flow's effective F5 DNS context.
func flowLookupContext(base context.Context, flow *udpConn) context.Context {
	if flow == nil || flow.route == nil {
		return base
	}
	ownership, ok := flow.route.Ownership()
	if !ok {
		return base
	}
	ctx := routing.ContextWithFlowOwner(base, ownership.OwnerKey())
	if ownership.SelectedTag != "" {
		ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Tag: ownership.SelectedTag}})
	}
	return ctx
}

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
	// helloWait bounds how long a new peer waits for the rest of its ClientHello: as long as the
	// dispatcher's sniffer does for the first datagrams of a flow.
	helloWait = 200 * time.Millisecond
)

type pendingPeer struct {
	held []*buf.Buffer
	// more tells of another held datagram; nil for a peer whose first one begins no QUIC connection.
	more chan struct{}
	// established says that the socket's flows have this peer and only their owner is asked for (udp_owner.go).
	established bool
	// sender is the app the datagrams are from, as asked for at the uptime asked; only the goroutine
	// that settles the peer uses both (udp_owner.go).
	sender *net.SocketOwner
	asked  int64
}

// full reports whether no more datagrams wait for the peer.
func (p *pendingPeer) full() bool {
	if p.established {
		return len(p.held) >= udpQueueLimit
	}
	return len(p.held) >= fakeNameBacklog
}

func (u *udpConnectionHandler) currentGen() uint64 {
	if u.moves != nil {
		return u.moves()
	}
	return 0
}

// familiesCompatible reports whether two known IP address families can share a single outbound UDP
// socket. Used as a pre-filter before settlement; post-settlement admission enforces familyAllowsMerge.
func familiesCompatible(a, b net.AddressFamily) bool {
	if a.IsIP() && b.IsIP() {
		return a == b
	}
	return true
}

// familyAllowsMerge enforces authoritative address-family separation: a named flow whose
// authoritative outbound IP family is still unknown conservatively refuses family-sensitive
// secondary peers (any IPv4/IPv6 literal or resolved named peer) so they split cleanly instead
// of risking a mismatch with late FlowRoute.Resolve publication.
func familyAllowsMerge(flowFamily, peerFamily net.AddressFamily, sameFirstAddr bool) bool {
	if sameFirstAddr {
		return true
	}
	if !flowFamily.IsIP() {
		return !peerFamily.IsIP()
	}
	if peerFamily.IsIP() {
		return flowFamily == peerFamily
	}
	return true
}

func (c *udpConn) isFirstNamed() bool {
	return (c.handler.fake != nil && c.handler.fake(c.dst.Address)) ||
		(c.dst.Address != nil && c.dst.Address.Family().IsDomain())
}

// authoritativeFirstLocked returns the authoritative IP of the flow's first destination: for a
// literal IP flow, c.dst.Address; for a named (FakeDNS or domain) flow, FlowRoute.Resolved() or
// the latched remoteFirst reply IP, or nil while unknown. Caller holds names.Lock().
func (c *udpConn) authoritativeFirstLocked(names *fakeNames) net.Address {
	if !c.isFirstNamed() {
		if c.dst.Address != nil && c.dst.Address.Family().IsIP() {
			return c.dst.Address
		}
		return nil
	}
	if c.route != nil {
		if resolved := c.route.Resolved(); resolved != nil && resolved.Family().IsIP() {
			return resolved
		}
	}
	if names != nil && names.remoteFirst != nil && names.remoteFirst.Family().IsIP() {
		return names.remoteFirst
	}
	return nil
}

// authoritativeFirstForPortLocked returns the authoritative IP of the flow's first named
// destination on the specified port: FlowRoute.Resolved() across all ports when present,
// names.remoteFirst on c.dst.Port, or names.remotePorts[port] on secondary ports, or nil while
// unknown. Caller holds names.Lock().
func (c *udpConn) authoritativeFirstForPortLocked(names *fakeNames, port net.Port) net.Address {
	if !c.isFirstNamed() {
		if c.dst.Address != nil && c.dst.Address.Family().IsIP() {
			return c.dst.Address
		}
		return nil
	}
	if c.route != nil {
		if resolved := c.route.Resolved(); resolved != nil && resolved.Family().IsIP() {
			return resolved
		}
	}
	if names == nil {
		return nil
	}
	if port == c.dst.Port {
		if names.remoteFirst != nil && names.remoteFirst.Family().IsIP() {
			return names.remoteFirst
		}
		return nil
	}
	if portAddr := names.remotePorts[port]; portAddr != nil && portAddr.Family().IsIP() {
		return portAddr
	}
	return nil
}

// addressFamily returns the authoritative IP family of the flow when known, or AddressFamilyDomain
// when the flow started with a named destination whose authoritative outbound IP is not yet known.
func (c *udpConn) addressFamily() net.AddressFamily {
	if !c.isFirstNamed() {
		if c.dst.Address != nil && c.dst.Address.Family().IsIP() {
			return c.dst.Address.Family()
		}
		return net.AddressFamilyDomain
	}
	if c.route != nil {
		if resolved := c.route.Resolved(); resolved != nil && resolved.Family().IsIP() {
			return resolved.Family()
		}
	}
	if names := c.names.Load(); names != nil {
		names.Lock()
		remoteFirst := names.remoteFirst
		names.Unlock()
		if remoteFirst != nil && remoteFirst.Family().IsIP() {
			return remoteFirst.Family()
		}
	}
	return net.AddressFamilyDomain
}

func (c *udpConn) addressFamilyLocked(names *fakeNames) net.AddressFamily {
	if addr := c.authoritativeFirstLocked(names); addr != nil && addr.Family().IsIP() {
		return addr.Family()
	}
	return net.AddressFamilyDomain
}

// handlePeerPacket routes one non-DNS UDP datagram in per-peer mode (checkPeers && alike != nil):
// established peers stay on their existing live flow without re-evaluation, while new peers are
// evaluated under the current F5 routeGeneration snapshot and either join a compatible live flow
// or start a new bounded flow on the socket.
func (u *udpConnectionHandler) handlePeerPacket(key, own udpFlowKey, src, dst net.Destination, data *buf.Buffer) {
	isFake := u.real != nil && u.fake != nil && u.fake(dst.Address)
	isDomain := dst.Address != nil && dst.Address.Family().IsDomain()
	isNamed := isFake || isDomain

	// Fast path: established peer on an existing live flow of this socket.
	u.RLock()
	if u.closed {
		u.RUnlock()
		data.Release()
		return
	}
	if head := u.udpConns[key]; head != nil && !u.asksOwnerLocked(head, own) {
		if handled, queued, retired := head.takeEstablishedChain(dst, isNamed, data); handled && !retired {
			u.hear(head, src, dst)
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
	if head != nil && !u.asksOwnerLocked(head, own) {
		if handled, queued, retired := head.takeEstablishedChain(dst, isNamed, data); handled {
			if retired {
				u.pruneFlowChainLocked(key)
				head = u.udpConns[key]
			} else {
				u.hear(head, src, dst)
				if !queued {
					errors.LogDebug(context.Background(), "drop udp with size ", data.Len(), " to ", dst.NetAddr(), " > queue full 2")
					data.Release()
				}
				return
			}
		}
	}
	if entry := u.pending[own]; entry != nil {
		if entry.full() {
			errors.LogDebug(context.Background(), "drop udp with size ", data.Len(), " to ", dst.NetAddr(), " > pending backlog full")
			data.Release()
			return
		}
		entry.held = append(entry.held, data)
		select {
		case entry.more <- struct{}{}:
		default:
		}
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
	entry := &pendingPeer{held: []*buf.Buffer{data}, established: u.hasEstablishedLocked(head, dst, isNamed)}
	if !entry.established && u.noteQUIC != nil && quic.MayBeOpening(data.Bytes()) {
		entry.more = make(chan struct{}, 1)
	}
	u.pending[own] = entry
	u.socketPending[src]++
	go u.settlePeer(key, own, src, dst, isFake, entry)
}

// takeEstablishedChain delivers b to whichever live flow in c's socket chain already owns dst,
// preserving established peer stickiness across policy switches and Recovery moves.
func (c *udpConn) takeEstablishedChain(dst net.Destination, isNamed bool, b *buf.Buffer) (handled, queued, retired bool) {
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
		if isNamed {
			if alike, settled := names.alike[peer]; settled && alike {
				if dst.Address == flow.dst.Address {
					queued, retired = flow.enqueue(b)
				} else {
					queued, retired = flow.enqueueFor(names, dst, b)
				}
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

func (c *udpConn) peersFull() bool {
	names := c.names.Load()
	if names == nil {
		return false
	}
	names.Lock()
	full := len(names.peers) >= peerLimit
	names.Unlock()
	return full
}

// conflictsWithLocked reports whether admitting dst (with resolved real IP when isNamed and
// dst.Address != c.dst.Address) onto flow c would create an ambiguous reverse source mapping
// with c.dst or any already-admitted peer on c. Uses only authoritative endpoint state
// (FlowRoute.Resolved() or latched remoteFirst), never speculative local DNS. Caller holds names.Lock().
func (c *udpConn) conflictsWithLocked(names *fakeNames, dst net.Destination, real net.Address, isNamed bool) bool {
	firstIsNamed := c.isFirstNamed()
	firstAddr := c.authoritativeFirstForPortLocked(names, dst.Port)
	if isNamed {
		if dst.Address == c.dst.Address {
			if firstAddr != nil {
				rp := udpPeer{firstAddr, dst.Port}
				if existing, ok := names.fake[rp]; ok && existing != dst.Address {
					return true
				}
				if _, ok := names.literal[rp]; ok {
					return true
				}
				if _, ok := names.peers[rp]; ok {
					return true
				}
			} else {
				for p, orig := range names.fake {
					if p.port == dst.Port && orig != dst.Address {
						return true
					}
				}
				for p := range names.literal {
					if p.port == dst.Port {
						return true
					}
				}
				for p := range names.peers {
					if p.port == dst.Port {
						return true
					}
				}
			}
			return false
		}
		if real == nil || !real.Family().IsIP() {
			return true
		}
		rp := udpPeer{real, dst.Port}
		if !firstIsNamed {
			if c.dst.Address == real && c.dst.Port == dst.Port {
				return true
			}
		} else if firstAddr == nil {
			if dst.Port == c.dst.Port || names.alike[udpPeer{c.dst.Address, dst.Port}] {
				return true
			}
		} else if real == firstAddr && (dst.Port == c.dst.Port || names.alike[udpPeer{c.dst.Address, dst.Port}]) {
			return true
		}
		if existing, ok := names.fake[rp]; ok && existing != dst.Address {
			return true
		}
		if _, ok := names.literal[rp]; ok {
			return true
		}
		if _, ok := names.peers[rp]; ok {
			return true
		}
		return false
	}
	lp := udpPeer{dst.Address, dst.Port}
	if firstIsNamed && (dst.Port == c.dst.Port || names.alike[udpPeer{c.dst.Address, dst.Port}]) {
		if firstAddr == nil || dst.Address == firstAddr {
			return true
		}
	}
	if _, ok := names.fake[lp]; ok {
		return true
	}
	return false
}

func (u *udpConnectionHandler) deliverEstablishedLocked(key udpFlowKey, dst net.Destination, isNamed bool, held []*buf.Buffer) bool {
	head := u.udpConns[key]
	if head == nil {
		return false
	}
	for i, b := range held {
		handled, queued, retired := head.takeEstablishedChain(dst, isNamed, b)
		if !handled || retired {
			if i == 0 {
				return false
			}
			// First packet already delivered; release any remaining on sudden retirement.
			buf.ReleaseMulti(held[i:])
			return true
		}
		if !queued {
			b.Release()
		}
	}
	return true
}

// settlePeer evaluates a new peer against the socket's live flows under one coherent F5
// routeGeneration snapshot: if a live flow has a compatible logical owner, selected outbound,
// address family, peer capacity, and unambiguous reverse mapping, the peer joins it; otherwise
// it starts a new bounded flow on the socket.
func (u *udpConnectionHandler) settlePeer(key, own udpFlowKey, src, dst net.Destination, isFake bool, entry *pendingPeer) {
	if entry.more != nil && !u.readHello(own, src, dst, entry) {
		return
	}
	peer := udpPeer{dst.Address, dst.Port}
	isDomain := dst.Address != nil && dst.Address.Family().IsDomain()
	isNamed := isFake || isDomain
	if !u.askSender(key, own, src, dst, entry) {
		return
	}
	ctx, gen := context.Background(), uint64(0)
	if u.inUse != nil {
		ctx, gen = u.inUse()
	}
	if entry.established {
		u.Lock()
		defer u.Unlock()
		if u.closed || u.pending[own] != entry {
			return
		}
		held := u.takePendingLocked(own, src, entry)
		if !u.deliverEstablishedLocked(key, dst, isNamed, held) {
			u.startSocketFlowLocked(key, src, dst, gen, held)
		}
		return
	}
	var checked []*udpConn
	var resolvedFake net.Address
	var resolvedFakeErr error
	var resolvedFakeDone bool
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
			if (isNamed && flow.fakeNamesFull()) || (!isNamed && flow.peersFull()) {
				checked = append(checked, flow)
				continue
			}
			if !familiesCompatible(flow.addressFamily(), dst.Address.Family()) {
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
				if (isNamed && flow.fakeNamesFull()) || (!isNamed && flow.peersFull()) {
					continue
				}
				matched = flow
				break
			}
		}

		if matched != nil {
			flowFamily := matched.addressFamily()
			sameFirstAddr := dst.Address == matched.dst.Address

			// If matched's authoritative family is still unknown and this is a different peer,
			// conservatively refuse merging before performing speculative lookups.
			if !sameFirstAddr && !flowFamily.IsIP() {
				continue
			}

			var real net.Address
			var err error
			splitCandidate := false
			if isNamed && !sameFirstAddr {
				if names := matched.names.Load(); names != nil {
					names.Lock()
					real = names.real[peer]
					names.Unlock()
				}
				if real == nil {
					lookupCtx := flowLookupContext(ctx, matched)
					if isFake {
						if !resolvedFakeDone {
							resolvedFake, resolvedFakeErr = u.real(lookupCtx, dst.Address)
							resolvedFakeDone = true
						}
						real, err = resolvedFake, resolvedFakeErr
						if err != nil && goerrors.Is(err, errFakeDNSLookupFailed) {
							// Mapped FakeDNS name with no local DNS record (e.g. remote proxy):
							// split to its own flow so the remote proxy resolves it remotely.
							splitCandidate = true
							err = nil
						}
					} else if u.realDomain != nil {
						real, err = u.realDomain(lookupCtx, dst.Address, flowFamily)
						if err != nil || real == nil {
							splitCandidate = true
							err = nil
						}
					} else {
						splitCandidate = true
					}
				}
			}
			if splitCandidate {
				continue
			}
			beside := real != nil && matched.besideFirst(flowLookupContext(ctx, matched), dst.Port, real)

			peerFamily := dst.Address.Family()
			if real != nil && real.Family().IsIP() {
				peerFamily = real.Family()
			}
			if err == nil && !familyAllowsMerge(flowFamily, peerFamily, sameFirstAddr) {
				continue
			}

			if !u.askSender(key, own, src, dst, entry) {
				return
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
			if head := u.udpConns[key]; head != nil && u.hasEstablishedLocked(head, dst, isNamed) {
				held := u.takePendingLocked(own, src, entry)
				if !u.deliverEstablishedLocked(key, dst, isNamed, held) {
					u.startSocketFlowLocked(key, src, dst, gen, held)
				}
				u.Unlock()
				return
			}
			if matched.over.Load() {
				u.Unlock()
				continue
			}
			names := matched.loadNames()
			names.Lock()
			if isNamed && !sameFirstAddr {
				if existingReal := names.real[peer]; existingReal != nil {
					real = existingReal
					if real.Family().IsIP() {
						peerFamily = real.Family()
					}
				}
			}
			effectiveFlowFamily := matched.addressFamilyLocked(names)
			if !familyAllowsMerge(effectiveFlowFamily, peerFamily, sameFirstAddr) {
				names.Unlock()
				u.Unlock()
				continue
			}
			if (isNamed && len(names.alike) >= fakeNameLimit) || (!isNamed && len(names.peers) >= peerLimit) {
				names.Unlock()
				u.Unlock()
				continue
			}
			if matched.conflictsWithLocked(names, dst, real, isNamed) {
				names.Unlock()
				u.Unlock()
				continue
			}
			held := u.takePendingLocked(own, src, entry)
			if isNamed {
				names.alike[peer] = true
				if !sameFirstAddr && real != nil {
					names.real[peer] = real
					names.fake[udpPeer{real, dst.Port}] = dst.Address
					if beside {
						names.fake[udpPeer{matched.dst.Address, dst.Port}] = dst.Address
					}
					for _, b := range held {
						if queued, _ := matched.enqueueFor(names, dst, b); !queued {
							b.Release()
						}
					}
				} else {
					for _, b := range held {
						if queued, _ := matched.enqueue(b); !queued {
							b.Release()
						}
					}
				}
			} else {
				names.peers[peer] = struct{}{}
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

		if !u.askSender(key, own, src, dst, entry) {
			return
		}
		u.Lock()
		if u.closed || u.pending[own] != entry {
			u.Unlock()
			return
		}
		if head := u.udpConns[key]; head != nil && u.hasEstablishedLocked(head, dst, isNamed) {
			held := u.takePendingLocked(own, src, entry)
			if !u.deliverEstablishedLocked(key, dst, isNamed, held) {
				u.startSocketFlowLocked(key, src, dst, gen, held)
			}
			u.Unlock()
			return
		}
		hasUnchecked := false
		for flow := u.udpConns[key]; flow != nil; flow = flow.former.Load() {
			if flow.over.Load() || flow.route == nil || slices.Contains(checked, flow) {
				continue
			}
			if (isNamed && flow.fakeNamesFull()) || (!isNamed && flow.peersFull()) {
				checked = append(checked, flow)
				continue
			}
			if !familiesCompatible(flow.addressFamily(), dst.Address.Family()) {
				checked = append(checked, flow)
				continue
			}
			hasUnchecked = true
			break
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

	if !u.askSender(key, own, src, dst, entry) {
		return
	}
	u.Lock()
	if u.closed || u.pending[own] != entry {
		u.Unlock()
		return
	}
	if head := u.udpConns[key]; head != nil && u.hasEstablishedLocked(head, dst, isNamed) {
		held := u.takePendingLocked(own, src, entry)
		if !u.deliverEstablishedLocked(key, dst, isNamed, held) {
			u.startSocketFlowLocked(key, src, dst, gen, held)
		}
		u.Unlock()
		return
	}
	held := u.takePendingLocked(own, src, entry)
	u.startSocketFlowLocked(key, src, dst, gen, held)
	u.Unlock()
}

// readHello waits until the datagrams held for a new peer tell the name of the QUIC connection they begin, or
// that they tell none. Until then nothing says which flow they belong in, so when the rest of a ClientHello does
// not come they are dropped and it is false: the client sends a ClientHello again whole, and 0-RTT data too.
func (u *udpConnectionHandler) readHello(own udpFlowKey, src, dst net.Destination, entry *pendingPeer) bool {
	timeout := time.NewTimer(helloWait)
	defer timeout.Stop()
	for late := false; ; {
		u.RLock() // Close releases what is held
		more := !u.closed && u.noteQUIC(src, dst, entry.held)
		u.RUnlock()
		if !more {
			return true
		}
		if late {
			break
		}
		select {
		case <-entry.more:
		case <-timeout.C:
			late = true
		}
	}
	u.Lock()
	defer u.Unlock()
	if !u.closed {
		held := u.takePendingLocked(own, src, entry)
		errors.LogInfo(context.Background(), "drop ", len(held), " udp to ", dst.NetAddr(), " from ", src.NetAddr(), " > half a ClientHello")
		buf.ReleaseMulti(held)
	}
	return false
}

// besideFirst reports whether what the server sends as the first destination's from port is from real: a server that
// looked the first name up gives every answer from its host that name, whatever name the app sent to there.
func (c *udpConn) besideFirst(ctx context.Context, port net.Port, real net.Address) bool {
	names := c.loadNames()
	names.Lock()
	byName := names.remoteFirst == c.dst.Address && port != c.dst.Port && !names.alike[udpPeer{c.dst.Address, port}]
	names.Unlock()
	if !byName {
		return false
	}
	first, err := c.handler.real(ctx, c.dst.Address)
	return err == nil && first == real
}

func (u *udpConnectionHandler) hasEstablishedLocked(head *udpConn, dst net.Destination, isNamed bool) bool {
	for flow := head; flow != nil; flow = flow.former.Load() {
		if !flow.over.Load() && hasPeer(flow.dst, flow.names.Load(), dst, isNamed) {
			return true
		}
	}
	return false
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
		conn.owner = prev.owner // asked for before the peer came here (udp_owner.go)
		conn.followBounded(prev, maxSocketFlows)
	}
	if conn.owner == nil {
		conn.owner = u.ownerOf(src, dst)
	}
	conn.stillOwned()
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
		conn.evict()
		u.pruneFlowChainLocked(key)
		return
	}
	if u.numbers != nil {
		conn.id = u.numbers.Take(dst)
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
		victim.evict()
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
				evict.evict()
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
			queued, _ = flow.enqueueFor(names, dst, b)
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
