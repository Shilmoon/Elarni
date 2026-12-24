package udp

import (
	"context"
	"slices"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/quic"
	routing_session "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/transport/internet"
)

// Elarni: the datagrams of one association, an app socket behind a proxy inbound, may target
// peers that routing rules or policy groups send to different outbounds, and policy groups or
// Recovery may switch while the association is open (app/router/rule_sets.go). Established peers
// keep the live link they were routed onto without transport migration. Every new peer is
// evaluated under the current F5 routeGeneration snapshot (even without a Recovery move): peers
// whose logical owner and selected outbound match an open link share that link (preserving
// full-cone sharing), while incompatible peers open a separate bounded link on the association.

// movingRules is what the core's dispatcher tells of the tunnel's moves (app/dispatcher/flow_route.go).
type movingRules interface {
	Moves() uint64
	InUse(ctx context.Context) (context.Context, uint64)
	SharesOutbound(ctx context.Context, flow *routing_session.FlowRoute, original, target net.Destination) bool
}

// routeRules extends movingRules with F5 routeGeneration tracking so policy group switches and
// routing reloads trigger fresh evaluation for new UDP peers even when Recovery has not moved.
type routeRules interface {
	movingRules
	RouteGeneration() uint64
	InUseRoute(ctx context.Context) (context.Context, uint64)
}

// quicRules reads the QUIC connections of an association's new peers (app/dispatcher/quic_peers.go).
type quicRules interface {
	NoteQUICPeer(ctx context.Context, destination net.Destination, packets buf.MultiBuffer) bool
}

// quicHello holds the datagrams of a new peer that begin a ClientHello whose rest has not come.
type quicHello struct {
	held    buf.MultiBuffer
	timeout *time.Timer
}

type udpPeer struct {
	address net.Address
	port    net.Port
}

const (
	// peerLimit is how many destinations a single link may own; once saturated, additional peers
	// open a fresh bounded link so no admitted peer ever rides unrecorded across a policy switch.
	peerLimit = 1024
	// fakeNameLimit bounds secondary FakeDNS/domain reverse mappings kept by a single link.
	fakeNameLimit = 256
	// helloWait, helloBacklog and helloLimit bound the time, the datagrams of a peer and the peers that wait
	// for the rest of a ClientHello, as in the TUN (proxy/tun/udp_moves.go).
	helloWait    = 200 * time.Millisecond
	helloBacklog = 32
	helloLimit   = 256
	// maxAssociationLinks bounds the total concurrent split/former links kept by one association.
	maxAssociationLinks = 8
)

func (v *Dispatcher) routeGeneration() uint64 {
	if rules, ok := v.rules.(routeRules); ok {
		return rules.RouteGeneration()
	}
	if v.rules != nil {
		return v.rules.Moves()
	}
	return 0
}

func (v *Dispatcher) inUseRoute(ctx context.Context) (context.Context, uint64) {
	if rules, ok := v.rules.(routeRules); ok {
		return rules.InUseRoute(ctx)
	}
	if v.rules != nil {
		return v.rules.InUse(ctx)
	}
	return ctx, 0
}

type fakeDNSRules interface {
	FakeDNSDomain(ctx context.Context, address net.Address) (string, bool)
}

func (v *Dispatcher) lookupFakeDNS(ctx context.Context, addr net.Address) (domain string, inPool bool) {
	if v.fakeDomainFn != nil {
		return v.fakeDomainFn(ctx, addr)
	}
	if fake, ok := v.dispatcher.(fakeDNSRules); ok {
		return fake.FakeDNSDomain(ctx, addr)
	}
	return "", false
}

func (v *Dispatcher) lookupDomainIP(ctx context.Context, domain string, strategy internet.DomainStrategy) (net.Address, error) {
	if v.resolveIPFn != nil {
		return v.resolveIPFn(ctx, domain, strategy)
	}
	ips, err := internet.LookupForIPContext(ctx, domain, strategy, nil)
	if err != nil || len(ips) == 0 {
		return nil, errors.New("failed to look up ", domain).Base(err)
	}
	return net.IPAddress(ips[0]), nil
}

func familyStrategy(f net.AddressFamily) internet.DomainStrategy {
	if f.IsIPv4() {
		return internet.DomainStrategy_FORCE_IP4
	}
	if f.IsIPv6() {
		return internet.DomainStrategy_FORCE_IP6
	}
	return internet.DomainStrategy_FORCE_IP
}

func familiesCompatible(a, b net.AddressFamily) bool {
	if a.IsIP() && b.IsIP() {
		return a == b
	}
	return true
}

// familyAllowsMerge enforces authoritative address-family separation: a named link whose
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

func (c *connEntry) isFirstNamed() bool {
	return c.firstFake || (c.first.Address != nil && c.first.Address.Family().IsDomain())
}

// authoritativeFirst returns the authoritative IP of c.first: for a literal IP link, c.first.Address;
// for a named (FakeDNS or domain) link, FlowRoute.Resolved() or the latched remoteFirst reply IP,
// or nil while unknown. Caller holds v.Lock() or v.RLock().
func (c *connEntry) authoritativeFirst() net.Address {
	if !c.isFirstNamed() {
		if c.first.Address != nil && c.first.Address.Family().IsIP() {
			return c.first.Address
		}
		return nil
	}
	if c.route != nil {
		if resolved := c.route.Resolved(); resolved != nil && resolved.Family().IsIP() {
			return resolved
		}
	}
	if c.remoteFirst != nil && c.remoteFirst.Family().IsIP() {
		return c.remoteFirst
	}
	return nil
}

// authoritativeFirstForPort returns the authoritative IP of c.first on the specified port:
// FlowRoute.Resolved() across all ports when present, c.remoteFirst on c.first.Port, or
// c.remotePorts[port] on secondary ports, or nil while unknown. Caller holds v.Lock() or v.RLock().
func (c *connEntry) authoritativeFirstForPort(port net.Port) net.Address {
	if !c.isFirstNamed() {
		if c.first.Address != nil && c.first.Address.Family().IsIP() {
			return c.first.Address
		}
		return nil
	}
	if c.route != nil {
		if resolved := c.route.Resolved(); resolved != nil && resolved.Family().IsIP() {
			return resolved
		}
	}
	if port == c.first.Port {
		if c.remoteFirst != nil && c.remoteFirst.Family().IsIP() {
			return c.remoteFirst
		}
		return nil
	}
	if portAddr := c.remotePorts[port]; portAddr != nil && portAddr.Family().IsIP() {
		return portAddr
	}
	return nil
}

// addressFamily returns the authoritative IP family of the link when known, or AddressFamilyDomain
// when the link started with a named destination whose authoritative outbound IP is not yet known.
// Caller holds v.Lock() or v.RLock().
func (c *connEntry) addressFamily() net.AddressFamily {
	if addr := c.authoritativeFirst(); addr != nil && addr.Family().IsIP() {
		return addr.Family()
	}
	return net.AddressFamilyDomain
}

// has tells that the socket sent peer by this link. Under the dispatcher's lock.
func (c *connEntry) has(peer net.Destination) bool {
	_, known := c.peers[peer]
	return known
}

func (c *connEntry) peersFull() bool {
	return len(c.peers) >= peerLimit
}

func (c *connEntry) fakeNamesFull() bool {
	return len(c.fake) >= fakeNameLimit
}

// note records peer as owned by this link. Under the dispatcher's lock.
// Returns false without recording when peerLimit is reached so no peer rides unrecorded.
func (c *connEntry) note(peer net.Destination) bool {
	if c.peers == nil {
		c.peers = make(map[net.Destination]struct{})
	}
	if _, known := c.peers[peer]; known {
		return true
	}
	if len(c.peers) >= peerLimit {
		return false
	}
	c.peers[peer] = struct{}{}
	return true
}

func (c *connEntry) noteLiteralLocked(peer net.Destination) {
	if peer.Address == nil || !peer.Address.Family().IsIP() {
		return
	}
	var first net.Address
	if c.route != nil {
		first = c.route.Resolved()
	}
	if first == nil && c.remoteFirst != nil && c.remoteFirst.Family().IsIP() {
		first = c.remoteFirst
	}
	if (first != nil && peer.Address != first) || (first == nil && !c.isFirstNamed()) {
		return
	}
	if c.literal == nil {
		c.literal = make(map[udpPeer]struct{})
	}
	p := udpPeer{peer.Address, peer.Port}
	if _, known := c.literal[p]; known {
		return
	}
	if first != nil && len(c.literal) >= fakeNameLimit {
		for existing := range c.literal {
			if existing.address != first {
				delete(c.literal, existing)
			}
		}
	}
	if len(c.literal) < fakeNameLimit {
		c.literal[p] = struct{}{}
	}
}

// conflictsWithLocked reports whether admitting peer (with resolved real IP when isNamed and
// peer.Address != c.first.Address) onto link c would create an ambiguous reverse source mapping
// with c.first or any already-admitted peer on c. Uses only authoritative endpoint state
// (FlowRoute.Resolved() or latched remoteFirst), never speculative local DNS. Caller holds v.Lock().
func (c *connEntry) conflictsWithLocked(peer net.Destination, real net.Address, isNamed bool) bool {
	firstIsNamed := c.isFirstNamed()
	firstAddr := c.authoritativeFirstForPort(peer.Port)
	if isNamed {
		if peer.Address == c.first.Address {
			if firstAddr != nil {
				rp := udpPeer{firstAddr, peer.Port}
				if existing, ok := c.fake[rp]; ok && existing != peer.Address {
					return true
				}
				if _, ok := c.literal[rp]; ok {
					return true
				}
				if c.has(net.UDPDestination(firstAddr, peer.Port)) {
					return true
				}
			} else {
				for p, orig := range c.fake {
					if p.port == peer.Port && orig != peer.Address {
						return true
					}
				}
				for p := range c.literal {
					if p.port == peer.Port {
						return true
					}
				}
				for existing := range c.peers {
					if existing.Port == peer.Port && existing.Address != peer.Address {
						return true
					}
				}
			}
			return false
		}
		if real == nil || !real.Family().IsIP() {
			return true
		}
		rp := udpPeer{real, peer.Port}
		if !firstIsNamed {
			if c.first.Address == real && c.first.Port == peer.Port {
				return true
			}
		} else if firstAddr == nil {
			if peer.Port == c.first.Port || c.has(net.UDPDestination(c.first.Address, peer.Port)) {
				return true
			}
		} else if real == firstAddr && (peer.Port == c.first.Port || c.has(net.UDPDestination(c.first.Address, peer.Port))) {
			return true
		}
		if existing, ok := c.fake[rp]; ok && existing != peer.Address {
			return true
		}
		if _, ok := c.literal[rp]; ok {
			return true
		}
		if c.has(net.UDPDestination(real, peer.Port)) {
			return true
		}
		return false
	}
	lp := udpPeer{peer.Address, peer.Port}
	if firstIsNamed && (peer.Port == c.first.Port || c.has(net.UDPDestination(c.first.Address, peer.Port))) {
		if firstAddr == nil || peer.Address == firstAddr {
			return true
		}
	}
	if _, ok := c.fake[lp]; ok {
		return true
	}
	return false
}

// linkCompatibleWithPeer enforces port-53 DNS isolation and resolved IP address-family
// compatibility so DNS datagrams never ride a non-DNS full-cone link (or vice versa) and
// IPv4/IPv6 peers never share a single-family outbound UDP socket. Caller holds v.Lock().
func linkCompatibleWithPeer(link *connEntry, peer net.Destination) bool {
	if link.first.Port == 53 || peer.Port == 53 {
		return link.first == peer
	}
	if peer.Address == nil {
		return true
	}
	return familiesCompatible(link.addressFamily(), peer.Address.Family())
}

// forget frees what a link that is over knows of its peers. Another link may then have its number, to be found by
// them where they know the association: a closed link gives its outbound nothing more to send. Under the
// dispatcher's lock.
func (v *Dispatcher) forget(link *connEntry) {
	if peers, fake := link.peers, link.fake; peers != nil {
		v.numbers.End(link.id, link.first, func(peer net.Destination) (net.Destination, bool) {
			if sent, looked := fake[udpPeer{peer.Address, peer.Port}]; looked {
				peer.Address = sent
			}
			_, had := peers[peer]
			return peer, had
		})
	}
	link.peers = nil
	link.real = nil
	link.fake = nil
	link.literal = nil
	link.remotePorts = nil
}

// kept prunes closed or finished links from head's chain and evicts the least-recently-used older
// links when the association exceeds maxAssociationLinks. Under the dispatcher's lock.
func (v *Dispatcher) kept(head *connEntry) *connEntry {
	var live []*connEntry
	for link := head; link != nil; link = link.former {
		if link.closed.Load() || link.ended {
			v.forget(link)
			continue
		}
		live = append(live, link)
	}
	for len(live) > maxAssociationLinks {
		victimIdx := len(live) - 1
		victimLast := live[victimIdx].lastUsed.Load()
		for i := len(live) - 2; i >= 1; i-- {
			if last := live[i].lastUsed.Load(); last < victimLast {
				victimLast = last
				victimIdx = i
			}
		}
		victim := live[victimIdx]
		live = append(live[:victimIdx], live[victimIdx+1:]...)
		victim.ended = true
		victim.former = nil
		victim.Close()
		v.forget(victim)
	}
	if len(live) == 0 {
		return nil
	}
	for i := 0; i < len(live)-1; i++ {
		live[i].former = live[i+1]
	}
	live[len(live)-1].former = nil
	return live[0]
}

// findEstablishedLocked returns the live link that already owns peer along with its translated
// datagram destination. Caller holds v.Lock().
func (v *Dispatcher) findEstablishedLocked(peer net.Destination) (*connEntry, net.Destination, bool) {
	peerKey := udpPeer{peer.Address, peer.Port}
	for link := v.conn; link != nil; link = link.former {
		if link.open() && link.has(peer) {
			if real, translated := link.real[peerKey]; translated {
				return link, net.UDPDestination(real, peer.Port), true
			}
			return link, peer, true
		}
	}
	return nil, net.Destination{}, false
}

// awaitHello returns the datagrams to send to peer now that b has come, in order: b alone, or none while b belongs
// to a ClientHello whose rest has not come, as nothing tells yet which link they belong on, or all of that
// ClientHello. Datagrams whose rest does not come are dropped: the client sends a ClientHello again whole.
func (v *Dispatcher) awaitHello(ctx context.Context, peer net.Destination, b *buf.Buffer) buf.MultiBuffer {
	rules, ok := v.rules.(quicRules)
	begins := ok && quic.MayBeOpening(b.Bytes())
	if !begins && v.awaiting.Load() == 0 {
		return buf.MultiBuffer{b}
	}
	v.Lock()
	defer v.Unlock()
	hello := v.hellos[peer]
	if hello == nil {
		_, _, established := v.findEstablishedLocked(peer)
		if !begins || established || v.conn == nil || v.closed || !rules.NoteQUICPeer(ctx, peer, buf.MultiBuffer{b}) {
			return buf.MultiBuffer{b}
		}
		if len(v.hellos) >= helloLimit {
			b.Release()
			return nil
		}
		if v.hellos == nil {
			v.hellos = make(map[net.Destination]*quicHello)
		}
		hello = &quicHello{held: buf.MultiBuffer{b}}
		hello.timeout = time.AfterFunc(helloWait, func() {
			v.Lock()
			defer v.Unlock()
			if v.hellos[peer] == hello {
				buf.ReleaseMulti(v.takeHelloLocked(peer, hello))
			}
		})
		v.hellos[peer] = hello
		v.awaiting.Add(1)
		return nil
	}
	if len(hello.held) >= helloBacklog {
		b.Release()
		return nil
	}
	hello.held = append(hello.held, b)
	if rules.NoteQUICPeer(ctx, peer, hello.held) {
		return nil
	}
	return v.takeHelloLocked(peer, hello)
}

func (v *Dispatcher) takeHelloLocked(peer net.Destination, hello *quicHello) buf.MultiBuffer {
	hello.timeout.Stop()
	delete(v.hellos, peer)
	v.awaiting.Add(-1)
	return hello.held
}

// resolveLink returns the link that carries datagrams to peer and the (possibly translated)
// destination address to send on that link. Established peers stay on their live link without
// re-evaluation; concurrent first packets for the same peer serialize so a peer is never
// established on two exits; new peers are evaluated against open compatible links under the
// current F5 routeGeneration snapshot (outside v.Lock()) and either share a compatible link or
// open a new bounded link on the association.
func (v *Dispatcher) resolveLink(ctx context.Context, dest, peer net.Destination) (*connEntry, net.Destination, error) {
	var checked []*connEntry
	const maxChecks = maxAssociationLinks * 2

	openTarget := peer
	if !openTarget.IsValid() {
		openTarget = dest
	}
	fakeDomain, isFake := v.lookupFakeDNS(ctx, peer.Address)
	isDomain := peer.Address != nil && peer.Address.Family().IsDomain()
	isNamed := isFake || isDomain
	shareTarget := peer
	if isFake && fakeDomain != "" {
		shareTarget = net.UDPDestination(net.DomainAddress(fakeDomain), peer.Port)
	}

	var ownSettling bool
	var waitCh chan struct{}
	defer func() {
		if !ownSettling {
			return
		}
		v.Lock()
		if v.settling[peer] == waitCh {
			delete(v.settling, peer)
		}
		close(waitCh)
		v.Unlock()
	}()

	var resolvedFake net.Address
	var resolvedFakeDone bool

	for len(checked) < maxChecks {
		v.Lock()
		if v.closed {
			v.Unlock()
			return nil, net.Destination{}, errClosed()
		}
		v.conn = v.kept(v.conn)

		// Established peer: stick to its live link without re-evaluation or migration.
		if established, translated, ok := v.findEstablishedLocked(peer); ok {
			established.touch()
			v.Unlock()
			return established, translated, nil
		}

		if v.rules == nil {
			if v.conn == nil {
				link, err := v.open(ctx, openTarget, isFake, nil)
				if err == nil {
					link.note(peer)
				}
				v.Unlock()
				return link, peer, err
			}
			for link := v.conn; link != nil; link = link.former {
				if link.open() && linkCompatibleWithPeer(link, peer) &&
					familyAllowsMerge(link.addressFamily(), peer.Address.Family(), peer.Address == link.first.Address) {
					link.touch()
					v.Unlock()
					return link, peer, nil
				}
			}
			link, err := v.open(ctx, openTarget, isFake, v.conn)
			if err == nil {
				link.note(peer)
			}
			v.Unlock()
			return link, peer, err
		}

		// Serialize concurrent first-packet settlement for the same peer so a delayed decision
		// under an older generation cannot commit a second owner after another goroutine settles it.
		if !ownSettling {
			if wait := v.settling[peer]; wait != nil {
				v.Unlock()
				select {
				case <-wait:
					continue
				case <-ctx.Done():
					return nil, net.Destination{}, ctx.Err()
				}
			}
			if v.settling == nil {
				v.settling = make(map[net.Destination]chan struct{})
			}
			waitCh = make(chan struct{})
			v.settling[peer] = waitCh
			ownSettling = true
		}

		if v.conn == nil {
			link, err := v.open(ctx, openTarget, isFake, nil)
			if err == nil {
				link.note(peer)
			}
			v.Unlock()
			return link, peer, err
		}

		var candidates []*connEntry
		for link := v.conn; link != nil; link = link.former {
			if !link.open() || link.route == nil || slices.Contains(checked, link) {
				continue
			}
			if link.peersFull() || (isNamed && link.fakeNamesFull()) {
				checked = append(checked, link)
				continue
			}
			if !linkCompatibleWithPeer(link, peer) {
				checked = append(checked, link)
				continue
			}
			candidates = append(candidates, link)
		}

		if len(candidates) == 0 {
			link, err := v.open(ctx, openTarget, isFake, v.conn)
			if err == nil {
				link.note(peer)
			}
			v.Unlock()
			return link, peer, err
		}
		v.Unlock()

		// Evaluate against current F5 routeGeneration snapshot outside v.Lock().
		now, gen := v.inUseRoute(ctx)
		var matched *connEntry
		for _, link := range candidates {
			checked = append(checked, link)
			if link.closed.Load() {
				continue
			}
			if v.rules.SharesOutbound(now, link.route, peer, shareTarget) {
				matched = link
				break
			}
		}

		if matched != nil {
			peerKey := udpPeer{peer.Address, peer.Port}
			v.RLock()
			flowFamily := matched.addressFamily()
			matchedFirst := matched.first
			sameFirstAddr := peer.Address == matchedFirst.Address
			var real net.Address
			if isNamed && !sameFirstAddr {
				real = matched.real[peerKey]
			}
			v.RUnlock()

			// If matched's authoritative family is still unknown and this is a different peer,
			// conservatively refuse merging before performing speculative lookups.
			if !sameFirstAddr && !flowFamily.IsIP() {
				continue
			}

			splitCandidate := false
			if isNamed && !sameFirstAddr && real == nil {
				if isFake {
					if fakeDomain == "" {
						splitCandidate = true
					} else {
						if !resolvedFakeDone {
							resolvedFake, _ = v.lookupDomainIP(now, fakeDomain, familyStrategy(peer.Address.Family()))
							resolvedFakeDone = true
						}
						real = resolvedFake
						if real == nil {
							splitCandidate = true
						}
					}
				} else {
					var err error
					real, err = v.lookupDomainIP(now, peer.Address.Domain(), familyStrategy(flowFamily))
					if err != nil || real == nil {
						splitCandidate = true
					}
				}
			}
			if splitCandidate {
				continue
			}

			peerFamily := peer.Address.Family()
			if real != nil && real.Family().IsIP() {
				peerFamily = real.Family()
			}
			if !familyAllowsMerge(flowFamily, peerFamily, sameFirstAddr) {
				continue
			}

			v.Lock()
			if v.closed {
				v.Unlock()
				return nil, net.Destination{}, errClosed()
			}
			if established, translated, ok := v.findEstablishedLocked(peer); ok {
				established.touch()
				v.Unlock()
				return established, translated, nil
			}
			if !matched.open() {
				v.Unlock()
				continue
			}
			if isNamed && !sameFirstAddr {
				if existingReal := matched.real[peerKey]; existingReal != nil {
					real = existingReal
					if real.Family().IsIP() {
						peerFamily = real.Family()
					}
				}
			}
			effectiveFlowFamily := matched.addressFamily()
			if !familyAllowsMerge(effectiveFlowFamily, peerFamily, sameFirstAddr) {
				v.Unlock()
				continue
			}
			if matched.peersFull() || (isNamed && matched.fakeNamesFull()) {
				v.Unlock()
				continue
			}
			if matched.conflictsWithLocked(peer, real, isNamed) {
				v.Unlock()
				continue
			}
			if !matched.note(peer) {
				v.Unlock()
				continue
			}
			if gen > matched.move {
				matched.move = gen
			}
			translated := peer
			if isNamed && !sameFirstAddr && real != nil {
				if matched.real == nil {
					matched.real = make(map[udpPeer]net.Address)
				}
				if matched.fake == nil {
					matched.fake = make(map[udpPeer]net.Address)
				}
				matched.real[peerKey] = real
				matched.fake[udpPeer{real, peer.Port}] = peer.Address
				translated = net.UDPDestination(real, peer.Port)
			} else if !isNamed {
				matched.noteLiteralLocked(peer)
			}
			matched.touch()
			v.Unlock()
			return matched, translated, nil
		}
	}

	v.Lock()
	defer v.Unlock()
	if v.closed {
		return nil, net.Destination{}, errClosed()
	}
	v.conn = v.kept(v.conn)
	if established, translated, ok := v.findEstablishedLocked(peer); ok {
		established.touch()
		return established, translated, nil
	}
	link, err := v.open(ctx, openTarget, isFake, v.conn)
	if err == nil {
		link.note(peer)
	}
	return link, peer, err
}
