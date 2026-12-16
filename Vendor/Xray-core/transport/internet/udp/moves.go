package udp

import (
	"context"
	"slices"

	"github.com/xtls/xray-core/common/net"
	routing_session "github.com/xtls/xray-core/features/routing/session"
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

const (
	// peerLimit is how many destinations a link remembers as its own; peers over the cap are
	// re-evaluated against the rules without growing the map past peerLimit.
	peerLimit = 1024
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

// has tells that the socket sent peer by this link. Under the dispatcher's lock.
func (c *connEntry) has(peer net.Destination) bool {
	_, known := c.peers[peer]
	return known
}

// note records peer as sent by this link. Under the dispatcher's lock.
func (c *connEntry) note(peer net.Destination) {
	if c.peers == nil {
		c.peers = make(map[net.Destination]struct{})
	}
	if len(c.peers) < peerLimit {
		c.peers[peer] = struct{}{}
	}
}

// linkCompatibleWithPeer enforces port-53 DNS isolation and IP address-family compatibility so
// DNS datagrams never ride a non-DNS full-cone link (or vice versa) and IPv4/IPv6 literal peers
// never share a single-family outbound UDP socket.
func linkCompatibleWithPeer(link *connEntry, peer net.Destination) bool {
	if link.first.Port == 53 || peer.Port == 53 {
		return link.first == peer
	}
	if link.first.Address != nil && peer.Address != nil &&
		link.first.Address.Family().IsIP() && peer.Address.Family().IsIP() &&
		link.first.Address.Family() != peer.Address.Family() {
		return false
	}
	return true
}

// kept prunes closed or finished links from head's chain and evicts the least-recently-used older
// links when the association exceeds maxAssociationLinks. Under the dispatcher's lock.
func kept(head *connEntry) *connEntry {
	var live []*connEntry
	for link := head; link != nil; link = link.former {
		if link.closed.Load() || link.ended {
			link.peers = nil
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
		victim.peers = nil
		victim.Close()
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

// resolveLink returns the link that carries datagrams to peer. Established peers stay on their
// live link without re-evaluation; new peers are evaluated against all open compatible links under
// the current F5 routeGeneration snapshot (outside v.Lock()) and either share a compatible link or
// open a new bounded link on the association.
func (v *Dispatcher) resolveLink(ctx context.Context, dest, peer net.Destination) (*connEntry, error) {
	var checked []*connEntry
	const maxChecks = maxAssociationLinks * 2

	openTarget := func() net.Destination {
		if peer.IsValid() {
			return peer
		}
		return dest
	}

	for len(checked) < maxChecks {
		v.Lock()
		if v.closed {
			v.Unlock()
			return nil, errClosed()
		}
		v.conn = kept(v.conn)
		if v.conn == nil {
			link, err := v.open(ctx, openTarget(), nil)
			if err == nil {
				link.note(peer)
			}
			v.Unlock()
			return link, err
		}
		if v.rules == nil {
			for link := v.conn; link != nil; link = link.former {
				if !link.closed.Load() && !link.ended && linkCompatibleWithPeer(link, peer) {
					link.touch()
					v.Unlock()
					return link, nil
				}
			}
			link, err := v.open(ctx, openTarget(), v.conn)
			if err == nil {
				link.note(peer)
			}
			v.Unlock()
			return link, err
		}

		// Established peer: stick to its live link without re-evaluation or migration.
		for link := v.conn; link != nil; link = link.former {
			if !link.closed.Load() && !link.ended && link.has(peer) {
				link.touch()
				v.Unlock()
				return link, nil
			}
		}

		var candidates []*connEntry
		for link := v.conn; link != nil; link = link.former {
			if link.closed.Load() || link.ended || link.route == nil || slices.Contains(checked, link) {
				continue
			}
			if !linkCompatibleWithPeer(link, peer) {
				checked = append(checked, link)
				continue
			}
			candidates = append(candidates, link)
		}

		if len(candidates) == 0 {
			link, err := v.open(ctx, openTarget(), v.conn)
			if err == nil {
				link.note(peer)
			}
			v.Unlock()
			return link, err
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
			if v.rules.SharesOutbound(now, link.route, peer, peer) {
				matched = link
				break
			}
		}

		if matched != nil {
			v.Lock()
			if v.closed {
				v.Unlock()
				return nil, errClosed()
			}
			if !matched.closed.Load() && !matched.ended {
				if gen > matched.move {
					matched.move = gen
				}
				matched.note(peer)
				matched.touch()
				v.Unlock()
				return matched, nil
			}
			v.Unlock()
		}
	}

	v.Lock()
	defer v.Unlock()
	if v.closed {
		return nil, errClosed()
	}
	v.conn = kept(v.conn)
	link, err := v.open(ctx, openTarget(), v.conn)
	if err == nil {
		link.note(peer)
	}
	return link, err
}
