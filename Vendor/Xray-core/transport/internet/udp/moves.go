package udp

import (
	"context"

	"github.com/xtls/xray-core/common/net"
	routing_session "github.com/xtls/xray-core/features/routing/session"
)

// Elarni: the datagrams of one association, an app socket behind a proxy inbound, share one link,
// routed once by its first destination. A tunnel that moves to a server with other rules
// (app/router/rule_sets.go) left every later destination of the socket on that link: also one the
// rules in use block or send elsewhere. As for a socket in the TUN (proxy/tun/udp_moves.go), the
// destinations the socket talks to keep their link; the first one it sends to after a move is one
// question to what is in use. Sent the way of the link, it rides it, and the link counts as routed
// under that move; sent another way, it starts the association's new link, which takes the new
// destinations from then, and the link before keeps its own until it ends.

// movingRules is what the core's dispatcher tells of the tunnel's moves (app/dispatcher/flow_route.go).
type movingRules interface {
	Moves() uint64
	InUse(ctx context.Context) (context.Context, uint64)
	SharesOutbound(ctx context.Context, flow *routing_session.FlowRoute, original, target net.Destination) bool
}

const (
	// peerLimit is how many destinations a link remembers as its own; one over it is asked about
	// after every move.
	peerLimit = 1024
	// formerLinks is how many links before the newest an association keeps for their destinations.
	formerLinks = 3
)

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

// kept is the chain of links that starts at head without those that ended, and with the ones
// over the limit ended. Under the dispatcher's lock.
func kept(head *connEntry) *connEntry {
	var first, last *connEntry
	count := 0
	for link := head; link != nil; link = link.former {
		if link.closed.Load() {
			continue
		}
		if count > formerLinks {
			link.Close()
			continue
		}
		count++
		if last == nil {
			first = link
		} else {
			last.former = link
		}
		last = link
	}
	if last != nil {
		last.former = nil
	}
	return first
}

// linkOf is the link the datagram to peer goes by. asked is true when that is a question to the
// rules in use first: the newest link was routed before the tunnel's last move, and the socket
// did not send to peer yet.
func (v *Dispatcher) linkOf(ctx context.Context, dest, peer net.Destination) (link *connEntry, asked bool, err error) {
	v.Lock()
	defer v.Unlock()
	if v.closed {
		return nil, false, errClosed()
	}
	if v.conn = kept(v.conn); v.conn == nil {
		link, err = v.open(ctx, dest, nil)
		if err == nil {
			link.note(peer)
		}
		return link, false, err
	}
	if v.rules == nil {
		return v.conn, false, nil
	}
	for link := v.conn; link != nil; link = link.former {
		if link.has(peer) {
			return link, false, nil
		}
	}
	if v.conn.move == v.rules.Moves() {
		v.conn.note(peer)
		return v.conn, false, nil
	}
	return v.conn, true, nil
}

// settle asks the rules in use, read once, about peer, a new destination of the association whose
// newest link was routed under an earlier move. It is asked outside the lock: the answer may wait
// for that link's routing, and for a name.
func (v *Dispatcher) settle(ctx context.Context, link *connEntry, peer net.Destination) error {
	seen := v.rules.Moves()
	now, _ := v.rules.InUse(ctx)
	same := v.rules.SharesOutbound(now, link.route, peer, peer)
	v.Lock()
	defer v.Unlock()
	if v.closed || v.conn != link || link.closed.Load() {
		return nil
	}
	if same {
		// As a socket opened under these rules: its later destinations ride the link unasked.
		if seen > link.move {
			link.move = seen
		}
		link.note(peer)
		return nil
	}
	next, err := v.open(ctx, peer, link)
	if err != nil {
		return err
	}
	next.note(peer)
	return nil
}
