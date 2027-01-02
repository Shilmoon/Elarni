package dispatcher

import (
	"context"
	"slices"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

// Elarni: iOS ends the extension, and with it every connection, once it takes 50 MiB. Shortly before that libXray ends
// the connections that no app has used for the longest time. An app takes it as a server that closed an idle
// connection, and opens a new one when it needs one.

// OnOpen is called for each connection that the router routed, before its outbound gets it, with the connection's
// context. The outbound gets it once OnOpen returns.
var OnOpen atomic.Pointer[func(ctx context.Context)]

// CloseIdlest ends up to n open connections that had no traffic for at least idleFor, those that have waited longest
// first. It only takes those of an app, which came in through one of inbounds, and leaves DNS alone, as well as
// connections whose traffic it does not know. It returns how many it ended, and wait, which returns when their
// outbounds are done with them.
func (d *DefaultDispatcher) CloseIdlest(n int, idleFor time.Duration, inbounds ...string) (ended int, wait func()) {
	type idle struct {
		connection *openConnection
		since      time.Time
	}
	var found []idle
	latest := time.Now().Add(-idleFor)
	for _, connection := range d.open.list() {
		if !OfApp(connection.link.Inbound, connection.link.Outbound, inbounds) {
			continue
		}
		if since, ok := connection.activity.Last(); ok && !since.After(latest) {
			found = append(found, idle{connection, since})
		}
	}
	slices.SortFunc(found, func(a, b idle) int { return a.since.Compare(b.since) })

	d.rerouting.Lock()
	var closed []*openConnection
	for _, idle := range found {
		if len(closed) == n {
			break
		}
		if since, _ := idle.connection.activity.Last(); idle.connection.ended || !since.Equal(idle.since) {
			continue // or it had traffic meanwhile
		}
		idle.connection.ended = true
		closed = append(closed, idle.connection)
	}
	d.rerouting.Unlock()
	for _, connection := range closed {
		connection.end() // without the lock: it may take long
	}
	return len(closed), func() { waitGone(closed, movedOutboundWait) }
}

// EndPart, where it is set, tells how many of the left connections of a stopping core may end at once. Each one takes
// more memory while it ends, and 380 together took an iPhone's extension past its limit.
var EndPart atomic.Pointer[func(left int) int]

// endPartWait bounds how long the next part waits for the last one, and endAllWait how long all of them do: outbounds
// that are stuck must not hold up the stop.
const (
	endPartWait = 100 * time.Millisecond
	endAllWait  = time.Second
)

// EndAll ends every connection before the core stops, in parts where EndPart asks for that. From then on it refuses
// new ones, as the apps connect again at once and each would end with the core a moment later.
func (d *DefaultDispatcher) EndAll() {
	d.stopping.Store(true)
	d.endOpenConnections()
}

// endInParts ends connections that are marked as ended.
func endInParts(connections []*openConnection) {
	part, latest := EndPart.Load(), time.Now().Add(endAllWait)
	for len(connections) > 0 {
		n := len(connections)
		if part != nil {
			n = min(n, max(1, (*part)(n)))
		}
		for _, connection := range connections[:n] {
			connection.end()
		}
		if part != nil {
			waitGone(connections[:n], min(endPartWait, time.Until(latest)))
		}
		connections = connections[n:]
	}
}

// OfApp reports whether a connection came in through one of inbounds and is not DNS. The core's own check of IPv6
// (proxy/dns) has the tag of an inbound too, but no source.
func OfApp(inbound *session.Inbound, ob *session.Outbound, inbounds []string) bool {
	return inbound != nil && ob != nil && inbound.Source.IsValid() && slices.Contains(inbounds, inbound.Tag) && !isDNS(ob.OriginalTarget) && !isDNS(ob.Target)
}

func isDNS(target net.Destination) bool { return target.Port == 53 || target.Port == 853 }
