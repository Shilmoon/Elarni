package dispatcher

import (
	"slices"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/net"
)

// Elarni: iOS ends the extension, and with it every connection, once it takes 50 MiB. Shortly before that libXray ends
// the connections that no app has used for the longest time. An app takes it as a server that closed an idle
// connection, and opens a new one when it needs one.

// OnOpen is called for each connection that the router routed, before its outbound gets it. It must not block.
var OnOpen atomic.Pointer[func()]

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
		inbound, ob := connection.link.Inbound, connection.link.Outbound
		if inbound == nil || ob == nil || !slices.Contains(inbounds, inbound.Tag) || isDNS(ob.OriginalTarget) || isDNS(ob.Target) {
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
	return len(closed), func() { waitGone(closed) }
}

func isDNS(target net.Destination) bool { return target.Port == 53 || target.Port == 853 }
