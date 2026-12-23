package dispatcher

import (
	"maps"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/net"
)

// Elarni: a UDP flow ends after an idle period that is shorter than some QUIC idle timeouts. The
// connection's next packet starts a new flow, but it has a short header and no name, so the flow was
// routed by its address alone and could leave through another outbound than the connection used.
// The name sniffed from the Initial packet is kept for the same pair of sockets.

const (
	quicNameLifetime = 10 * time.Minute
	quicNameLimit    = 1024
)

type quicNameKey struct{ source, target net.Destination }

type quicName struct {
	domain  string
	expires time.Time
}

type quicNames struct {
	sync.Mutex
	names map[quicNameKey]quicName
}

func (q *quicNames) remember(source, target net.Destination, domain string) {
	if !source.IsValid() || target.Network != net.Network_UDP {
		return
	}
	now := time.Now()
	q.Lock()
	defer q.Unlock()
	if q.names == nil {
		q.names = make(map[quicNameKey]quicName)
	}
	if len(q.names) >= quicNameLimit {
		var quietest quicNameKey
		var expires time.Time
		for key, name := range q.names {
			if now.After(name.expires) {
				delete(q.names, key)
			} else if expires.IsZero() || name.expires.Before(expires) {
				quietest, expires = key, name.expires
			}
		}
		if len(q.names) >= quicNameLimit {
			delete(q.names, quietest)
		}
	}
	q.names[quicNameKey{source, target}] = quicName{domain, now.Add(quicNameLifetime)}
}

// recall returns the name of the QUIC connection between the two sockets, and keeps it for the
// flow that starts now.
func (q *quicNames) recall(source, target net.Destination) string {
	if !source.IsValid() || target.Network != net.Network_UDP {
		return ""
	}
	now := time.Now()
	key := quicNameKey{source, target}
	q.Lock()
	defer q.Unlock()
	name, found := q.names[key]
	if !found {
		return ""
	}
	if now.After(name.expires) {
		delete(q.names, key)
		return ""
	}
	name.expires = now.Add(quicNameLifetime)
	q.names[key] = name
	return name.domain
}

func (q *quicNames) reset() {
	q.Lock()
	q.names = nil
	q.Unlock()
}

// TakeQUICNames gives d the names of the QUIC connections previous knows, its expired ones too, each for a
// lifetime from now. A switch of the tunnel's core calls it after d starts, which clears d's names: the apps'
// connections go on through the new core with short headers.
func (d *DefaultDispatcher) TakeQUICNames(previous *DefaultDispatcher) {
	previous.quic.Lock()
	names := maps.Clone(previous.quic.names)
	previous.quic.Unlock()
	if names == nil {
		names = make(map[quicNameKey]quicName)
	}
	expires := time.Now().Add(quicNameLifetime)
	for key, name := range names {
		names[key] = quicName{name.domain, expires}
	}
	d.quic.Lock()
	defer d.quic.Unlock()
	// What d learnt since it started is newer for the same sockets; its other names stay while there is room, as
	// its listeners serve before this runs and the names of previous are the ones that must not be lost.
	for key, name := range d.quic.names {
		if _, known := names[key]; known || len(names) < quicNameLimit {
			names[key] = name
		}
	}
	d.quic.names = names
}
