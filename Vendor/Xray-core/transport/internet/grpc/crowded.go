package grpc

import (
	"context"
	"slices"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"google.golang.org/grpc/connectivity"
)

// Elarni: all flows to a server shared one connection and so one congestion window, which on a lossy or long path
// carries a fraction of the line: four downloads got 39 Mbit/s of 100 at 300 ms and 1 % loss. New flows get another
// connection once every one in the pool carries crowded downloads, on a long path (see longPath). Nothing else opens
// one, for a censor sees each. A flow never moves, so downloads that all start together stay on one. maxConnections
// limits only these: beside connections that a network change or a freeze left with their flows, the one that takes
// over is always dialed.
const (
	maxConnections = 3
	crowded        = 2
)

// A flow is a download while it has received bulkBytes over at least bulkAfter without a pause of bulkPause. The time
// keeps pages out, whose files arrive at once, and the pause the connections that a browser keeps to a site.
const (
	bulkBytes = 256 << 10
	bulkPause = 2 * time.Second
)

var bulkAfter = 3 * time.Second

// bulkFlow is what a flow received since its latest pause. One goroutine calls received.
type bulkFlow struct {
	started, latest atomic.Int64 // UnixNano
	bytes           atomic.Int64
}

func (f *bulkFlow) received(n int, at time.Time) {
	now := at.UnixNano()
	if now-f.latest.Load() >= int64(bulkPause) {
		f.started.Store(now)
		f.bytes.Store(0)
	}
	f.latest.Store(now)
	f.bytes.Add(int64(n))
}

func (f *bulkFlow) bulk(at time.Time) bool {
	started, latest := f.started.Load(), f.latest.Load()
	return f.bytes.Load() >= bulkBytes && latest-started >= int64(bulkAfter) && at.UnixNano()-latest < int64(bulkPause)
}

// newFlow counts another flow on c until end is called.
func (c *client) newFlow() (flow *bulkFlow, end func()) {
	flow = &bulkFlow{}
	c.flowsMu.Lock()
	defer c.flowsMu.Unlock()
	if c.flows == nil {
		c.flows = make(map[*bulkFlow]struct{})
	}
	c.flows[flow] = struct{}{}
	return flow, func() {
		c.flowsMu.Lock()
		delete(c.flows, flow)
		c.flowsMu.Unlock()
		c.release()
	}
}

// downloads counts the flows of c that are downloads now.
func (c *client) downloads(now time.Time) (n int) {
	c.flowsMu.Lock()
	defer c.flowsMu.Unlock()
	for flow := range c.flows {
		if flow.bulk(now) {
			n++
		}
	}
	return n
}

// usable reports whether c, which is not the first of its pool, takes flows. One that lost its connection does not:
// it would dial for a flow that needs no other connection.
func (c *client) usable() bool { return c.GetState() == connectivity.Ready && !c.doubt.Frozen() }

// pool returns the connections for dest, the first one first. It needs d.mu.
func (d *dialer) pool(dest net.Destination) []*client {
	var pool []*client
	if first := d.clients[dest]; first != nil {
		pool = append(pool, first)
	}
	return append(pool, d.more[dest]...)
}

// leastLoaded returns the connection for a new flow to dest: first, the one every flow gets, unless it is crowded.
// Then it is the one with the fewest downloads, and if that is crowded too, another one is dialed on a long path for the
// flows to come. It needs d.mu, and returns what it took out of the pool, for closeIdle without it.
func (d *dialer) leastLoaded(ctx context.Context, dest net.Destination, first *client) (least *client, removed []*client) {
	now := time.Now()
	least, load := first, first.downloads(now)
	if load < crowded {
		return first, nil
	}
	d.more[dest] = slices.DeleteFunc(d.more[dest], func(c *client) bool {
		if c.usable() {
			if n := c.downloads(now); n < load {
				least, load = c, n
			}
			return false
		}
		d.retireLocked(c)
		removed = append(removed, c)
		return true
	})
	if load >= crowded && d.connectionsLocked(dest) < maxConnections && d.longPath(dest) && d.widenings[dest].Allow() {
		errors.LogDebug(ctx, "dialing another gRPC connection to ", dest, ": each has ", load, " downloads or more")
		go d.connect(withOwnOutbounds(ctx), dest, func(fresh *client) bool {
			if d.clients[dest] != first {
				return false // a network change or a freeze came between
			}
			d.more[dest] = append(d.more[dest], fresh)
			return true
		})
	}
	return least, removed
}

// longPath reports whether another connection to dest is worth its cost (see internet.AnotherCarrierRoundTrip). The
// shortest dial of the pool counts: a lost SYN or a name lookup makes one look longer. It needs d.mu.
func (d *dialer) longPath(dest net.Destination) bool {
	var least time.Duration
	for _, c := range d.pool(dest) {
		if roundTrip := time.Duration(c.roundTrip.Load()); roundTrip > 0 && (least == 0 || roundTrip < least) {
			least = roundTrip
		}
	}
	return least >= internet.AnotherCarrierRoundTrip
}

// connectionsLocked counts the connections to dest, with those that only carry their flows to the end or are being
// dialed, and without those of probes.
func (d *dialer) connectionsLocked(dest net.Destination) int {
	n := len(d.pool(dest))
	for c := range d.retired {
		if c.dest == dest && c.doubt != nil {
			n++
		}
	}
	return n
}

// spareLocked takes a usable connection beside the first one out of the pool for dest, nil if there is none.
func (d *dialer) spareLocked(dest net.Destination) *client {
	i := slices.IndexFunc(d.more[dest], (*client).usable)
	if i < 0 {
		return nil
	}
	spare := d.more[dest][i]
	d.more[dest] = slices.Delete(d.more[dest], i, i+1)
	return spare
}

// retireLocked leaves c, which is out of the pool, to its flows.
func (d *dialer) retireLocked(c *client) {
	c.retired.Store(true)
	d.retired[c] = struct{}{}
}

// closeIdle ends the watch of a retired connection, and the connection itself if it has no flows.
func (c *client) closeIdle() {
	c.doubt.Stop()
	if c.streams.Load() == 0 {
		c.closeAndForget()
	}
}

// connect dials another connection to dest and has pool, called with d.mu held, put it to use once it is up. It is
// closed if pool returns false.
func (d *dialer) connect(ctx context.Context, dest net.Destination, pool func(*client) bool) error {
	fresh, err := d.newClient(ctx, dest, false, nil)
	if err != nil {
		return err
	}
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return fresh.Close()
	}
	d.retired[fresh] = struct{}{} // until it is up: Close finds it there
	d.mu.Unlock()
	if !fresh.connected(d.ctx, replaceBound) {
		fresh.closeAndForget()
		return errors.New("no answer to a new gRPC connection")
	}
	d.mu.Lock()
	used := !d.closed && pool(fresh)
	if used {
		delete(d.retired, fresh)
	}
	d.mu.Unlock()
	if !used {
		fresh.closeAndForget()
	}
	return nil
}
