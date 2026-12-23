package tun

import (
	"context"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

// Elarni: on Android, per-app rules route the flows of a UDP socket by the app that owns the socket,
// which is asked for as the first datagram arrives. The flows outlive the socket by the idle timeout,
// and its port is free for any app as soon as it closes, so datagrams from the same port need not be
// the same app's. A new peer, any peer after a pause, and every further query of a DNS flow therefore
// wait until the owner is asked for again; when it is another app, or no longer known, the flows end
// and the datagram starts a new one with an owner and a route of its own. A socket that keeps sending
// has its owner asked for as often, but nothing waits for that answer.

// ownerPause is how long the answer to who owns a socket holds: after a pause as long its datagrams
// wait for the next one.
const ownerPause = time.Second

var coreStarted = time.Now()

// uptime is what the ages here are measured by: monotonic time, as the device's clock may be set back.
func (u *udpConnectionHandler) uptime() int64 {
	now := time.Now
	if u.clock != nil {
		now = u.clock
	}
	return int64(now().Sub(coreStarted))
}

// mayHaveNewOwner reports whether the socket whose newest flow c is has paused so long that its owner
// is asked for again; never where owners are not looked up as flows arrive.
func (c *udpConn) mayHaveNewOwner() bool {
	return c.owner != nil && time.Duration(c.handler.uptime()-c.heard.Load()) >= ownerPause
}

// asksOwnerLocked reports whether a datagram for the peer of own waits until the owner of the socket,
// whose newest flow is head, is asked for: after a pause, and behind datagrams that wait for it already.
// u is locked, for reading at least.
func (u *udpConnectionHandler) asksOwnerLocked(head *udpConn, own udpFlowKey) bool {
	if head.mayHaveNewOwner() {
		return true
	}
	entry := u.pending[own]
	return entry != nil && entry.established
}

// stillOwned notes that the socket whose newest flow c is has sent something and still is its owner's.
func (c *udpConn) stillOwned() {
	if c.owner != nil {
		now := c.handler.uptime()
		c.heard.Store(now)
		c.asked.Store(now)
	}
}

// hear notes that the socket whose newest flow c is has sent something to dst, and has its owner asked
// for beside it when the last answer is too old.
func (u *udpConnectionHandler) hear(c *udpConn, src, dst net.Destination) {
	if c.owner == nil {
		return
	}
	now := u.uptime()
	c.heard.Store(now)
	if asked := c.asked.Load(); time.Duration(now-asked) >= ownerPause && c.asked.CompareAndSwap(asked, now) {
		go u.endFlowsOfFormerOwner(c.key, src, dst)
	}
}

// joinOwned hands a DNS query to the flow with key once the app that sent it is known to own that flow,
// else to a new one. Queries that come before that is known wait with it, as many as a flow may hold.
func (u *udpConnectionHandler) joinOwned(key udpFlowKey, src, dst net.Destination, data *buf.Buffer) {
	u.Lock()
	defer u.Unlock()
	if entry := u.pending[key]; !u.closed && entry != nil && !entry.full() {
		entry.held = append(entry.held, data)
		return
	} else if u.closed || entry != nil || u.socketPending[src] >= maxPendingPerSocket {
		data.Release()
		return
	}
	if u.pending == nil {
		u.pending = make(map[udpFlowKey]*pendingPeer)
	}
	if u.socketPending == nil {
		u.socketPending = make(map[net.Destination]int)
	}
	entry := &pendingPeer{held: []*buf.Buffer{data}, established: true}
	u.pending[key] = entry
	u.socketPending[src]++
	go func() {
		if !u.askSender(key, key, src, dst, entry) {
			return
		}
		u.Lock()
		defer u.Unlock()
		if u.closed || u.pending[key] != entry {
			return
		}
		for _, b := range u.takePendingLocked(key, src, entry) {
			u.place(key, src, dst, b)
		}
	}()
}

// askSender has the app asked for that sends what waits in entry from src to dst, and ends the flows of
// a former owner of its socket; again before what waits is handed on, when the answer is a pause old by
// then. When it is another app now, what waits may be of either: it is dropped, and askSender is false.
// An answer that itself took a pause is asked for anew.
func (u *udpConnectionHandler) askSender(key, own udpFlowKey, src, dst net.Destination, entry *pendingPeer) bool {
	for entry.asked == 0 || entry.sender != nil && time.Duration(u.uptime()-entry.asked) >= ownerPause {
		first, asked := entry.asked == 0, u.uptime()
		sender := u.endFlowsOfFormerOwner(key, src, dst)
		if !first && sender != nil && !sender.Same(entry.sender) {
			u.Lock()
			defer u.Unlock()
			if !u.closed && u.pending[own] == entry {
				held := u.takePendingLocked(own, src, entry)
				errors.LogInfo(context.Background(), "drop ", len(held), " udp to ", dst.NetAddr(), " from ", src.NetAddr(), " > the socket changed hands")
				buf.ReleaseMulti(held)
			}
			return false
		}
		entry.sender, entry.asked = sender, asked
	}
	return true
}

// ownerOf starts the lookup of the owner of a flow from src to dst; nil where flows have none.
func (u *udpConnectionHandler) ownerOf(src, dst net.Destination) *net.SocketOwner {
	if u.owner == nil {
		return nil
	}
	return u.owner(src, dst)
}

// endFlowsOfFormerOwner ends the flows with key unless the app that sends from src to dst now owns
// them, and returns that app; nil when no rule matches apps. It waits for the lookup of that app, so u
// must not be locked.
func (u *udpConnectionHandler) endFlowsOfFormerOwner(key udpFlowKey, src, dst net.Destination) *net.SocketOwner {
	u.RLock()
	newest := u.udpConns[key]
	u.RUnlock()
	owner := u.ownerOf(src, dst)
	if owner == nil {
		return nil
	}
	for newest != nil && newest.owner != nil {
		if owner.Same(newest.owner) {
			newest.stillOwned()
			return owner
		}
		u.Lock()
		if u.udpConns[key] == newest {
			u.endFlowsLocked(key)
		}
		newest = u.udpConns[key]
		u.Unlock()
	}
	return owner
}

// endFlowsLocked ends every flow with key; u is locked.
func (u *udpConnectionHandler) endFlowsLocked(key udpFlowKey) {
	conn := u.udpConns[key]
	delete(u.udpConns, key)
	for conn != nil {
		next := conn.former.Load()
		conn.evict()
		conn = next
	}
}
