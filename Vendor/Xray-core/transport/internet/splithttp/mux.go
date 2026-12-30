package splithttp

import (
	"context"
	"crypto/rand"
	"math"
	"math/big"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal/done"
	"github.com/xtls/xray-core/transport/internet"
)

type XmuxConn interface {
	IsClosed() bool
}

type XmuxClient struct {
	XmuxConn     XmuxConn
	Running      atomic.Int32
	holds        atomic.Int32 // posts and upload loops; not counted against maxConcurrency
	leftUsage    int32
	LeftRequests atomic.Int32
	UnreusableAt time.Time
	NotUsed      atomic.Bool

	// Download activity. A connection busy with bulk data has a full send queue
	// at the server, and a new stream on it waits for that queue to drain.
	windowStart atomic.Int64
	windowBytes atomic.Int64
	busyUntil   atomic.Int64

	realtime bool      // carries UDP flows only
	taken    time.Time // when a flow got it last

	closeOnce sync.Once
	onClose   func()
}

// frozen reports whether the connection stopped passing packets, where the transport can tell.
func (c *XmuxClient) frozen() bool {
	f, ok := c.XmuxConn.(interface{ frozen() bool })
	return ok && f.frozen()
}

// warm reports whether the connection is up, or dialed ahead and waiting, where the
// transport can tell.
func (c *XmuxClient) warm() bool {
	w, ok := c.XmuxConn.(interface{ warm() bool })
	return !ok || w.warm()
}

// answered is warm, but for a connection dialed with 0-RTT only once its server answered.
func (c *XmuxClient) answered() bool {
	if a, ok := c.XmuxConn.(interface{ answered() bool }); ok {
		return a.answered()
	}
	return c.warm()
}

// roundTrip returns the round trip to the server, 0 where the transport does not know it.
func (c *XmuxClient) roundTrip() time.Duration {
	r, ok := c.XmuxConn.(interface{ roundTrip() time.Duration })
	if !ok {
		return 0
	}
	return r.roundTrip()
}

const (
	busyWindow = time.Second
	busyBytes  = 64 << 10
)

// Elarni: of the flows that start within together of each other one opens the pool's next connection. If that does not
// come up, as when a censor blocks new connections and leaves the old ones, no other flow tries for openPause: they
// take the one that is up, also a busy one once the new one closed or has been dialing for openBound.
const (
	together  = 250 * time.Millisecond
	openPause = time.Minute
	openBound = 3 * time.Second // three round trips on a slow path, one packet lost
)

// noteDownload records n downloaded bytes. Races between readers only blur the
// count, which is a heuristic anyway.
func (c *XmuxClient) noteDownload(n int, now time.Time) {
	t := now.UnixNano()
	if t-c.windowStart.Load() >= int64(busyWindow) {
		c.windowStart.Store(t)
		c.windowBytes.Store(0)
	}
	if c.windowBytes.Add(int64(n)) >= busyBytes {
		c.busyUntil.Store(t + int64(busyWindow))
	}
}

func (c *XmuxClient) busy(now time.Time) bool {
	return now.UnixNano() < c.busyUntil.Load()
}

func (c *XmuxClient) AddRunning() {
	c.Running.Add(1)
}

func (c *XmuxClient) DoneRunning() {
	c.Running.Add(-1)
	c.maybeClose()
}

// hold keeps the connection open until release, even once XMUX retires it: over
// HTTP/3 the close ends the requests still in flight on it.
func (c *XmuxClient) hold() {
	if c != nil {
		c.holds.Add(1)
	}
}

func (c *XmuxClient) release() {
	if c != nil {
		c.holds.Add(-1)
		c.maybeClose()
	}
}

// close the XmuxConn if it is not used and has no running requests
func (c *XmuxClient) maybeClose() {
	if c.NotUsed.Load() && c.Running.Load() <= 0 && c.holds.Load() <= 0 {
		c.closeNow()
	}
}

func (c *XmuxClient) closeNow() {
	c.closeOnce.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
		common.Close(c.XmuxConn)
	})
}

type XmuxManager struct {
	xmuxConfig  *XmuxConfig
	concurrency int32
	connections int32
	newConnFunc func() XmuxConn
	xmuxClients []*XmuxClient
	// Elarni (1.5): retired/rotated clients still draining active sessions stay tracked here
	// until they close, so the dialer's Close closes them immediately on core Stop.
	retiredMu sync.Mutex
	retired   map[*XmuxClient]struct{}

	// sessionLimit caps the sessions per connection when the transport has a stream
	// limit that waiting requests would run into (HTTP/3); 0 means none.
	sessionLimit int32
	// preDial starts a connection's handshake without a request, or returns nil
	// where the transport cannot.
	preDial func(context.Context, XmuxConn) *done.Instance

	// opening is the connection that a flow opened last beside one that was up, nil once it is up too.
	opening  *XmuxClient
	openedAt time.Time

	// Elarni: replacement spaces the connections that take over from frozen ones.
	replacement internet.CarrierReplacement
}

func NewXmuxManager(xmuxConfig *XmuxConfig, newConnFunc func() XmuxConn) *XmuxManager {
	return &XmuxManager{
		xmuxConfig:  xmuxConfig,
		concurrency: xmuxConfig.GetNormalizedMaxConcurrency().rand(),
		connections: xmuxConfig.GetNormalizedMaxConnections().rand(),
		newConnFunc: newConnFunc,
		xmuxClients: make([]*XmuxClient, 0),
	}
}

func (m *XmuxManager) trackRetired(c *XmuxClient) {
	m.retiredMu.Lock()
	if m.retired == nil {
		m.retired = make(map[*XmuxClient]struct{})
	}
	m.retired[c] = struct{}{}
	m.retiredMu.Unlock()
}

func (m *XmuxManager) untrackRetired(c *XmuxClient) {
	m.retiredMu.Lock()
	delete(m.retired, c)
	m.retiredMu.Unlock()
}

func (m *XmuxManager) takeRetired() []*XmuxClient {
	m.retiredMu.Lock()
	defer m.retiredMu.Unlock()
	if len(m.retired) == 0 {
		return nil
	}
	clients := make([]*XmuxClient, 0, len(m.retired))
	for c := range m.retired {
		clients = append(clients, c)
	}
	clear(m.retired)
	return clients
}

// detachClients takes every client out of the manager and returns them, the retired ones too.
func (m *XmuxManager) detachClients() []*XmuxClient {
	clients := append(m.xmuxClients, m.takeRetired()...)
	m.xmuxClients = nil
	return clients
}

func closeXmuxClients(clients []*XmuxClient) {
	for _, xmuxClient := range clients {
		xmuxClient.NotUsed.Store(true)
		xmuxClient.closeNow()
	}
}

func (m *XmuxManager) newXmuxClient(realtime bool) *XmuxClient {
	xmuxClient := &XmuxClient{
		XmuxConn:  m.newConnFunc(),
		leftUsage: -1,
		realtime:  realtime,
		taken:     time.Now(),
	}
	xmuxClient.onClose = func() {
		m.untrackRetired(xmuxClient)
	}
	if x := m.xmuxConfig.GetNormalizedCMaxReuseTimes().rand(); x > 0 {
		xmuxClient.leftUsage = x - 1
	}
	xmuxClient.LeftRequests.Store(math.MaxInt32)
	if x := m.xmuxConfig.GetNormalizedHMaxRequestTimes().rand(); x > 0 {
		xmuxClient.LeftRequests.Store(x)
	}
	if x := m.xmuxConfig.GetNormalizedHMaxReusableSecs().rand(); x > 0 {
		xmuxClient.UnreusableAt = time.Now().Add(time.Duration(x) * time.Second)
	}
	m.xmuxClients = append(m.xmuxClients, xmuxClient)
	return xmuxClient
}

// realtimeStream reports whether ctx dials for a UDP flow other than QUIC.
func realtimeStream(ctx context.Context) bool {
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 {
		return false
	}
	target := outbounds[len(outbounds)-1].Target
	return target.Network == net.Network_UDP && target.Port != 443
}

func (m *XmuxManager) GetXmuxClient(ctx context.Context) *XmuxClient { // when locking
	xmuxClient, removed := m.getXmuxClient(ctx, true)
	closeUnused(removed)
	return xmuxClient
}

// holdXmuxClient returns a client held until the caller releases it, so another
// dial cannot retire and close it before the caller's session starts running.
// It also returns the clients it took out of use, for closeUnused once the caller
// let go of the dialer's mu.
func (m *XmuxManager) holdXmuxClient(ctx context.Context) (xmuxClient *XmuxClient, removed []*XmuxClient) {
	xmuxClient, removed = m.getXmuxClient(ctx, true)
	xmuxClient.hold()
	return xmuxClient, removed
}

func (m *XmuxManager) GetExistingXmuxClient(ctx context.Context) *XmuxClient {
	xmuxClient, removed := m.getXmuxClient(ctx, false)
	closeUnused(removed)
	return xmuxClient
}

// getXmuxClient returns a client for a new session, and the clients it took out of use, which the
// caller passes to closeUnused. Elarni: they used to be closed here, under the dialer's mu.
func (m *XmuxManager) getXmuxClient(ctx context.Context, create bool) (_ *XmuxClient, removed []*XmuxClient) {
	for i := 0; i < len(m.xmuxClients); {
		xmuxClient := m.xmuxClients[i]
		if xmuxClient.XmuxConn.IsClosed() ||
			xmuxClient.leftUsage == 0 ||
			xmuxClient.LeftRequests.Load() <= 0 ||
			(xmuxClient.UnreusableAt != time.Time{} && time.Now().After(xmuxClient.UnreusableAt)) {
			errors.LogDebug(ctx, "XMUX: removing xmuxClient, IsClosed() = ", xmuxClient.XmuxConn.IsClosed(),
				", Running = ", xmuxClient.Running.Load(),
				", leftUsage = ", xmuxClient.leftUsage,
				", LeftRequests = ", xmuxClient.LeftRequests.Load(),
				", UnreusableAt = ", xmuxClient.UnreusableAt)
			removed = append(removed, m.remove(xmuxClient))
		} else {
			i++
		}
	}

	// UDP flows (calls, games, DNS) get connections of their own, one of
	// maxConnections when it is set, because a download sharing their connection
	// keeps up to its HTTP/2 window, megabytes, queued at the server in front of them.
	realtime := realtimeStream(ctx)
	pool, connections := m.xmuxClients, m.connections
	if connections != 1 {
		pool = nil
		for _, xmuxClient := range m.xmuxClients {
			if xmuxClient.realtime == realtime {
				pool = append(pool, xmuxClient)
			}
		}
		if connections > 1 {
			if realtime {
				connections = 1
			} else {
				connections--
			}
		}
	}

	if len(pool) == 0 {
		if !create {
			return nil, removed
		}
		errors.LogDebug(ctx, "XMUX: creating xmuxClient because xmuxClients is empty, realtime = ", realtime)
		return m.newXmuxClient(realtime), removed
	}

	// Elarni: new sessions keep off connections that stopped passing packets. Those keep their places in the pool,
	// for they may be heard again, until another one is up and, if their leaving makes room for a dial, that may start.
	add, replacing := m.newXmuxClient, false
	passing := slices.DeleteFunc(slices.Clone(pool), (*XmuxClient).frozen)
	if len(passing) < len(pool) {
		add, replacing = m.newReplacement, true
	}
	if len(passing) == 0 {
		if create && m.replacement.Allow() {
			errors.LogDebug(ctx, "XMUX: creating xmuxClient because no connection passes packets, xmuxClients = ", len(pool), ", realtime = ", realtime)
			return add(realtime), removed
		}
	} else if len(passing) < len(pool) {
		room := len(passing) < int(connections)
		if create && slices.ContainsFunc(passing, (*XmuxClient).warm) && (!room || m.replacement.Allow()) {
			for _, xmuxClient := range slices.Clone(pool) { // pool may be m.xmuxClients, which remove changes
				if !slices.Contains(passing, xmuxClient) {
					removed = append(removed, m.remove(xmuxClient))
				}
			}
		} else {
			connections = min(connections, int32(len(passing)))
		}
		pool = passing
	}

	limit := m.concurrency
	if m.sessionLimit > 0 && (limit <= 0 || limit > m.sessionLimit) {
		limit = m.sessionLimit
	}
	xmuxClients := make([]*XmuxClient, 0)
	if limit > 0 {
		for _, xmuxClient := range pool {
			if xmuxClient.Running.Load() < limit {
				xmuxClients = append(xmuxClients, xmuxClient)
			}
		}
	} else {
		xmuxClients = pool
	}

	// Keep new streams off connections that are busy downloading, if any other is
	// free, then off ones that still need a handshake.
	now := time.Now()
	quiet := func(c *XmuxClient) bool { return !c.busy(now) }
	candidates := preferred(xmuxClients, quiet)
	up := preferred(candidates, (*XmuxClient).warm)
	free := len(up) > 0 && quiet(up[0]) && up[0].warm()
	room := create && connections > 0 && len(pool) < int(connections)

	// Elarni: beside is whether another connection is up, busy or not. While the one opened last does not come up,
	// flows take that.
	standing := preferred(xmuxClients, (*XmuxClient).answered)
	beside := !replacing && connections > 0 && len(standing) > 0 && standing[0].answered()
	if m.opening != nil && (m.opening.answered() || m.opening.windowStart.Load() > m.openedAt.UnixNano()) {
		m.opening = nil
	}
	waited := now.Sub(m.openedAt)
	if beside && m.opening != nil && waited < openPause && (waited >= openBound || m.opening.XmuxConn.IsClosed()) {
		return pick(preferred(standing, quiet), now), removed
	}
	take := func(from []*XmuxClient) (*XmuxClient, []*XmuxClient) {
		picked := pick(from, now)
		if beside && !picked.answered() && (m.opening == nil || waited >= openPause) {
			m.opening, m.openedAt = picked, now
		}
		return picked, removed
	}

	// Elarni: a flow takes a warm connection, if one is free. Of several that start together the second one opens
	// another connection on a long path, or all of them would share the congestion window of the first.
	if free && !replacing {
		cold := slices.IndexFunc(candidates, func(c *XmuxClient) bool { return !c.warm() })
		if !create || (cold < 0 && !room) || !m.longPath() || (m.opening != nil && waited < openPause) ||
			slices.ContainsFunc(up, func(c *XmuxClient) bool { return now.Sub(c.taken) >= together }) {
			return take(up)
		}
		if cold < 0 {
			errors.LogDebug(ctx, "XMUX: creating xmuxClient for flows that start together, xmuxClients = ", len(pool), ", realtime = ", realtime)
			m.opening = add(realtime)
		} else {
			m.opening = pick(candidates[cold:cold+1], now)
		}
		m.openedAt = now
		return m.opening, removed
	}

	if room {
		errors.LogDebug(ctx, "XMUX: creating xmuxClient because maxConnections was not hit, xmuxClients = ", len(pool), ", realtime = ", realtime)
		fresh := add(realtime)
		if beside {
			m.opening, m.openedAt = fresh, now
		}
		// The flow takes a warm connection, if one is free, while the replacement of a frozen one does its handshake.
		if free && m.preDial != nil && m.preDial(ctx, fresh.XmuxConn) != nil {
			return pick(up, now), removed
		}
		return fresh, removed
	}

	if len(xmuxClients) == 0 {
		if !create {
			return nil, removed
		}
		errors.LogDebug(ctx, "XMUX: creating xmuxClient because maxConcurrency was hit, xmuxClients = ", len(pool), ", realtime = ", realtime)
		return add(realtime), removed
	}
	return take(up)
}

// longPath reports whether another connection is worth its cost (see internet.AnotherCarrierRoundTrip). The shortest
// round trip of the pool counts: a lost SYN or a name lookup makes one look longer.
func (m *XmuxManager) longPath() bool {
	var least time.Duration
	for _, c := range m.xmuxClients {
		if roundTrip := c.roundTrip(); roundTrip > 0 && (least == 0 || roundTrip < least) {
			least = roundTrip
		}
	}
	return least >= internet.AnotherCarrierRoundTrip
}

// newReplacement is newXmuxClient beside a connection that stopped passing packets.
func (m *XmuxManager) newReplacement(realtime bool) *XmuxClient {
	xmuxClient := m.newXmuxClient(realtime)
	if p, ok := xmuxClient.XmuxConn.(interface{ persist() }); ok {
		p.persist()
	}
	return xmuxClient
}

// remove takes xmuxClient out of use for new sessions.
func (m *XmuxManager) remove(xmuxClient *XmuxClient) *XmuxClient {
	m.trackRetired(xmuxClient) // Elarni: before NotUsed, which lets the last session close and untrack it
	xmuxClient.NotUsed.Store(true)
	m.xmuxClients = slices.DeleteFunc(m.xmuxClients, func(c *XmuxClient) bool { return c == xmuxClient })
	return xmuxClient
}

// preferred returns the clients that pass keep, or all of them if none does.
func preferred(clients []*XmuxClient, keep func(*XmuxClient) bool) []*XmuxClient {
	var kept []*XmuxClient
	for _, c := range clients {
		if keep(c) {
			kept = append(kept, c)
		}
	}
	if len(kept) == 0 {
		return clients
	}
	return kept
}

func pick(xmuxClients []*XmuxClient, now time.Time) *XmuxClient {
	i, _ := rand.Int(rand.Reader, big.NewInt(int64(len(xmuxClients))))
	xmuxClient := xmuxClients[i.Int64()]
	xmuxClient.taken = now
	if xmuxClient.leftUsage > 0 {
		xmuxClient.leftUsage -= 1
	}
	return xmuxClient
}

// retire takes every connection out of use for new sessions and returns them:
// closeUnused closes the ones carrying none.
func (m *XmuxManager) retire() []*XmuxClient {
	retired := m.xmuxClients
	for _, xmuxClient := range retired {
		m.trackRetired(xmuxClient) // before NotUsed, as in getXmuxClient
		xmuxClient.NotUsed.Store(true)
	}
	m.xmuxClients, m.opening = nil, nil // the new path may let a connection come up
	return retired
}
