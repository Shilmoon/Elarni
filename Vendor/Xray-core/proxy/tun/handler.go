package tun

import (
	"context"
	goerrors "errors"
	"io"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	c "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	routing_session "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// Handler is managing object that tie together tun interface, ip stack and dispatch connections to the routing
type Handler struct {
	// ctx is detached from the instance's; cancel ends it, and with it every dispatch started from it,
	// when the handler closes, since nothing else would
	ctx             context.Context
	cancel          context.CancelFunc
	config          *Config
	stack           Stack
	tun             Tun
	policyManager   policy.Manager
	dispatcher      routing.Dispatcher
	tag             string
	sniffingRequest session.SniffingRequest
	uplinkCounter   stats.Counter
	downlinkCounter stats.Counter
	// Elarni: open sessions, read by the embedder, and admission limits of the session table
	tcpSessions                stats.Counter
	udpSessions                stats.Counter
	tcpAdmission, udpAdmission sessionAdmission
	dnsAdmission               sessionAdmission // UDP port 53: lookups get through a full UDP table
	dnsIdle, udpIdle           time.Duration
	replyIdle                  time.Duration // see TCPWriter.Idle
	// Elarni: the FakeDNS pool, when the instance has one; set while the instance is built.
	fakeDNS atomic.Pointer[dns.FakeDNSEngineRev0]
	// Elarni: the hold that has this handler's device: it gave the device to it, or took it over and Resume
	// has not handed it the device yet (hold.go)
	held *Hold
	// Elarni: Start bound the outbounds to an interface; such a device is not held (hold.go)
	boundOutbounds bool
}

// fakeAddress reports an address FakeDNS gave out for a name.
func (t *Handler) fakeAddress(address net.Address) bool {
	return fakeDNSAddress(t.fakeDNS.Load(), address)
}

// fakeDNSAddress reports an address FakeDNS gave out for a name; engine is the instance's FakeDNS pool, nil
// without one. The TUN and SocketFlows share it and the two below (Elarni).
func fakeDNSAddress(engine *dns.FakeDNSEngineRev0, address net.Address) bool {
	return engine != nil && address.Family().IsIP() && (*engine).IsIPInIPPool(address)
}

// flowRules is what the dispatcher (app/dispatcher) tells of a UDP socket's flow and of the tunnel's moves.
type flowRules interface {
	SharesOutbound(ctx context.Context, flow *routing_session.FlowRoute, original, target net.Destination) bool
	Moves() uint64
	InUse(ctx context.Context) (context.Context, uint64)
}

// routeFlowRules extends flowRules with F5 routeGeneration tracking (app/dispatcher/flow_route.go)
// so policy group switches and routing reloads trigger fresh evaluation for new UDP peers even when
// global Recovery has not moved.
type routeFlowRules interface {
	flowRules
	RouteGeneration() uint64
	InUseRoute(ctx context.Context) (context.Context, uint64)
}

// quicRules reads the QUIC connections of a UDP socket's new peers (app/dispatcher/quic_peers.go).
type quicRules interface {
	NoteQUICPeer(ctx context.Context, destination net.Destination, packets buf.MultiBuffer) bool
}

// attach gives the UDP flows of a stack what this handler knows of FakeDNS, the rules and the tunnel's moves.
func (t *Handler) attach(u *udpConnectionHandler) {
	u.fake, u.real, u.realDomain, u.alike = t.fakeAddress, t.realAddress, domainRealAddress, t.sharesRoute
	u.checkPeers = true
	u.owner = net.PrefetchSocketOwner
	// Without a dispatcher that tells of moves the names are looked up by this core's DNS, as they were.
	u.inUse = func() (context.Context, uint64) { return t.ctx, 0 }
	if rules, ok := t.dispatcher.(routeFlowRules); ok {
		u.moves = rules.RouteGeneration
		u.inUse = func() (context.Context, uint64) { return rules.InUseRoute(t.ctx) }
	} else if rules, ok := t.dispatcher.(flowRules); ok {
		u.moves = rules.Moves
		u.inUse = func() (context.Context, uint64) { return rules.InUse(t.ctx) }
	}
	if rules, ok := t.dispatcher.(quicRules); ok {
		u.noteQUIC = func(src, dst net.Destination, packets buf.MultiBuffer) bool {
			ctx := session.ContextWithInbound(t.ctx, &session.Inbound{Tag: t.tag, Source: src})
			ctx = session.ContextWithContent(ctx, &session.Content{SniffingRequest: t.sniffingRequest})
			return rules.NoteQUICPeer(ctx, dst, packets)
		}
	}
}

// errFakeDNSLookupFailed distinguishes a DNS lookup miss for a mapped FakeDNS name (e.g. when a
// remote proxy resolves names remotely) from an unmapped FakeDNS IP.
var errFakeDNSLookupFailed = goerrors.New("FakeDNS domain lookup failed")

// realAddress looks up the address of the name a FakeDNS address stands for, in that address's family, by
// this core's DNS: the lookup the app would have made itself without FakeDNS. The DNS is the one ctx is
// pinned to (Elarni: the one in use when the app first sent to the name, udp_fullcone.go).
func (t *Handler) realAddress(ctx context.Context, fake net.Address) (net.Address, error) {
	return fakeDNSRealAddress(ctx, t.fakeDNS.Load(), fake)
}

// fakeDNSRealAddress looks up the address of the name a FakeDNS address stands for, in that address's
// family, by the DNS of the core in ctx: the lookup the app would have made itself without FakeDNS.
func fakeDNSRealAddress(ctx context.Context, engine *dns.FakeDNSEngineRev0, fake net.Address) (net.Address, error) {
	if engine == nil {
		return nil, errors.New("no FakeDNS")
	}
	name := (*engine).GetDomainFromFakeDNS(fake)
	if name == "" {
		return nil, errors.New("FakeDNS has no name for ", fake)
	}
	strategy := internet.DomainStrategy_FORCE_IP4
	if fake.Family().IsIPv6() {
		strategy = internet.DomainStrategy_FORCE_IP6
	}
	ips, err := internet.LookupForIPContext(ctx, name, strategy, nil)
	if err != nil || len(ips) == 0 {
		return nil, errors.New("failed to look up ", name).Base(goerrors.Join(errFakeDNSLookupFailed, err))
	}
	return net.IPAddress(ips[0]), nil
}

// domainRealAddress looks up a literal domain destination (e.g. SOCKS5 ATYP domain) using the DNS
// pinned to ctx, constrained to preferredFamily when IPv4 or IPv6 is requested.
func domainRealAddress(ctx context.Context, addr net.Address, preferredFamily net.AddressFamily) (net.Address, error) {
	if addr == nil || !addr.Family().IsDomain() {
		return nil, errors.New("not a domain address")
	}
	strategy := internet.DomainStrategy_FORCE_IP
	if preferredFamily.IsIPv4() {
		strategy = internet.DomainStrategy_FORCE_IP4
	} else if preferredFamily.IsIPv6() {
		strategy = internet.DomainStrategy_FORCE_IP6
	}
	ips, err := internet.LookupForIPContext(ctx, addr.Domain(), strategy, nil)
	if err != nil || len(ips) == 0 {
		return nil, errors.New("failed to look up ", addr.Domain()).Base(err)
	}
	return net.IPAddress(ips[0]), nil
}

// sharesRoute reports whether the rules ctx is pinned to send what a socket sends to dst, by its name when
// dst is a FakeDNS address, to the outbound that the socket's flow, whose route the dispatcher noted in
// flow, went to. It waits until that flow is routed. A dispatcher that cannot tell leaves every peer in the
// socket's flow.
func (t *Handler) sharesRoute(ctx context.Context, flow *routing_session.FlowRoute, dst net.Destination) bool {
	return destinationSharesRoute(ctx, t.dispatcher, t.fakeDNS.Load(), flow, dst)
}

// destinationSharesRoute reports whether the rules ctx is pinned to send what a socket sends to dst (a
// FakeDNS address, a literal IP, or a domain name) to the outbound that the socket's flow, whose route
// dispatcher noted in flow, went to. It waits until that flow is routed. A dispatcher that cannot
// tell leaves every destination in the socket's flow.
func destinationSharesRoute(ctx context.Context, dispatcher routing.Dispatcher, engine *dns.FakeDNSEngineRev0, flow *routing_session.FlowRoute, dst net.Destination) bool {
	rules, ok := dispatcher.(flowRules)
	if !ok {
		return true
	}
	target := dst
	if fakeDNSAddress(engine, dst.Address) {
		name := (*engine).GetDomainFromFakeDNS(dst.Address)
		if name == "" {
			return true // fakeDNSRealAddress says so
		}
		target = net.UDPDestination(net.DomainAddress(name), dst.Port)
	}
	return rules.SharesOutbound(ctx, flow, dst, target)
}

type tunUDPStatsWriter struct {
	writer  buf.Writer
	counter stats.Counter
}

func (w *tunUDPStatsWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	for len(mb) > 0 {
		remaining, packet := buf.SplitFirst(mb)
		packetSize := packet.Len()
		if err := w.writer.WriteMultiBuffer(buf.MultiBuffer{packet}); err != nil {
			buf.ReleaseMulti(remaining)
			return err
		}
		w.counter.Add(int64(packetSize))
		mb = remaining
	}
	return nil
}

// TCPWriter is the writing side of a TCP connection of the stack for the dispatcher. It has no Close: the outbound
// closes its writer when the other side has no more to send, and the system may still be sending
const (
	// tcpAsyncThreshold delays spawning a downlink pipeline goroutine until a connection
	// carries bulk traffic, keeping short requests and churn connections allocation-free.
	tcpAsyncThreshold = 64 << 10
	// tcpAsyncQueueLimit caps buffered decrypted downlink bytes per connection.
	tcpAsyncQueueLimit = 512 << 10
	// tcpAsyncBatchMax caps a single WriteMultiBuffer call to avoid oversized bursts.
	tcpAsyncBatchMax = 256 << 10
)

type TCPWriter struct {
	Writer buf.Writer
	// Counter counts what is written, if there is one
	Counter stats.Counter
	// CloseWrite, if set, ends what the app receives (Elarni)
	CloseWrite func() error
	// Reset, if set, ends the app's connection with a RST (Elarni)
	Reset func()
	// CancelCh, if set, aborts any pending async drain during Close when closed.
	CancelCh <-chan struct{}
	// Async enables lazy downlink pipelining once bulk transfer starts.
	Async bool
	// Idle, if set, is how long Close waits for an app that takes nothing of what is queued (Elarni). Taken tells
	// how far the app is.
	Idle  time.Duration
	Taken func() uint32

	written     int64
	mu          sync.Mutex
	ended       bool
	whole       bool // the reply is all here, and only the app's side can still cut it (Elarni)
	interrupted bool
	finSent     bool
	pipe        atomic.Pointer[tcpWritePipe]
}

type tcpWritePipe struct {
	writer  buf.Writer
	counter stats.Counter

	mu        sync.Mutex
	cond      *sync.Cond
	queue     buf.MultiBuffer
	queued    int64 // retained buffer capacity currently in queue
	writing   bool  // a batch taken from queue is being written, guarded by mu
	waitRead  bool
	waitWrite bool
	closed    bool
	aborted   bool
	err       error
	done      chan struct{}
}

func bufCost(b *buf.Buffer) int64 {
	if b == nil {
		return 0
	}
	if c := int64(b.Cap()); c > 0 {
		return c
	}
	return int64(b.Len())
}

func newTCPWritePipe(writer buf.Writer, counter stats.Counter) *tcpWritePipe {
	p := &tcpWritePipe{
		writer:  writer,
		counter: counter,
		done:    make(chan struct{}),
	}
	p.cond = sync.NewCond(&p.mu)
	go p.run()
	return p
}

func (p *tcpWritePipe) run() {
	defer close(p.done)
	for {
		p.mu.Lock()
		p.writing = false
		for len(p.queue) == 0 && !p.closed && !p.aborted {
			p.waitRead = true
			p.cond.Wait()
			p.waitRead = false
		}
		if p.aborted {
			buf.ReleaseMulti(p.queue)
			p.queue, p.queued = nil, 0
			if p.waitWrite {
				p.cond.Broadcast()
			}
			p.mu.Unlock()
			return
		}
		if len(p.queue) == 0 && p.closed {
			p.mu.Unlock()
			return
		}
		var batch buf.MultiBuffer
		var batchPayload, batchCost int64
		n := 0
		for n < len(p.queue) {
			bLen := int64(p.queue[n].Len())
			if n > 0 && batchPayload+bLen > tcpAsyncBatchMax {
				break
			}
			batchPayload += bLen
			batchCost += bufCost(p.queue[n])
			n++
		}
		if n == len(p.queue) {
			batch = p.queue
			p.queue, p.queued = nil, 0
		} else {
			batch = append(buf.MultiBuffer(nil), p.queue[:n]...)
			copy(p.queue, p.queue[n:])
			for i := len(p.queue) - n; i < len(p.queue); i++ {
				p.queue[i] = nil
			}
			p.queue = p.queue[:len(p.queue)-n]
			p.queued -= batchCost
		}
		if p.waitWrite {
			p.cond.Broadcast()
		}
		p.writing = true
		p.mu.Unlock()

		if err := p.writer.WriteMultiBuffer(batch); err != nil {
			p.mu.Lock()
			p.writing = false
			if p.err == nil {
				p.err = err
			}
			buf.ReleaseMulti(p.queue)
			p.queue, p.queued = nil, 0
			if p.waitWrite {
				p.cond.Broadcast()
			}
			p.mu.Unlock()
			return
		}
		if p.counter != nil {
			p.counter.Add(batchPayload)
		}
	}
}

func (p *tcpWritePipe) write(mb buf.MultiBuffer) error {
	kept := 0
	for _, b := range mb {
		if b.IsEmpty() {
			b.Release()
			continue
		}
		mb[kept] = b
		kept++
	}
	mb = mb[:kept]
	for len(mb) > 0 {
		firstCost := bufCost(mb[0])
		p.mu.Lock()
		for p.queued > 0 && p.queued+firstCost > tcpAsyncQueueLimit && !p.aborted && !p.closed && p.err == nil {
			p.waitWrite = true
			p.cond.Wait()
			p.waitWrite = false
		}
		if p.err != nil || p.aborted || p.closed {
			err := p.err
			p.mu.Unlock()
			buf.ReleaseMulti(mb)
			if err != nil {
				return err
			}
			return io.ErrClosedPipe
		}
		n := 0
		var admit int64
		for n < len(mb) {
			c := bufCost(mb[n])
			if n > 0 && p.queued+admit+c > tcpAsyncQueueLimit {
				break
			}
			admit += c
			n++
		}
		p.queue = append(p.queue, mb[:n]...)
		p.queued += admit
		if p.waitRead {
			p.cond.Signal()
		}
		p.mu.Unlock()
		mb = mb[n:]
	}
	return nil
}

// close waits until all that is queued is written. It gives up when cancel closes, or when taken tells the same twice
// in a row, idle apart (no limit if idle is 0).
func (p *tcpWritePipe) close(cancel <-chan struct{}, reset func(), idle time.Duration, taken func() uint32) (aborted bool, err error) {
	p.mu.Lock()
	p.closed = true
	p.cond.Broadcast()
	p.mu.Unlock()
	select {
	case <-p.done:
	default:
		var stalled <-chan time.Time
		var before uint32
		if idle > 0 {
			ticker := time.NewTicker(idle)
			defer ticker.Stop()
			stalled, before = ticker.C, taken()
		}
	wait:
		for {
			select {
			case <-p.done:
				break wait
			case <-cancel:
				p.abort(reset)
				return true, nil
			case <-stalled:
				now := taken()
				if now == before && p.pending() {
					p.abort(reset)
					return true, nil
				}
				before = now
			}
		}
	}
	p.mu.Lock()
	aborted, err = p.aborted, p.err
	p.mu.Unlock()
	return aborted, err
}

// pending reports whether the pipe holds or is writing data that has not reached the writer yet.
func (p *tcpWritePipe) pending() bool {
	select {
	case <-p.done:
		return false
	default:
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.queue) > 0 || p.writing
}

func (p *tcpWritePipe) abort(reset func()) {
	p.mu.Lock()
	p.aborted = true
	buf.ReleaseMulti(p.queue)
	p.queue, p.queued = nil, 0
	p.cond.Broadcast()
	p.mu.Unlock()
	if reset != nil {
		reset()
	}
	<-p.done
}

// finish ensures any lazily started pipeline goroutine exits when the dispatch ends,
// even if the outbound returned without calling Close or Interrupt.
func (w *TCPWriter) finish() {
	w.mu.Lock()
	w.ended = true
	p := w.pipe.Load()
	w.mu.Unlock()
	if p == nil {
		return
	}
	select {
	case <-p.done:
		return
	default:
	}
	p.abort(w.Reset)
}

// Close sends the app a FIN once the response has ended (Elarni): otherwise the app sees it only when the
// whole session closes, after policy uplinkOnly.
func (w *TCPWriter) Close() error {
	w.mu.Lock()
	w.ended, w.whole = true, true
	interrupted := w.interrupted
	p := w.pipe.Load()
	w.mu.Unlock()
	if p != nil {
		aborted, err := p.close(w.CancelCh, w.Reset, w.Idle, w.Taken)
		if aborted || interrupted {
			return nil
		}
		if err != nil {
			if w.Reset != nil {
				w.Reset()
			}
			return err
		}
	} else if interrupted {
		return nil
	}
	w.mu.Lock()
	if w.interrupted || w.finSent {
		w.mu.Unlock()
		return nil
	}
	w.finSent = true
	w.mu.Unlock()
	if w.CloseWrite == nil {
		return nil
	}
	return w.CloseWrite()
}

// Draining reports whether Close would wait for queued downlink to reach the app (Elarni): the async pipe
// holds some or is writing it, which an app with a closed receive window holds until it reads or the
// dispatch is canceled. A Mux carrier ends such a session off the reader its other sessions share.
func (w *TCPWriter) Draining() bool {
	p := w.pipe.Load()
	return p != nil && p.pending()
}

// Whole tells before Close that the reply is all here (pipe.CloseReply): Close may come too late for that when the
// outbound is given up at once.
func (w *TCPWriter) Whole() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.whole = true
}

// Drained waits, after Close, until the app has what was queued of the reply, or ctx ends (Elarni). The outbound
// gives its connection up after policy uplinkOnly, which can be too short for a slow app; the dispatcher then
// waits here, so that what ends an open connection still ends this one.
func (w *TCPWriter) Drained(ctx context.Context) {
	w.mu.Lock()
	whole := w.whole
	w.mu.Unlock()
	if p := w.pipe.Load(); p != nil && whole {
		select {
		case <-p.done:
		case <-ctx.Done():
		}
	}
}

// Cancel ends the reply of an outbound that was canceled, for example by an inactivity timeout, as Interrupt does.
// A reply that came whole stays, also what the app has not taken of it yet: Close bounds that.
func (w *TCPWriter) Cancel() {
	w.end(false)
}

// Fail is Cancel for an outbound that failed (pipe.Fail).
func (w *TCPWriter) Fail() {
	w.end(false)
}

// Interrupt ends a response the outbound could not finish with a RST (Elarni): its socket failed (timed
// out on a path that is gone, reset), or the mux carrier under it ended. A FIN would pass the cut for the
// end of a reply without a length. A reply that already ended keeps its FIN. One that came whole and that the app
// has not taken yet is cut too: a change of the rules or of the server ends the connection this way.
func (w *TCPWriter) Interrupt() {
	w.end(true)
}

func (w *TCPWriter) end(cut bool) {
	w.mu.Lock()
	if w.finSent || w.whole && !cut {
		w.mu.Unlock()
		return
	}
	w.ended = true
	w.interrupted = true
	p := w.pipe.Load()
	w.mu.Unlock()
	if p != nil {
		p.abort(w.Reset)
		if w.Reset == nil && w.CloseWrite != nil {
			_ = w.CloseWrite()
		}
		return
	}
	if w.Reset != nil {
		w.Reset()
		return
	}
	if w.CloseWrite != nil {
		_ = w.CloseWrite()
	}
}

func (w *TCPWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if mb.IsEmpty() {
		buf.ReleaseMulti(mb)
		return nil
	}
	if p := w.pipe.Load(); p != nil {
		return p.write(mb)
	}
	size := mb.Len()
	if w.Async && w.written >= tcpAsyncThreshold {
		w.mu.Lock()
		if w.ended {
			w.mu.Unlock()
			buf.ReleaseMulti(mb)
			return io.ErrClosedPipe
		}
		p := w.pipe.Load()
		if p == nil {
			p = newTCPWritePipe(w.Writer, w.Counter)
			w.pipe.Store(p)
		}
		w.mu.Unlock()
		return p.write(mb)
	}
	if err := w.Writer.WriteMultiBuffer(mb); err != nil {
		return err
	}
	w.written += int64(size)
	if w.Counter != nil {
		w.Counter.Add(int64(size))
	}
	return nil
}

// ConnectionHandler interface with the only method that stack is going to push new connections to
type ConnectionHandler interface {
	HandleConnection(conn net.Conn, destination net.Destination)
}

// Handler implements ConnectionHandler
var _ ConnectionHandler = (*Handler)(nil)

// Handler implements common.Runnable
var _ common.Runnable = (*Handler)(nil)

// Init the Handler instance with necessary parameters
func (t *Handler) Init(ctx context.Context, pm policy.Manager, dispatcher routing.Dispatcher) error {
	// Retrieve tag and sniffing config from context (set by AlwaysOnInboundHandler)
	if inbound := session.InboundFromContext(ctx); inbound != nil {
		t.tag = inbound.Tag
	}
	if content := session.ContentFromContext(ctx); content != nil {
		t.sniffingRequest = content.SniffingRequest
	}

	t.ctx, t.cancel = context.WithCancel(core.ToBackgroundDetachedContext(ctx))
	t.policyManager = pm
	t.dispatcher = dispatcher
	t.tcpAdmission.limit, t.udpAdmission.limit = tcpLimit.Load(), udpLimit.Load()
	t.tcpAdmission.minIdle, t.udpAdmission.minIdle, t.dnsIdle, t.udpIdle = sessionEvictIdle, sessionEvictIdle, dnsSessionIdle, udpSessionIdle
	t.tcpAdmission.finishedIdle, t.udpAdmission.finishedIdle = tcpFinishedIdle, dnsFinishedIdle
	if t.udpAdmission.limit != 0 {
		t.dnsAdmission.limit = min(dnsSessionLimit, t.udpAdmission.limit)
	}
	t.dnsAdmission.minIdle, t.dnsAdmission.finishedIdle = sessionEvictIdle, dnsFinishedIdle
	t.replyIdle = pm.ForLevel(t.config.UserLevel).Timeouts.ConnectionIdle

	if len(t.tag) > 0 && pm.ForSystem().Stats.InboundUplink {
		statsManager := core.MustFromContext(ctx).GetFeature(stats.ManagerType()).(stats.Manager)
		name := "inbound>>>" + t.tag + ">>>traffic>>>uplink"
		c, _ := statsManager.GetOrRegisterCounter(name)
		if c != nil {
			t.uplinkCounter = c
		}
	}
	if len(t.tag) > 0 && pm.ForSystem().Stats.InboundDownlink {
		statsManager := core.MustFromContext(ctx).GetFeature(stats.ManagerType()).(stats.Manager)
		name := "inbound>>>" + t.tag + ">>>traffic>>>downlink"
		c, _ := statsManager.GetOrRegisterCounter(name)
		if c != nil {
			t.downlinkCounter = c
		}
	}
	if len(t.tag) > 0 {
		statsManager := core.MustFromContext(ctx).GetFeature(stats.ManagerType()).(stats.Manager)
		t.tcpSessions, _ = statsManager.GetOrRegisterCounter("inbound>>>" + t.tag + ">>>sessions>>>tcp")
		t.udpSessions, _ = statsManager.GetOrRegisterCounter("inbound>>>" + t.tag + ">>>sessions>>>udp")
	}

	return nil
}

func (t *Handler) Start() error {
	// Elarni: during a hold the handler takes over the held device instead of opening one (hold.go)
	if held, err := takeHeld(t); held {
		return err
	}
	tunName := t.config.Name
	tunInterface, err := NewTun(t.config)
	if err != nil {
		return err
	}

	if t.config.AutoOutboundsInterface != "" {
		t.boundOutbounds = true // the config's "auto" reads "" from here on
		tunIndex, err := tunInterface.Index()
		if err != nil {
			_ = tunInterface.Close()
			return err
		}
		if t.config.AutoOutboundsInterface == "auto" {
			t.config.AutoOutboundsInterface = ""
		}
		updater = &InterfaceUpdater{tunIndex: tunIndex, fixedName: t.config.AutoOutboundsInterface}
		updater.Update()
		internet.RegisterDialerController(func(network, address string, c syscall.RawConn) error {
			iface := updater.Get()
			if iface == nil {
				errors.LogInfo(context.Background(), "[tun] falied to set interface > iface == nil")
				return errors.New("iface not found")
			}
			var controlErr, sockErr error
			controlErr = c.Control(func(fd uintptr) {
				addrPort, _ := netip.ParseAddrPort(address)
				// skip loopback
				if addrPort.Addr().IsLoopback() || strings.HasPrefix(strings.ToLower(address), "localhost:") {
					return
				}
				err := setinterface(network, address, fd, iface)
				if err != nil {
					sockErr = errors.New("[tun] falied to set interface").Base(err)
				}
			})
			if sockErr != nil {
				return sockErr
			}
			return controlErr
		})
	}

	errors.LogInfo(t.ctx, tunName, " created")

	tunStack, err := t.newStack(tunInterface)
	if err != nil {
		_ = tunInterface.Close()
		return err
	}

	err = tunStack.Start()
	if err != nil {
		_ = tunStack.Close()
		_ = tunInterface.Close()
		return err
	}

	err = tunInterface.Start()
	if err != nil {
		_ = tunStack.Close()
		_ = tunInterface.Close()
		return err
	}

	// Platform-specific system DNS takeover, where the platform implements it.
	// Rather no TUN than one that the system DNS bypasses.
	if c, ok := tunInterface.(interface {
		ConfigureSystemDNS(context.Context, string) error
	}); ok {
		if err := c.ConfigureSystemDNS(t.ctx, t.tag); err != nil {
			_ = tunStack.Close()
			_ = tunInterface.Close()
			return errors.New("unable to set the system DNS (remove autoSystemDnsToGateway to run without)").Base(err)
		}
	}

	t.stack = tunStack
	t.tun = tunInterface

	errors.LogInfo(t.ctx, tunName, " up")
	return nil
}

// newStack builds the stack of this handler over the device.
func (t *Handler) newStack(tunInterface Tun) (Stack, error) {
	return NewStack(t.ctx, StackOptions{
		Tun:         tunInterface,
		MTU:         t.config.MTU,
		IdleTimeout: t.policyManager.ForLevel(t.config.UserLevel).Timeouts.ConnectionIdle,
		// Elarni: a tun that is gone marks the instance that started this inbound, not whichever runs by then
		OnReadFailure: core.MustFromContext(t.ctx).ReportInboundFailure,
	}, t)
}

// HandleConnection pass the connection coming from the ip stack to the routing dispatcher
func (t *Handler) HandleConnection(conn net.Conn, destination net.Destination) {
	admission := &t.tcpAdmission
	if destination.Network == net.Network_UDP {
		admission = &t.udpAdmission
		if destination.Port == 53 {
			admission = &t.dnsAdmission
		}
	}
	var clock *activity
	var admitted *admittedSession
	switch stream := conn.(type) {
	case *udpConn:
		clock = &stream.activity
	case *tcpConn:
		if stream.admitted != nil {
			// admitted before its handshake (Elarni)
			conn, clock = trackWith(stream.tracked, stream)
			admitted = stream.admitted
			break
		}
		conn, clock = trackConn(conn)
	default:
		conn, clock = trackConn(conn)
	}
	clock.touch()
	if admitted == nil {
		admitted = admission.acquire(clock, nil)
	}
	t.serve(conn, destination, admitted)
}

// admitTCP admits a connection before its handshake (Elarni): a full table refuses the SYN with a RST
// instead of a connection that takes the app's request and then resets. It returns a nil session then.
func (t *Handler) admitTCP() (*activeConn, *admittedSession) {
	tracked := newActiveConn(nil)
	tracked.touch()
	return tracked, t.tcpAdmission.acquire(&tracked.activity, nil)
}

// serve dispatches a connection admission took; admitted is nil when it refused the connection.
func (t *Handler) serve(conn net.Conn, destination net.Destination, admitted *admittedSession) {
	// when handling is done with any outcome, always signal back to the incoming connection
	// to close, send completion packets back to the network, and cleanup
	defer conn.Close()
	flow, _ := conn.(*udpConn)
	if flow != nil && flow.route != nil {
		// Elarni: whoever waits for this flow's route learns that it is over.
		defer flow.route.End()
	}
	if admitted == nil {
		return
	}
	defer admitted.release()
	ctx, cancel := context.WithCancel(t.ctx)
	defer cancel()
	if flow != nil {
		if !flow.attachCancel(cancel) {
			return
		}
		if flow.route != nil {
			ctx = routing_session.ContextWithFlowRoute(ctx, flow.route)
		}
	}
	closeConn := conn.Close
	if !admitted.attach(func() { cancel(); closeConn() }) {
		return // a full table replaced it while its handshake ran
	}
	var stream *tcpConn
	switch tracked := conn.(type) {
	case *activeBufConn:
		stream, _ = tracked.Conn.(*tcpConn)
	case *activeConn:
		stream, _ = tracked.Conn.(*tcpConn)
	}
	if stream != nil {
		// An app that resets its connection cancels the outbound, which reads nothing from it while it
		// dials (Elarni). Not a FIN: the app may still await the reply.
		stream.whenReset(cancel)
		// A network change that leaves the outbound's socket on a gone path resets the app's connection.
		ctx = internet.ContextWithPathLoss(ctx, stream.Reset)
	} else if flow != nil {
		// and ends a UDP flow, so the app's next datagram opens one on the new path (Elarni)
		ctx = internet.ContextWithPathLoss(ctx, func() { cancel(); closeConn() })
	}
	if destination.Network == net.Network_UDP {
		idle := t.udpIdle
		if destination.Port == 53 {
			idle = t.dnsIdle
		}
		if idle > 0 {
			defer admitted.evictWhenIdle(idle)()
		}
	}
	sessionCounter := t.tcpSessions
	if destination.Network == net.Network_UDP {
		sessionCounter = t.udpSessions
	}
	if sessionCounter != nil {
		sessionCounter.Add(1)
		defer sessionCounter.Add(-1)
	}
	ctx = c.ContextWithID(ctx, session.NewID())

	source := net.DestinationFromAddr(conn.RemoteAddr())

	// Elarni: Android names a socket's owner only while it exists; routing asks after sniffing.
	var owner *net.SocketOwner
	if flow != nil && flow.owner != nil {
		owner = flow.owner
	} else {
		owner = net.PrefetchSocketOwner(source, destination)
	}
	inbound := session.Inbound{
		Name:          "tun",
		Tag:           t.tag,
		CanSpliceCopy: 3,
		Source:        source,
		Owner:         owner,
		User: &protocol.MemoryUser{
			Level: t.config.UserLevel,
		},
	}

	ctx = session.ContextWithInbound(ctx, &inbound)
	ctx = session.ContextWithContent(ctx, &session.Content{
		SniffingRequest: t.sniffingRequest,
	})
	ctx = session.SubContextFromMuxInbound(ctx)

	ctx = log.ContextWithAccessMessage(ctx, &log.AccessMessage{
		From:   inbound.Source,
		To:     destination,
		Status: log.AccessAccepted,
		Reason: "",
	})
	errors.LogInfo(ctx, "processing from ", source, " to ", destination)

	// both kinds of connection are buf.Reader and buf.Writer, what they carry is counted on the way
	reader := &buf.TimeoutWrapperReader{Reader: buf.NewReader(conn), Counter: t.uplinkCounter}
	writer := buf.NewWriter(conn)
	if destination.Network != net.Network_UDP {
		_, async := t.tun.(windowSizer)
		tcpWriter := &TCPWriter{Writer: writer, Counter: t.downlinkCounter, Async: async, CancelCh: ctx.Done()}
		if stream != nil {
			tcpWriter.CloseWrite, tcpWriter.Reset = stream.CloseWrite, stream.Reset
			tcpWriter.Idle, tcpWriter.Taken = t.replyIdle, stream.acknowledged
			if stream.tracked != nil {
				stream.tracked.writer.Store(tcpWriter)
			}
		}
		defer tcpWriter.finish()
		writer = tcpWriter
	} else if t.downlinkCounter != nil {
		writer = &tunUDPStatsWriter{writer: writer, counter: t.downlinkCounter}
	}

	link := &transport.Link{
		Reader: reader,
		Writer: writer,
	}
	if err := t.dispatcher.DispatchLink(ctx, destination, link); err != nil {
		errors.LogError(ctx, errors.New("connection closed").Base(err))
	}
}

// Close implements common.Closable.
func (t *Handler) Close() error {
	// cancel first so every dispatch in flight unwinds, then close the stack (resets TCP, ends UDP flows)
	// and the tun
	if t.cancel != nil {
		t.cancel()
	}
	err := common.CloseIfExists(t.stack)
	// Elarni: while a hold exists, it closes the device (hold.go)
	if t.tun == nil || keptByHold(t) {
		return err
	}
	return errors.Combine(err, t.tun.Close())
}

// Network implements proxy.Inbound
// and exists only to comply to proxy interface, declaring it doesn't listen on any network,
// making the process not open any port for this inbound (input will be network interface)
func (t *Handler) Network() []net.Network {
	return []net.Network{}
}

// Process implements proxy.Inbound
// and exists only to comply to proxy interface, which should never get any inputs due to no listening ports
func (t *Handler) Process(ctx context.Context, network net.Network, conn stat.Connection, dispatcher routing.Dispatcher) error {
	return nil
}

func init() {
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		t := &Handler{config: config.(*Config)}
		core.OptionalFeatures(ctx, func(engine dns.FakeDNSEngine) {
			if pool, ok := engine.(dns.FakeDNSEngineRev0); ok {
				t.fakeDNS.Store(&pool)
			}
		})
		err := core.RequireFeatures(ctx, func(pm policy.Manager, dispatcher routing.Dispatcher) error {
			return t.Init(ctx, pm, dispatcher)
		})
		return t, err
	}))
}
