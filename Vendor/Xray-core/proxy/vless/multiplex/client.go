package multiplex

import (
	"context"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
)

// NormalizeConfig validates the pool settings and returns nil when both are 0.
// Elarni: older profiles say with an "xudpConcurrency" below 0 that UDP is not multiplexed.
func NormalizeConfig(config *vless.Multiplex) (*vless.Multiplex, error) {
	if config.GetConcurrency() < 0 {
		return nil, errors.New(`multiplex "concurrency" must be non-negative`)
	}
	switch config.GetXudpProxyUDP443() {
	case "", "reject", "allow", "skip":
	default:
		return nil, errors.New(`unknown "xudpProxyUDP443": `, config.GetXudpProxyUDP443())
	}
	if config.GetConcurrency() == 0 && config.GetXudpConcurrency() == 0 {
		return nil, nil
	}
	return config, nil
}

// Client owns the logical stream pools.
type Client struct {
	config *vless.Multiplex
	tcp    *Pool
	udp    *Pool
}

func NewClient(ctx context.Context, config *vless.Multiplex, open func(context.Context) (context.Context, *transport.Link, error)) *Client {
	c := &Client{config: config}
	const maxReuseTimes = 1024
	if config.Concurrency > 0 {
		c.tcp = NewPool(ctx, ClientStrategy{MaxConcurrency: uint32(config.Concurrency), MaxConnection: maxReuseTimes}, open)
	}
	if config.XudpConcurrency > 0 {
		c.udp = NewPool(ctx, ClientStrategy{MaxConcurrency: uint32(config.XudpConcurrency), MaxConnection: maxReuseTimes}, open)
	}
	return c
}

func (c *Client) Dispatch(ctx context.Context, link *transport.Link) (bool, error) {
	if c == nil {
		return false, nil
	}
	outbounds := session.OutboundsFromContext(ctx)
	target := outbounds[len(outbounds)-1].Target
	pool := c.tcp
	if target.Network == net.Network_UDP {
		if target.Port == 443 {
			switch c.config.GetXudpProxyUDP443() {
			case "reject", "":
				// Elarni: at once, so that the app falls back to TCP. Upstream drains the flow for 30 s and more.
				return true, errors.New("XUDP rejected UDP/443 traffic")
			case "skip":
				return false, nil
			}
		}
		if c.config.GetXudpConcurrency() < 0 {
			return false, nil
		}
		if c.udp != nil {
			pool = c.udp
		}
	}
	if pool == nil {
		return false, nil
	}
	return true, Dispatch(ctx, link, pool.Admit)
}

type deferredWriterClose struct{ failed bool }

func (deferredWriterClose) Error() string          { return "defer link writer close" }
func (deferredWriterClose) DeferWriterClose() bool { return true }

// Failed reports whether the reply was cut (Elarni): its writer then has to fail, not to close.
func (d deferredWriterClose) Failed() bool { return d.failed }

// Dispatch runs a logical child. The caller owns the application endpoints.
// Elarni: a child whose reply was cut ends with an error, and the caller fails the application writer.
func Dispatch(ctx context.Context, link *transport.Link, admit func(context.Context, *Session) error, finish ...func(context.Context)) error {
	s := NewSession(ctx, link)
	if err := admit(ctx, s); err != nil {
		return err
	}
	go fetchInput(ctx, s)
	callerDone := ctx.Done()
	if session.TimeoutOnlyFromContext(ctx) {
		callerDone = nil
	}
	select {
	case <-callerDone:
		s.Close()
	case <-s.WaitClosed():
	}
	// The session is sealed. Only a response write already in progress can
	// still hold the application writer.
	writingResponse := s.writingResponse.Load()
	if s.cut {
		if writingResponse {
			return deferredWriterClose{failed: true}
		}
		return errors.New("multiplex session was cut") // without the cause: an EOF would pass for the end of the reply
	}
	if len(finish) != 0 {
		if writingResponse {
			go finish[0](s.parent.ctx)
		} else {
			finish[0](s.parent.ctx)
		}
	} else if writingResponse {
		return deferredWriterClose{}
	}
	return nil
}

// Pool serializes unpublished opening with cancelable admission.
// Elarni: flows of different owners never share a carrier, nor wait for the other's to open. A probe has one of its own.
// No more flows wait for an opening than its carrier takes: the next one opens another at the same time.
type Pool struct {
	ctx      context.Context
	access   sync.Mutex
	opening  map[routing.FlowOwnerKey][]*opening
	workers  []*ClientWorker
	watching bool // retireWorkers runs on each socket path change
	strategy ClientStrategy
	open     func(context.Context) (context.Context, *transport.Link, error)
}

// opening is a carrier on its way. The flows that wait for it fail with it.
type opening struct {
	done  chan struct{}
	err   error  // set before done is closed
	flows uint32 // the one that opens it and those that wait
}

// NewPool borrows ctx; open must return a context derived from its input context.
func NewPool(ctx context.Context, strategy ClientStrategy, open func(context.Context) (context.Context, *transport.Link, error)) *Pool {
	return &Pool{ctx: ctx, opening: make(map[routing.FlowOwnerKey][]*opening), strategy: strategy, open: open}
}

// watchPathChanges registers retireWorkers once, until the pool ends. Holds the lock (Elarni).
func (p *Pool) watchPathChanges() {
	if !p.watching {
		p.watching = true
		context.AfterFunc(p.ctx, internet.OnSocketPathChange(p.retireWorkers))
	}
}

// retireWorkers lets go of the carriers there are and of those that open (Elarni): a network change may leave
// them on a dead path, where a new session waits for the connection's timeout. New sessions get a new carrier
// while the open ones drain on theirs.
func (p *Pool) retireWorkers() {
	p.access.Lock()
	defer p.access.Unlock()
	for _, worker := range p.workers {
		worker.retire()
	}
	p.workers = nil
	for _, openings := range p.opening {
		for _, current := range openings {
			close(current.done)
		}
	}
	clear(p.opening)
}

// carrierContext is the context of a carrier that is opened for flow (Elarni). A carrier dials outside any flow, and
// in a core that holds the rules of several tunnels the name of a server is resolved by the DNS of its tunnel
// (app/router/rule_sets.go). It goes where that flow is pinned to and takes nothing else of it: it outlives the flow
// and carries later ones as well.
func carrierContext(ctx, flow context.Context) context.Context {
	if pinned := routing.PinnedFromContext(flow); pinned != nil {
		ctx = routing.ContextWithPinned(ctx, pinned)
	}
	if owner, ok := routing.FlowOwnerFromContext(flow); ok {
		ctx = routing.ContextWithFlowOwner(ctx, owner)
	}
	if session.IsProbe(flow) {
		ctx = session.ContextWithProbe(ctx)
	}
	if client := dns.FlowClient(flow, nil); client != nil {
		ctx = dns.ContextWithFlowClient(ctx, client)
	}
	if features := internet.SystemDialerFeatures(flow); features != nil {
		ctx = internet.ContextWithSystemDialerFeatures(ctx, features)
	}
	return ctx
}

func (p *Pool) Admit(ctx context.Context, s *Session) error {
	owner, _ := routing.FlowOwnerFromContext(ctx)
	probe := session.IsProbe(ctx)
	mine := &opening{done: make(chan struct{}), flows: 1}
	p.access.Lock()
	for !probe {
		if err := ctx.Err(); err != nil {
			p.access.Unlock()
			return err
		}
		if p.ctx.Err() != nil {
			p.access.Unlock()
			return io.ErrClosedPipe
		}
		for _, worker := range p.workers {
			if worker.owner == owner && worker.TryAdmit(ctx, s) {
				p.access.Unlock()
				return nil
			}
		}
		i := slices.IndexFunc(p.opening[owner], func(o *opening) bool {
			return p.strategy.MaxConcurrency == 0 || o.flows < p.strategy.MaxConcurrency
		})
		if i < 0 {
			p.opening[owner] = append(p.opening[owner], mine)
			p.watchPathChanges()
			break
		}
		current := p.opening[owner][i]
		current.flows++
		p.access.Unlock()
		select {
		case <-ctx.Done():
			p.access.Lock()
			current.flows--
			p.access.Unlock()
			return ctx.Err()
		case <-p.ctx.Done():
			return io.ErrClosedPipe
		case <-current.done:
			if current.err != nil {
				return current.err
			}
		}
		p.access.Lock()
	}
	p.access.Unlock()
	openCtx, cancel := context.WithCancel(carrierContext(p.ctx, ctx))
	stopCaller := context.AfterFunc(ctx, cancel) // a probe's carrier ends with it in any case
	physicalCtx, physicalLink, err := p.open(openCtx)
	if !probe && !stopCaller() && err == nil {
		err = context.Canceled
	}
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if p.ctx.Err() != nil {
		err = io.ErrClosedPipe
	}
	p.access.Lock()
	// The network may have changed since, or this is a probe: the carrier then takes no other session.
	pooled := slices.Contains(p.opening[owner], mine)
	var worker *ClientWorker
	if err == nil {
		worker = NewClientWorker(physicalCtx, *physicalLink, p.strategy)
		worker.owner = owner
		if !worker.TryAdmit(ctx, s) {
			err = ctx.Err()
			if err == nil {
				err = errors.New("unable to admit multiplex child")
			}
		} else if pooled {
			p.workers = append(p.workers, worker)
		} else {
			worker.retire()
		}
	}
	if pooled {
		if ctx.Err() == nil {
			mine.err = err
		}
		close(mine.done)
		p.opening[owner] = slices.DeleteFunc(p.opening[owner], func(o *opening) bool { return o == mine })
		if len(p.opening[owner]) == 0 {
			delete(p.opening, owner)
		}
	}
	p.access.Unlock()
	if err != nil {
		cancel()
		if physicalLink != nil {
			common.Interrupt(physicalLink.Reader)
			common.Interrupt(physicalLink.Writer)
		}
		return err
	}
	context.AfterFunc(worker.ctx, func() {
		stopCaller()
		cancel()
		p.access.Lock()
		p.workers = slices.DeleteFunc(p.workers, func(current *ClientWorker) bool { return current == worker })
		p.access.Unlock()
	})
	return nil
}

type ClientStrategy struct {
	MaxConcurrency uint32
	MaxConnection  uint32
}

type ClientWorker struct {
	*carrier
	strategy ClientStrategy
	owner    routing.FlowOwnerKey // Elarni: whose flows it carries
}

func NewClientWorker(ctx context.Context, stream transport.Link, strategy ClientStrategy) *ClientWorker {
	c := &ClientWorker{carrier: newCarrier(ctx, stream, 16*time.Second, true), strategy: strategy}
	go c.run(context.Background(), nil)
	return c
}

func (c *ClientWorker) TotalConnections() uint32 {
	c.RLock()
	defer c.RUnlock()
	return uint32(c.count)
}

func writeFirstPayload(ctx context.Context, s *Session) error {
	if session.SkipFirstPayloadWait(ctx, s.target) { // Elarni: its client waits for the server's greeting
		return s.WriteMultiBuffer(nil)
	}
	err := buf.CopyOnceTimeout(s.input, s, time.Millisecond*100)
	if err == buf.ErrNotTimeoutReader || err == buf.ErrReadTimeout {
		return s.WriteMultiBuffer(nil)
	}
	return err
}

func fetchInput(ctx context.Context, s *Session) {
	var err error
	defer func() { s.CloseWithError(err) }()
	errors.LogInfo(ctx, "dispatching request to ", s.target)
	if err = writeFirstPayload(ctx, s); err != nil {
		errors.LogInfoInner(ctx, err, "failed to write first payload")
		return
	}
	if err = buf.Copy(s.input, s); err != nil {
		errors.LogInfoInner(ctx, err, "failed to fetch all input")
	}
}

// TryAdmit publishes this prepared child without input or foreign cleanup.
func (m *ClientWorker) TryAdmit(ctx context.Context, s *Session) bool {
	m.Lock()
	defer m.Unlock()
	if ctx.Err() != nil || m.Closed() || m.retired || m.count == 65535 ||
		(m.strategy.MaxConcurrency > 0 && m.active >= int(m.strategy.MaxConcurrency)) ||
		(m.strategy.MaxConnection > 0 && uint32(m.count) >= m.strategy.MaxConnection) {
		return false
	}
	s.parent, s.ID, s.phase, s.done = m.carrier, m.count+1, outputOpen, make(chan struct{})
	return m.admitLocked(s)
}
