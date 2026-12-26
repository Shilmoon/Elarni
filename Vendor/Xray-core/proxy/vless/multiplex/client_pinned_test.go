package multiplex

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/pipe"
)

// heldProxy is what opens the carriers: it tells the context each is to dial by, and holds its connection.
type heldProxy struct {
	dialed chan context.Context
}

func (p *heldProxy) open(ctx context.Context) (context.Context, *transport.Link, error) {
	p.dialed <- ctx
	reader, _ := pipe.New(pipe.WithoutSizeLimit())
	_, writer := pipe.New(pipe.WithoutSizeLimit())
	return ctx, &transport.Link{Reader: reader, Writer: writer}, nil
}

// pool returns the mux whose carriers p opens.
func (p *heldProxy) pool(t *testing.T) *Pool {
	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	return NewPool(ctx, ClientStrategy{MaxConcurrency: 8, MaxConnection: 16}, p.open)
}

func (p *heldProxy) nextDial(t *testing.T, what string) context.Context {
	t.Helper()
	select {
	case ctx := <-p.dialed:
		return ctx
	case <-time.After(5 * time.Second):
		t.Fatal(what)
		return nil
	}
}

type flowDNS struct{ dns.Client }

// Elarni: a mux worker connects to its server outside any flow, and a core that holds the rules
// of several tunnels resolves a server's name by the DNS of that server's tunnel
// (app/router/rule_sets.go). The worker dialed with a context of its own, which names no DNS: the
// name of a backup server was asked of the DNS of the tunnel's own rules, which does not hold it
// and sends its queries by the server left. The worker dials by what the flow it was made for is
// pinned to, and by nothing else of that flow.
func TestAMuxWorkerDialsByWhatTheFlowItWasMadeForIsPinnedTo(t *testing.T) {
	proxy := &heldProxy{dialed: make(chan context.Context, 1)}
	pool := proxy.pool(t)
	client, state := &flowDNS{}, &struct{ server string }{"b1"}
	site := net.TCPDestination(net.DomainAddress("site.test"), 443)
	flow := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: site}})
	flow = dns.ContextWithFlowClient(routing.ContextWithPinned(flow, state), client)
	featuresCalled := false
	flow = internet.ContextWithSystemDialerFeatures(flow, func() (dns.Client, outbound.Manager) {
		featuresCalled = true
		return client, nil
	})
	flow, end := context.WithCancel(flow)
	defer end()
	reader, _ := pipe.New(pipe.WithoutSizeLimit())
	_, writer := pipe.New(pipe.WithoutSizeLimit())
	if _, err := dispatchFlow(flow, &transport.Link{Reader: reader, Writer: writer}, pool.Admit); err != nil {
		t.Fatal(err)
	}
	worker := proxy.nextDial(t, "the worker did not start its connection")
	if got := dns.FlowClient(worker, nil); got != dns.Client(client) {
		t.Fatalf("the worker's connection resolves names by %v, want the DNS of the flow it was made for", got)
	}
	if got := routing.PinnedFromContext(worker); got != any(state) {
		t.Fatalf("the worker's connection is pinned to %v, want what its flow is pinned to", got)
	}
	if features := internet.SystemDialerFeatures(worker); features == nil {
		t.Fatal("the worker's connection dropped SystemDialerFeatures from its flow")
	} else {
		gotDNS, _ := features()
		if !featuresCalled || gotDNS != dns.Client(client) {
			t.Fatalf("SystemDialerFeatures returned %v (called=%t), want flow client", gotDNS, featuresCalled)
		}
	}
	if target := session.OutboundsFromContext(worker); len(target) != 0 { // the outbound names its server there
		t.Fatalf("the worker's connection took the target of its flow: %v", target)
	}
	// It carries the flows after this one too.
	end()
	select {
	case <-worker.Done():
		t.Fatal("the worker's connection ended with the flow it was made for")
	case <-time.After(50 * time.Millisecond):
	}
}

// Elarni (1.14b): a session goes to the worker that has room for it, wherever that is in the pool.
func TestPoolAdmitsToTheAvailableWorker(t *testing.T) {
	for _, order := range []string{"available, full", "full, available"} {
		available, _, _ := pipedWorker(t)
		full, _, _ := pipedWorker(t)
		if _, err := dispatchFlow(sessionContext(), newAppSession().link, workerAdmit(full)); err != nil { // or it closes
			t.Fatal(err)
		}
		full.retire()

		p := NewPool(context.Background(), ClientStrategy{}, func(context.Context) (context.Context, *transport.Link, error) {
			t.Error("the pool opened a new carrier")
			return nil, nil, context.Canceled
		})
		p.workers = []*ClientWorker{available, full}
		if order == "full, available" {
			p.workers = []*ClientWorker{full, available}
		}
		s := NewSession(sessionContext(), newAppSession().link)
		if err := p.Admit(sessionContext(), s); err != nil {
			t.Fatalf("%s: %v", order, err)
		}
		if s.parent != available.carrier {
			t.Fatalf("%s: the session is not in the available worker", order)
		}
	}
}

// Elarni: a carrier's context preserves logical flow ownership and probe identity, and the pool partitions
// carriers by owner while keeping probes on dedicated unpooled ones that cancel with the probe flow.
func TestMuxPreservesOwnerAndProbeAndIsolatesWorkers(t *testing.T) {
	p := &heldProxy{dialed: make(chan context.Context, 8)}
	pool := p.pool(t)

	dispatchAs := func(owner routing.FlowOwnerKey, isProbe bool) (context.CancelFunc, *pipe.Writer, *pipe.Reader) {
		site := net.TCPDestination(net.DomainAddress("site.test"), 443)
		flow := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: site}})
		if !owner.IsZero() {
			flow = routing.ContextWithFlowOwner(flow, owner)
		}
		if isProbe {
			flow = session.ContextWithProbe(flow)
		}
		flow, cancel := context.WithCancel(flow)
		upR, upW := pipe.New(pipe.WithoutSizeLimit())
		dnR, dnW := pipe.New(pipe.WithoutSizeLimit())
		t.Cleanup(func() {
			cancel()
			_ = upW.Close()
			dnR.Interrupt()
		})
		if _, err := dispatchFlow(flow, &transport.Link{Reader: upR, Writer: dnW}, pool.Admit); err != nil {
			t.Fatalf("Dispatch(owner=%+v, probe=%v) failed: %v", owner, isProbe, err)
		}
		return cancel, upW, dnR
	}

	g1 := routing.FlowOwnerKey{Role: routing.FlowOwnerPolicyGroup, PolicyGroup: "elarni-policy-g1"}
	g2 := routing.FlowOwnerKey{Role: routing.FlowOwnerPolicyGroup, PolicyGroup: "elarni-policy-g2"}
	rec := routing.FlowOwnerKey{Role: routing.FlowOwnerRecovery, Balancer: "elarni-failover"}

	// 1. Policy probe preserves BOTH logical owner and probe identity, is unpooled, and cancels
	// when the probe context ends.
	cancelProbe, _, _ := dispatchAs(g1, true)
	probeWorkerCtx := p.nextDial(t, "probe worker did not dial")
	if gotOwner, ok := routing.FlowOwnerFromContext(probeWorkerCtx); !ok || gotOwner != g1 {
		t.Fatalf("probe worker owner = (%+v, %v), want %+v", gotOwner, ok, g1)
	}
	if !session.IsProbe(probeWorkerCtx) {
		t.Fatal("probe worker lost probe identity")
	}
	pool.access.Lock()
	pooledAfterProbe := len(pool.workers)
	pool.access.Unlock()
	if pooledAfterProbe != 0 {
		t.Fatalf("probe worker was pooled: len(workers)=%d, want 0", pooledAfterProbe)
	}
	cancelProbe()
	select {
	case <-probeWorkerCtx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("probe worker carrier did not cancel when probe context ended")
	}

	// 2. Non-probe G1 flow dials a non-probe G1 worker; a second G1 flow reuses that worker.
	dispatchAs(g1, false)
	g1WorkerCtx := p.nextDial(t, "G1 worker did not dial")
	if gotOwner, ok := routing.FlowOwnerFromContext(g1WorkerCtx); !ok || gotOwner != g1 || session.IsProbe(g1WorkerCtx) {
		t.Fatalf("G1 worker = (owner=%+v, ok=%v, probe=%v)", gotOwner, ok, session.IsProbe(g1WorkerCtx))
	}
	dispatchAs(g1, false)
	select {
	case extra := <-p.dialed:
		t.Fatalf("second G1 flow unexpectedly dialed a new worker: %v", extra)
	case <-time.After(40 * time.Millisecond):
	}

	// 3. G2 and Recovery flows never share G1's worker and each carries its own owner key.
	dispatchAs(g2, false)
	g2WorkerCtx := p.nextDial(t, "G2 flow shared G1 worker instead of dialing its own")
	if gotOwner, ok := routing.FlowOwnerFromContext(g2WorkerCtx); !ok || gotOwner != g2 || session.IsProbe(g2WorkerCtx) {
		t.Fatalf("G2 worker = (owner=%+v, ok=%v, probe=%v)", gotOwner, ok, session.IsProbe(g2WorkerCtx))
	}

	dispatchAs(rec, false)
	recWorkerCtx := p.nextDial(t, "Recovery flow shared policy worker instead of dialing its own")
	if gotOwner, ok := routing.FlowOwnerFromContext(recWorkerCtx); !ok || gotOwner != rec || session.IsProbe(recWorkerCtx) {
		t.Fatalf("Recovery worker = (owner=%+v, ok=%v, probe=%v)", gotOwner, ok, session.IsProbe(recWorkerCtx))
	}
}

// Elarni: a probe's carrier is of no use after its session, and closes once the END frame of that one is out.
func TestAProbesCarrierEndsWithItsSession(t *testing.T) {
	server := &testServer{}
	p := dialingPool(t, server)
	probe := newAppSession()
	flow, err := dispatchFlow(session.ContextWithProbe(sessionContext()), probe.link, p.Admit)
	if err != nil {
		t.Fatal(err)
	}
	if !probe.exchange(t, "probe") {
		t.Fatal("no echo")
	}
	if flow.session.parent.Closed() {
		t.Fatal("the carrier closed under the probe")
	}
	probe.upload.Close()
	select {
	case <-server.carrier(t, 0).closed:
	case <-time.After(replyWait):
		t.Fatal("the probe's connection outlives its session")
	}
}

// Elarni: the server of one owner's flows may not answer. Those of another owner do not wait for it, and the flows
// that do wait fail with the carrier they wait for.
func TestASlowOpeningHoldsUpOnlyItsOwner(t *testing.T) {
	slow := routing.FlowOwnerKey{Role: routing.FlowOwnerPolicyGroup, PolicyGroup: "elarni-policy-slow"}
	server := &testServer{}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	opening, release, refused := make(chan struct{}, 8), make(chan struct{}), errors.New("refused")
	p := NewPool(ctx, ClientStrategy{MaxConcurrency: 8, MaxConnection: 16}, func(ctx context.Context) (context.Context, *transport.Link, error) {
		if owner, _ := routing.FlowOwnerFromContext(ctx); owner == slow {
			opening <- struct{}{}
			<-release
			return nil, nil, refused
		}
		return server.open(ctx)
	})
	failed := make(chan error, 3)
	for range cap(failed) {
		go func() {
			_, err := dispatchFlow(routing.ContextWithFlowOwner(sessionContext(), slow), newAppSession().link, p.Admit)
			failed <- err
		}()
	}
	<-opening
	if !openSession(t, p.Admit).exchange(t, "another owner") {
		t.Fatal("no echo")
	}
	time.Sleep(20 * time.Millisecond) // the others wait for the first
	close(release)
	for range cap(failed) {
		if err := <-failed; err != refused {
			t.Errorf("a flow failed with %v, want %v", err, refused)
		}
	}
	if n := len(opening); n != 0 {
		t.Errorf("the flows that waited opened %d more carriers", n)
	}
}

// heldOpen opens the carriers of a pool that takes 2 flows on each: every opening waits for what the test answers it.
type heldOpen struct {
	*Pool
	started  chan chan error // one for each opening, in their order
	admitted chan error      // one for each flow that is over with Admit
}

func newHeldOpen(t *testing.T, server *testServer) *heldOpen {
	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	h := &heldOpen{started: make(chan chan error, 8), admitted: make(chan error, 8)}
	h.Pool = NewPool(ctx, ClientStrategy{MaxConcurrency: 2, MaxConnection: 16}, func(ctx context.Context) (context.Context, *transport.Link, error) {
		answer := make(chan error, 1)
		h.started <- answer
		select {
		case err := <-answer:
			if err != nil {
				return nil, nil, err
			}
			return server.open(ctx)
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		}
	})
	return h
}

// flow starts one, and returns when it opens a carrier or waits for one: the pool then counts flows in openings.
func (h *heldOpen) flow(t *testing.T, ctx context.Context, flows, openings int) {
	t.Helper()
	go func() {
		_, err := dispatchFlow(ctx, newAppSession().link, h.Admit)
		h.admitted <- err
	}()
	h.waitForFlows(t, flows, openings)
}

func (h *heldOpen) waitForFlows(t *testing.T, flows, openings int) {
	t.Helper()
	waitFor(t, "the flows are not spread over the openings as they should be", func() bool {
		h.access.Lock()
		defer h.access.Unlock()
		n, all := 0, h.opening[routing.FlowOwnerKey{}]
		for _, o := range all {
			n += int(o.flows)
		}
		return n == flows && len(all) == openings
	})
}

func (h *heldOpen) next(t *testing.T) chan error {
	t.Helper()
	select {
	case answer := <-h.started:
		return answer
	case <-time.After(5 * time.Second):
		t.Fatal("no carrier is opened")
		return nil
	}
}

func (h *heldOpen) result(t *testing.T) error {
	t.Helper()
	select {
	case err := <-h.admitted:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("a flow still waits")
		return nil
	}
}

// Elarni: a page opens many connections at once. The carriers they need open side by side, not one after another.
func TestABurstOpensItsCarriersAtOnce(t *testing.T) {
	h := newHeldOpen(t, &testServer{})
	for i := range 5 {
		h.flow(t, sessionContext(), i+1, i/2+1)
	}
	for range 3 {
		h.next(t) <- nil
	}
	for range 5 {
		if err := h.result(t); err != nil {
			t.Fatal(err)
		}
	}
	h.access.Lock()
	defer h.access.Unlock()
	if len(h.workers) != 3 || len(h.started) != 0 || len(h.opening) != 0 {
		t.Fatalf("%d carriers, %d more on their way and %d owners that wait, want 3, 0 and 0", len(h.workers), len(h.started), len(h.opening))
	}
	sessions := uint32(0)
	for _, worker := range h.workers {
		if n := worker.TotalConnections(); n > 2 {
			t.Errorf("%d flows on one carrier, want at most 2", n)
		} else {
			sessions += n
		}
	}
	if sessions != 5 {
		t.Errorf("%d flows on the carriers, want 5", sessions)
	}
}

func TestACancelledFlowGivesItsPlaceBack(t *testing.T) {
	h := newHeldOpen(t, &testServer{})
	h.flow(t, sessionContext(), 1, 1)
	ctx, cancel := context.WithCancel(sessionContext())
	defer cancel()
	h.flow(t, ctx, 2, 1)
	cancel()
	if err := h.result(t); err != context.Canceled {
		t.Fatalf("the cancelled flow ended with %v", err)
	}
	h.flow(t, sessionContext(), 2, 1)
	h.next(t) <- nil
	for range 2 {
		if err := h.result(t); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(h.started); n != 0 {
		t.Errorf("%d more carriers opened", n)
	}
}

func TestAFailedOpeningFailsOnlyItsFlows(t *testing.T) {
	h := newHeldOpen(t, &testServer{})
	h.flow(t, sessionContext(), 1, 1)
	first := h.next(t)
	h.flow(t, sessionContext(), 2, 1)
	h.flow(t, sessionContext(), 3, 2)
	second := h.next(t)
	h.flow(t, sessionContext(), 4, 2)
	refused := errors.New("refused")
	first <- refused
	for range 2 {
		if err := h.result(t); err != refused {
			t.Fatalf("a flow of the failed opening ended with %v, want %v", err, refused)
		}
	}
	h.waitForFlows(t, 2, 1)
	second <- nil
	for range 2 {
		if err := h.result(t); err != nil {
			t.Fatalf("a flow of the other opening failed with it: %v", err)
		}
	}
	if n := len(h.started); n != 0 {
		t.Errorf("%d more carriers opened", n)
	}
}

// Elarni: which UDP flows are multiplexed. Port 443 is refused at once, without a wait for what the app sends on.
func TestWhichUDPFlowsAreMultiplexed(t *testing.T) {
	if _, err := NormalizeConfig(&vless.Multiplex{Concurrency: -1}); err == nil {
		t.Error(`a negative "concurrency" is accepted`)
	}
	if config, err := NormalizeConfig(&vless.Multiplex{XudpProxyUDP443: "skip"}); config != nil || err != nil {
		t.Errorf("both at 0 give %v, %v", config, err)
	}
	for _, c := range []struct {
		concurrency, xudp int32
		udp443            string
		port              net.Port
		handled, opened   bool
	}{
		{8, 0, "", 53, true, true},
		{8, 8, "", 53, true, true},
		{8, -1, "", 53, false, false},
		{0, 8, "", 53, true, true},
		{8, -1, "", 443, true, false},
		{0, -1, "reject", 443, true, false},
		{8, 8, "skip", 443, false, false},
		{8, 8, "allow", 443, true, true},
		{8, -1, "allow", 443, false, false},
	} {
		config, err := NormalizeConfig(&vless.Multiplex{Concurrency: c.concurrency, XudpConcurrency: c.xudp, XudpProxyUDP443: c.udp443})
		if err != nil {
			t.Fatal(err)
		}
		opened := false
		client := NewClient(t.Context(), config, func(context.Context) (context.Context, *transport.Link, error) {
			opened = true
			return nil, nil, errors.New("refused")
		})
		ctx := session.ContextWithOutbounds(t.Context(), []*session.Outbound{{Target: net.UDPDestination(net.LocalHostIP, c.port)}})
		handled, err := client.Dispatch(ctx, newAppSession().link)
		if handled != c.handled || opened != c.opened || (err != nil) != c.handled {
			t.Errorf("%+v: handled %v, opened %v, %v", c, handled, opened, err)
		}
	}
}
