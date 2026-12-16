package mux

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/pipe"
)

// heldProxy is the outbound of a mux worker: it tells the context it is to dial by, and holds the
// worker's connection until the test ends.
type heldProxy struct {
	dialed chan context.Context
	stop   chan struct{}
}

func (p *heldProxy) Process(ctx context.Context, _ *transport.Link, _ internet.Dialer) error {
	p.dialed <- ctx
	<-p.stop
	return nil
}

type flowDNS struct{ dns.Client }

// Elarni: a mux worker connects to its server outside any flow, and a core that holds the rules
// of several tunnels resolves a server's name by the DNS of that server's tunnel
// (app/router/rule_sets.go). The worker dialed with a context of its own, which names no DNS: the
// name of a backup server was asked of the DNS of the tunnel's own rules, which does not hold it
// and sends its queries by the server left. The worker dials by what the flow it was made for is
// pinned to, and by nothing else of that flow.
func TestAMuxWorkerDialsByWhatTheFlowItWasMadeForIsPinnedTo(t *testing.T) {
	proxy := &heldProxy{dialed: make(chan context.Context, 1), stop: make(chan struct{})}
	t.Cleanup(func() { close(proxy.stop) })
	manager := &ClientManager{Enabled: true, Picker: &IncrementalWorkerPicker{Factory: &DialingWorkerFactory{
		Proxy:    proxy,
		Strategy: ClientStrategy{MaxConcurrency: 8, MaxConnection: 16},
	}}}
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
	if err := manager.Dispatch(flow, &transport.Link{Reader: reader, Writer: writer}); err != nil {
		t.Fatal(err)
	}
	var worker context.Context
	select {
	case worker = <-proxy.dialed:
	case <-time.After(5 * time.Second):
		t.Fatal("the worker did not start its connection")
	}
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
	if target := session.OutboundsFromContext(worker); len(target) != 1 || target[0].Target.Address.String() != "v1.mux.cool" {
		t.Fatalf("the worker's connection is one to %v, want the mux address", target)
	}
	// It carries the flows after this one too.
	end()
	select {
	case <-worker.Done():
		t.Fatal("the worker's connection ended with the flow it was made for")
	case <-time.After(50 * time.Millisecond):
	}
}

// Elarni (1.14b): pickInternal swaps the available worker to the tail of p.workers and must return
// that available worker rather than the worker swapped into idx.
func TestIncrementalWorkerPickerReturnsAvailableWorkerAfterSwap(t *testing.T) {
	makeWorker := func() *ClientWorker {
		r, w := pipe.New(pipe.WithoutSizeLimit())
		worker, err := NewClientWorker(transport.Link{Reader: r, Writer: w}, ClientStrategy{MaxConcurrency: 1})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = worker.Close()
			_ = w.Close()
		})
		return worker
	}

	available := makeWorker()
	full := makeWorker()
	full.sessionManager.Retire()
	if available.IsFull() {
		t.Fatal("expected available worker not to be full")
	}
	if !full.IsFull() {
		t.Fatal("expected retired worker to report full")
	}

	picker := &IncrementalWorkerPicker{
		workers: []*ClientWorker{available, full},
	}
	got, created, err := picker.pickInternal(context.Background())
	if err != nil {
		t.Fatalf("pickInternal failed: %v", err)
	}
	if created {
		t.Fatal("pickInternal unexpectedly created a new worker")
	}
	if got != available {
		t.Fatalf("pickInternal returned wrong worker (full=%t), want available worker", got.IsFull())
	}
}

// Elarni: DialingWorkerFactory preserves logical flow ownership and probe identity on Mux carrier
// contexts, and IncrementalWorkerPicker partitions worker reuse by owner while keeping probes on
// dedicated unpooled workers that cancel with the probe flow.
func TestMuxPreservesOwnerAndProbeAndIsolatesWorkers(t *testing.T) {
	p := &heldProxy{dialed: make(chan context.Context, 8), stop: make(chan struct{})}
	t.Cleanup(func() { close(p.stop) })
	picker := &IncrementalWorkerPicker{Factory: &DialingWorkerFactory{
		Proxy:    p,
		Strategy: ClientStrategy{MaxConcurrency: 8, MaxConnection: 16},
	}}
	manager := &ClientManager{Enabled: true, Picker: picker}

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
		if err := manager.Dispatch(flow, &transport.Link{Reader: upR, Writer: dnW}); err != nil {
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
	var probeWorkerCtx context.Context
	select {
	case probeWorkerCtx = <-p.dialed:
	case <-time.After(5 * time.Second):
		t.Fatal("probe worker did not dial")
	}
	if gotOwner, ok := routing.FlowOwnerFromContext(probeWorkerCtx); !ok || gotOwner != g1 {
		t.Fatalf("probe worker owner = (%+v, %v), want %+v", gotOwner, ok, g1)
	}
	if !session.IsProbe(probeWorkerCtx) {
		t.Fatal("probe worker lost probe identity")
	}
	picker.access.Lock()
	pooledAfterProbe := len(picker.workers)
	picker.access.Unlock()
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
	var g1WorkerCtx context.Context
	select {
	case g1WorkerCtx = <-p.dialed:
	case <-time.After(5 * time.Second):
		t.Fatal("G1 worker did not dial")
	}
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
	select {
	case g2WorkerCtx := <-p.dialed:
		if gotOwner, ok := routing.FlowOwnerFromContext(g2WorkerCtx); !ok || gotOwner != g2 || session.IsProbe(g2WorkerCtx) {
			t.Fatalf("G2 worker = (owner=%+v, ok=%v, probe=%v)", gotOwner, ok, session.IsProbe(g2WorkerCtx))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("G2 flow shared G1 worker instead of dialing its own")
	}

	dispatchAs(rec, false)
	select {
	case recWorkerCtx := <-p.dialed:
		if gotOwner, ok := routing.FlowOwnerFromContext(recWorkerCtx); !ok || gotOwner != rec || session.IsProbe(recWorkerCtx) {
			t.Fatalf("Recovery worker = (owner=%+v, ok=%v, probe=%v)", gotOwner, ok, session.IsProbe(recWorkerCtx))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Recovery flow shared policy worker instead of dialing its own")
	}
}
