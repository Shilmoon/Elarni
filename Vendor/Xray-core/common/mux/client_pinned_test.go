package mux

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/dns"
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
