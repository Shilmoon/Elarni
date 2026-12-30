package internet

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

// hop hands out the contexts of its flows and never ends them.
type hop struct {
	outbound.Handler
	flows chan context.Context
	end   chan struct{}
}

func (h *hop) Dispatch(ctx context.Context, _ *buf.Link) {
	h.flows <- ctx
	<-h.end
}

// What a dialerProxy hop still does when the connection over it is closed, as a lookup before its own dial, ends for
// a probe. It goes on for a flow, whose last bytes drain, and for a tunnel that a probe's flow opened and that
// outlived the probe.
func TestAHopEndsWithTheProbeThatIsGivenUp(t *testing.T) {
	for name, test := range map[string]struct {
		dial func(probe context.Context) context.Context
		ends bool
	}{
		"a flow":  {func(context.Context) context.Context { return context.Background() }, false},
		"a probe": {session.ContextWithProbe, true},
		"a tunnel": {func(probe context.Context) context.Context {
			return context.WithoutCancel(session.ContextWithProbe(probe))
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			h := &hop{flows: make(chan context.Context, 1), end: make(chan struct{})}
			defer close(h.end)
			probe, giveUp := context.WithCancel(context.Background())
			defer giveUp()
			conn := redirect(test.dial(probe), net.TCPDestination(net.LocalHostIP, 80), "hop", h)
			flow := <-h.flows
			giveUp()
			select {
			case <-flow.Done():
				t.Error("the hop ended before its connection was closed")
			case <-time.After(20 * time.Millisecond):
			}
			conn.Close()
			select {
			case <-flow.Done():
				if !test.ends {
					t.Error("the hop ended with its connection")
				}
			case <-time.After(50 * time.Millisecond):
				if test.ends {
					t.Error("the hop goes on for a probe that was given up")
				}
			}
		})
	}
}
