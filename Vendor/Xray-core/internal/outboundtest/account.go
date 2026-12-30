package outboundtest

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/session"
)

// Account is an outbound whose proxy opens the sockets to its server itself, for the checks of what the account of
// its server sees of its flows.
type Account struct {
	Handler *proxyman.Handler
	Echo    net.Destination // a site behind the server that echoes what it gets
	Silence func()          // the server answers nothing from now on
}

// flow is an app's side of a flow.
type flow struct {
	up   *pipe.Writer
	down *pipe.Reader
}

func (a *Account) open(t *testing.T, ctx context.Context) flow {
	ctx, cancel := context.WithCancel(session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: a.Echo}}))
	upReader, up := pipe.New(pipe.WithoutSizeLimit())
	down, downWriter := pipe.New(pipe.WithoutSizeLimit())
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.Handler.Dispatch(ctx, &buf.Link{Reader: upReader, Writer: downWriter})
	}()
	t.Cleanup(func() {
		common.Interrupt(up)
		common.Interrupt(down)
		cancel()
		<-done
	})
	return flow{up, down}
}

func (f flow) ask(t *testing.T) {
	t.Helper()
	b := buf.New()
	b.WriteString("question")
	if err := f.up.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
		t.Fatal(err)
	}
}

// answered reports whether bytes of the site arrive; ended whether the flow is over.
func (f flow) answered(within time.Duration) (answered, ended bool) {
	mb, err := f.down.ReadMultiBufferTimeout(within)
	defer buf.ReleaseMulti(mb)
	return !mb.IsEmpty(), err != nil && err != buf.ErrReadTimeout
}

// accountWait is far more than anything here takes on a loaded machine.
const accountWait = 10 * time.Second

func (a *Account) view(owner routing.FlowOwnerKey) proxyman.HealthView {
	return a.Handler.Health().ViewOwner(owner, time.Time{})
}

func (a *Account) waits(t *testing.T, owner routing.FlowOwnerKey, what string) {
	t.Helper()
	for start := time.Now(); a.view(owner).Asked.IsZero(); time.Sleep(5 * time.Millisecond) {
		if time.Since(start) > accountWait {
			t.Fatalf("%s is no wait: %+v", what, a.view(owner))
		}
	}
}

func (a *Account) owesNothing(t *testing.T, owner routing.FlowOwnerKey, what string) {
	t.Helper()
	for start := time.Now(); !a.view(owner).Asked.IsZero(); time.Sleep(5 * time.Millisecond) {
		if time.Since(start) > accountWait {
			t.Fatalf("%s still waits: %+v", what, a.view(owner))
		}
	}
}

// SeesItsFlows checks that the account has the questions of the flows and their answers, each owner's apart, that a
// probe's flows are not in it, and that the failover can end the flows that wait in vain.
func (a *Account) SeesItsFlows(t *testing.T) {
	t.Helper()
	one, two := proxyman.PolicyGroupHealthOwner("one"), proxyman.PolicyGroupHealthOwner("two")
	as := func(owner routing.FlowOwnerKey) context.Context {
		return routing.ContextWithFlowOwner(context.Background(), owner)
	}
	a.Handler.Health() // the account begins

	first := a.open(t, as(one))
	first.ask(t)
	if ok, _ := first.answered(accountWait); !ok {
		t.Fatal("the site did not answer")
	}
	a.owesNothing(t, one, "an answered flow")
	if view := a.view(one); view.Heard.IsZero() {
		t.Fatalf("the answer was not heard: %+v", view)
	}
	if view := a.view(two); !view.Heard.IsZero() || !view.Used.IsZero() {
		t.Fatalf("another owner has a part of it: %+v", view)
	}
	// A browser opens connections ahead of its requests: the server owes them nothing.
	ahead := a.open(t, as(two))
	time.Sleep(300 * time.Millisecond)
	a.owesNothing(t, two, "a flow that asked nothing")

	a.Silence()
	a.open(t, session.ContextWithProbe(context.Background())).ask(t)
	time.Sleep(100 * time.Millisecond)
	if view := a.view(routing.FlowOwnerKey{}); !view.Asked.IsZero() {
		t.Fatalf("a probe's question is a wait: %+v", view)
	}
	first.ask(t)
	a.waits(t, one, "a question on an open flow")
	if view := a.view(two); !view.Asked.IsZero() {
		t.Fatalf("another owner waits for it: %+v", view)
	}
	fresh := a.open(t, as(two))
	fresh.ask(t)
	a.waits(t, two, "the question of a new flow")

	a.Handler.Health().CloseStalledOlderThanForOwner(one, time.Now().Add(time.Second), 0, false)
	if _, ended := first.answered(accountWait); !ended {
		t.Fatal("the flow that waited in vain goes on")
	}
	a.owesNothing(t, one, "a flow that was ended")
	for name, flow := range map[string]flow{"waits": fresh, "asked nothing": ahead} {
		if _, ended := flow.answered(100 * time.Millisecond); ended {
			t.Fatalf("the flow of another owner that %s ended with it", name)
		}
	}
	// The first of a new flow may wait for a connection still: ended as the question of an open flow is.
	a.Handler.Health().CloseStalledOlderThanForOwner(two, time.Now().Add(time.Second), 0, false)
	if _, ended := fresh.answered(accountWait); !ended {
		t.Fatal("the new flow that waited in vain goes on")
	}
}

// SeesADial checks that the account has a flow that waits for its connection to a silent server or site, before the
// proxy took the flow's question, and that the failover can end it.
func (a *Account) SeesADial(t *testing.T) {
	t.Helper()
	a.Handler.Health()
	dialing := a.open(t, context.Background())
	dialing.ask(t)
	a.waits(t, routing.FlowOwnerKey{}, "a dial")
	a.Handler.Health().CloseStalledOlderThanForOwner(routing.FlowOwnerKey{}, time.Now().Add(time.Second), 0, false)
	if _, ended := dialing.answered(accountWait); !ended {
		t.Fatal("the flow that waited in vain goes on")
	}
}

// HearsAProbe checks that a probe's flow tells whether the server was heard: a dead one is not.
func (a *Account) HearsAProbe(t *testing.T) {
	t.Helper()
	var heard atomic.Bool
	ctx := session.ContextWithProbeHeard(session.ContextWithProbe(context.Background()), &heard)
	probe := a.open(t, ctx)
	probe.ask(t)
	if ok, _ := probe.answered(accountWait); !ok || !heard.Load() {
		t.Fatalf("the server answered %v, and was heard %v", ok, heard.Load())
	}
	a.Silence()
	heard.Store(false)
	silenced := a.open(t, ctx)
	silenced.ask(t)
	if ok, _ := silenced.answered(300 * time.Millisecond); ok || heard.Load() {
		t.Fatalf("a dead server answered %v, and was heard %v", ok, heard.Load())
	}
}
