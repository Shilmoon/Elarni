package router_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/session"
)

type blockingFirstRead struct {
	buf.TimeoutReader
	once    sync.Once
	asked   chan struct{}
	release chan struct{}
}

func (r *blockingFirstRead) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	r.once.Do(func() { close(r.asked) })
	<-r.release
	return r.TimeoutReader.ReadMultiBufferTimeout(timeout)
}
func (r *blockingFirstRead) ReadMultiBuffer() (buf.MultiBuffer, error) {
	r.once.Do(func() { close(r.asked) })
	<-r.release
	return r.TimeoutReader.ReadMultiBuffer()
}

func TestFailClosedManagedPolicyGroupWithRealDispatcherAndFreedomFirst(t *testing.T) {
	ohm, err := outbound.New(context.Background(), nil)
	common.Must(err)
	arrivals := make(chan string, 16)
	var freedomHits atomic.Int64
	// Register "freedom" FIRST so ohm.GetDefaultHandler() returns "freedom".
	common.Must(ohm.AddHandler(context.Background(), router.NewRecordingOutboundHandler("freedom", arrivals, &freedomHits)))
	for _, tag := range []string{"elarni-policy-block", "node-a", "node-b"} {
		common.Must(ohm.AddHandler(context.Background(), router.NewRecordingOutboundHandler(tag, arrivals, nil)))
	}
	if def := ohm.GetDefaultHandler(); def == nil || def.Tag() != "freedom" {
		t.Fatalf("default handler = %v, want freedom", def)
	}

	r := router.InitRouter(t, router.PolicySetConfig(t, "10.0.0.0/8", "freedom", "g-empty", "g-empty-slice", "g-missing"), router.NewSetDNS("10.0.0.1"), ohm)

	disp := new(dispatcher.DefaultDispatcher)
	disp.Init(ohm, r, new(policy.Instance), new(stats.Instance), nil)
	t.Cleanup(func() { _ = disp.Close() })

	// Finding 3: empty/nil Members rejects non-empty initial selection on install.
	for _, emptyMembers := range [][]string{nil, {}} {
		if _, err := r.InstallPolicyGroups(router.PolicyConfig{
			Revision: 9, BlockTag: "elarni-policy-block",
			Groups: []router.PolicyGroupConfig{{Balancer: "g-empty", Member: "freedom", Members: emptyMembers}},
		}); err == nil {
			t.Fatalf("InstallPolicyGroups accepted non-empty member with empty Members=%v", emptyMembers)
		}
	}

	common.Must2(r.InstallPolicyGroups(router.PolicyConfig{
		Revision: 10, BlockTag: "elarni-policy-block",
		Groups: []router.PolicyGroupConfig{
			{Balancer: "g1", Member: "node-a", Members: []string{"node-a", "node-b"}},
			{Balancer: "g2", Member: "", Members: []string{"node-a"}},
			{Balancer: "g-empty", Member: "", Members: nil},
			{Balancer: "g-empty-slice", Member: "", Members: []string{}},
			{Balancer: "g-missing", Member: "not-registered-in-ohm", Members: []string{"not-registered-in-ohm"}},
		},
	}))

	// Finding 3: empty repair-state groups (both nil and []string{}) reject SelectPolicyGroup and
	// UpdatePolicySelections targeting registered outbounds such as "freedom" or "node-a".
	for _, bal := range []string{"g-empty", "g-empty-slice"} {
		if _, err := r.UpdatePolicySelections([]router.PolicySelectionUpdate{{Balancer: bal, Member: "freedom"}}); err == nil {
			t.Fatalf("SelectPolicyGroup(%s, freedom) succeeded on empty group", bal)
		}
		if _, err := r.UpdatePolicySelections([]router.PolicySelectionUpdate{{Balancer: bal, Member: "node-a"}}); err == nil {
			t.Fatalf("UpdatePolicySelections(%s, node-a) succeeded on empty group", bal)
		}
	}
	// Missing member at install time already exposes EffectiveTag == blockTag (Finding 4).
	if gm, ok := r.PolicySelection("g-missing"); !ok || gm.EffectiveTag != "elarni-policy-block" {
		t.Fatalf("g-missing PolicySelection = %+v, want EffectiveTag=elarni-policy-block", gm)
	}
	if got, err := r.GetOverrideTarget("g-missing"); err != nil || got != "elarni-policy-block" {
		t.Fatalf("g-missing GetOverrideTarget = (%q, %v), want elarni-policy-block", got, err)
	}

	baseCtx := context.Background()
	dispatchHost := func(host string) string {
		t.Helper()
		ctx := session.ContextWithInbound(baseCtx, &session.Inbound{Tag: "app"})
		reader, _ := pipe.New(pipe.WithoutSizeLimit())
		_, writer := pipe.New(pipe.WithoutSizeLimit())
		common.Must(disp.DispatchLink(ctx, net.TCPDestination(net.DomainAddress(host), 443), &buf.Link{Reader: reader, Writer: writer}))
		select {
		case got := <-arrivals:
			return got
		case <-time.After(5 * time.Second):
			t.Fatalf("DispatchLink(%s) timed out", host)
			return ""
		}
	}

	for host, want := range map[string]string{
		"g1.test":            "node-a",
		"g2.test":            "elarni-policy-block",
		"g-empty.test":       "elarni-policy-block",
		"g-empty-slice.test": "elarni-policy-block",
		"g-missing.test":     "elarni-policy-block",
	} {
		if got := dispatchHost(host); got != want {
			t.Fatalf("%s dispatched to %q, want %q", host, got, want)
		}
	}

	// Sniffing-paused policy-only flow in DefaultDispatcher keeps its pre-switch pin (node-a).
	ctx := session.ContextWithInbound(baseCtx, &session.Inbound{Tag: "app"})
	ctx = session.ContextWithContent(ctx, &session.Content{SniffingRequest: session.SniffingRequest{
		Enabled: true, RouteOnly: true, OverrideDestinationForProtocol: []string{"http", "tls"},
	}})
	uplink, toUplink := pipe.New(pipe.WithoutSizeLimit())
	_, downlink := pipe.New(pipe.WithoutSizeLimit())
	reader := &blockingFirstRead{TimeoutReader: uplink, asked: make(chan struct{}), release: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		done <- disp.DispatchLink(ctx, net.TCPDestination(net.DomainAddress("g1.test"), 80), &buf.Link{Reader: reader, Writer: downlink})
	}()
	<-reader.asked
	common.Must2(r.UpdatePolicySelections([]router.PolicySelectionUpdate{{Balancer: "g1", Member: "node-b"}}))
	common.Must(toUplink.WriteMultiBuffer(buf.MergeBytes(nil, []byte("GET / HTTP/1.1\r\nHost: g1.test\r\n\r\n"))))
	close(reader.release)
	if got := <-arrivals; got != "node-a" {
		t.Fatalf("sniffing-paused policy flow went to %q, want node-a", got)
	}
	common.Must(<-done)
	if got := dispatchHost("g1.test"); got != "node-b" {
		t.Fatalf("post-switch g1.test went to %q, want node-b", got)
	}

	// Removing node-b from outbound.Manager, clearing g1, and invalidating g1 all fail closed.
	common.Must(ohm.RemoveHandler(context.Background(), "node-b"))
	if got := dispatchHost("g1.test"); got != "elarni-policy-block" {
		t.Fatalf("removed member went to %q, want elarni-policy-block", got)
	}
	common.Must2(r.UpdatePolicySelections([]router.PolicySelectionUpdate{{Balancer: "g1", Member: ""}}))
	if got := dispatchHost("g1.test"); got != "elarni-policy-block" {
		t.Fatalf("cleared g1 went to %q, want elarni-policy-block", got)
	}
	common.Must2(r.InstallPolicyGroups(router.PolicyConfig{
		Revision: 11, BlockTag: "elarni-policy-block",
		Groups: []router.PolicyGroupConfig{{Balancer: "g2", Member: "node-a", Members: []string{"node-a"}}},
	}))
	if got := dispatchHost("g1.test"); got != "elarni-policy-block" {
		t.Fatalf("invalidated g1 went to %q, want elarni-policy-block", got)
	}
	if freedomHits.Load() != 0 {
		t.Fatalf("freedom received %d leaked policy flows, want 0", freedomHits.Load())
	}
	// Confirm the hazard itself: unmanaged empty balancer falls back to default freedom handler.
	if got := dispatchHost("unmanaged.test"); got != "freedom" || freedomHits.Load() != 1 {
		t.Fatalf("unmanaged balancer went to %q (freedom hits=%d), want freedom/1", got, freedomHits.Load())
	}
	// Re-installing g1 after invalidation strictly increases its groupGeneration (never resets to 1).
	common.Must2(r.InstallPolicyGroups(router.PolicyConfig{
		Revision: 12, BlockTag: "elarni-policy-block",
		Groups: []router.PolicyGroupConfig{
			{Balancer: "g1", Member: "node-a", Members: []string{"node-a"}},
			{Balancer: "g2", Member: "node-a", Members: []string{"node-a"}},
		},
	}))
	if gen, ok := r.GroupGeneration("g1"); !ok || gen <= 3 {
		t.Fatalf("re-installed g1 generation = %d (ok=%v), want > 3", gen, ok)
	}
}
