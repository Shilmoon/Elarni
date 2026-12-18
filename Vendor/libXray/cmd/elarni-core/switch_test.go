package main

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/xtls/libxray/share"
	"github.com/xtls/libxray/xray"
)

// A switch ends as a start's core start does: by itself, or when the tunnel's input closes, its
// context ends or the time limit passes. Those three return at once, while the switch may still hold
// the core's lock: the caller must not wait for it.
func TestSwitchEndsAsAStartWould(t *testing.T) {
	wait := switchWait
	switchWait = 200 * time.Millisecond
	t.Cleanup(func() { switchWait = wait })
	for _, test := range []struct {
		name string
		err  error
		want switchOutcome
	}{
		{"switched", nil, switched},
		{"refused", fmt.Errorf("%w: xray_config_invalid", xray.ErrRestartNeeded), switchRefused},
		{"failed", errors.New("xray_start_failed"), switchFailed},
	} {
		if got := runSwitch(context.Background(), nil, func() error { return test.err }); got != test.want {
			t.Errorf("%s: %v, want %v", test.name, got, test.want)
		}
	}
	// Longer than the broker waits for a closed child before it kills it.
	hung := make(chan struct{})
	t.Cleanup(func() { close(hung) })
	run := func() error { <-hung; return nil }
	closed := make(chan struct{})
	close(closed)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for name, end := range map[string]func() switchOutcome{
		"closed input": func() switchOutcome { return runSwitch(context.Background(), closed, run) },
		"context":      func() switchOutcome { return runSwitch(cancelled, nil, run) },
		"time limit":   func() switchOutcome { return runSwitch(context.Background(), nil, run) },
	} {
		began := time.Now()
		if got := end(); got != switchCut {
			t.Errorf("%s: %v, want the tunnel cut", name, got)
		}
		if took := time.Since(began); took > time.Second {
			t.Errorf("%s: returned after %v", name, took)
		}
	}
}

// The running tunnel takes the request of another server only when nothing but its configuration and
// failover servers differs, its Kill switch is off and no reserve policy needs a start's wait.
func TestSwitchTakesOnlyAnotherServer(t *testing.T) {
	strip := func(request *vpnRequest) { request.Config, request.Failover, request.RestoreToken = "", nil, "" }
	running := vpnRequest{Config: "a", AssetRevision: "r", MemoryLimitMB: 64, StreamMetrics: true,
		RoutePolicy: &share.WindowsRoutePolicy{IncludedRoutes: []string{"0.0.0.0/0"}}, Failover: testSwitchSpec()}
	next := running
	next.Config, next.Failover = "b", nil
	if !switchable(running, next, strip, next.RoutePolicy, next.Failover) {
		t.Fatal("a switch to another server was refused")
	}
	for name, change := range map[string]func(*vpnRequest){
		"geofiles":     func(r *vpnRequest) { r.AssetRevision = "s" },
		"memory limit": func(r *vpnRequest) { r.MemoryLimitMB = 128 },
		"routes":       func(r *vpnRequest) { r.RoutePolicy = &share.WindowsRoutePolicy{IncludedRoutes: []string{"10.0.0.0/8"}} },
		"recording":    func(r *vpnRequest) { r.RecordDiagnostics = true },
		"Kill switch": func(r *vpnRequest) {
			r.RoutePolicy = &share.WindowsRoutePolicy{IncludedRoutes: []string{"0.0.0.0/0"}, BlockWithoutVPN: true}
		},
		"reserve": func(r *vpnRequest) { r.Failover = testSwitchSpec(); r.Failover.Reserve = []string{"r"} },
	} {
		asked, from := next, running
		change(&asked)
		if name == "Kill switch" {
			change(&from)
		}
		if switchable(from, asked, strip, asked.RoutePolicy, asked.Failover) {
			t.Errorf("a switch with another %s was taken", name)
		}
	}
}

func testSwitchSpec() *xray.FailoverSpec {
	return &xray.FailoverSpec{Balancer: "elarni-failover", Members: []string{"a", "b"}}
}
