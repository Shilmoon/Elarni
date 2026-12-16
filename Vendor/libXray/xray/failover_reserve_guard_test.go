package xray

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy/blackhole"
	"github.com/xtls/xray-core/transport/internet"
)

// A reserve the core started on, as a core before it had moved to, does not outrank a working
// ordinary server: the policy's start begins with its first one.
func TestReserveStartDoesNotKeepAReserveTheCoreStartedOn(t *testing.T) {
	c := newReserveCoreOn(t, "r")
	status := c.start(reserveTimings())
	if status.Active != "a" || status.Exhausted {
		t.Fatalf("after the start: %+v", status)
	}
	if c.r.accepted.Load() != 0 {
		t.Fatalf("the reserve was asked %d times", c.r.accepted.Load())
	}
}

// An ordinary server the core started on stays the one it begins with.
func TestReserveStartKeepsAnOrdinaryServerTheCoreStartedOn(t *testing.T) {
	c := newReserveCoreOn(t, "b")
	if status := c.start(reserveTimings()); status.Active != "b" || status.Exhausted {
		t.Fatalf("after the start: %+v", status)
	}
}

// With no ordinary server's name resolved, a reserve qualifies only with a transfer that passed,
// not on its 204 alone.
func TestReserveStartQualifiesAReserveOnlyWithATransfer(t *testing.T) {
	for name, test := range map[string]struct {
		unavailable []string
		active      string
		exhausted   bool
	}{
		"first reserve":  {[]string{"r"}, "s", false},
		"both reserves":  {[]string{"r", "s"}, "r", true},
		"second reserve": {[]string{"s"}, "r", false},
	} {
		t.Run(name, func(t *testing.T) {
			c := newReserveCore(t, "a", "b")
			for _, tag := range test.unavailable {
				c.servers[tag].unavailable.Store(true)
			}
			status := c.startMissing(reserveTimings(), "a", "b")
			if status.Active != test.active || status.Exhausted != test.exhausted {
				t.Fatalf("after the start: %+v", status)
			}
		})
	}
}

// An outbound closed for another reason than a name without an address, by any name Xray gives a
// blackhole, is a server the policy cannot count on: the policy is off, and its reserve is neither
// asked nor spent.
func TestReserveClosedServerTurnsThePolicyOff(t *testing.T) {
	for _, protocol := range []string{"blackhole", "block", "Block", "BLACKHOLE"} {
		t.Run(protocol, func(t *testing.T) {
			c := newReserveCoreAs(t, "", protocol, "b")
			c.quiet("a")
			status := c.start(reserveTimings())
			if slices.ContainsFunc(status.Members, func(member FailoverMember) bool { return member.Reserve || member.Tag == "r" }) {
				t.Fatalf("the reserve stays: %+v", status)
			}
			go c.fetch("site.test", "/", time.Second)
			time.Sleep(time.Second)
			if c.r.accepted.Load()+c.s.accepted.Load() != 0 {
				t.Fatalf("the reserve was asked: r %d, s %d", c.r.accepted.Load(), c.s.accepted.Load())
			}
		})
	}
}

// A policy that does not run for a server closed for another reason leaves no reserve in use: a
// core that started on one moves to the ordinary server, even the only one, and the traffic goes
// there; with no ordinary server open the start fails.
func TestReserveFallbackLeavesAReserveTheCoreStartedOn(t *testing.T) {
	spec := FailoverSpec{Balancer: "elarni-failover", Members: []string{"a", "r", "s"}, Reserve: []string{"r", "s"},
		Targets: reserveSpec().Targets, Transfers: reserveSpec().Transfers}
	t.Run("one ordinary server", func(t *testing.T) {
		c := newReserveCoreOn(t, "r", "s")
		if err := startFailover(spec, reserveTimings()); err == nil || errors.Is(err, ErrFailoverNoServer) {
			t.Fatalf("start: %v", err)
		}
		if answer := c.fetch("site.test", "/", 5*time.Second); answer != "a" {
			t.Fatalf("through the core: %q", answer)
		}
		if c.r.accepted.Load() != 0 {
			t.Fatalf("the reserve was asked %d times", c.r.accepted.Load())
		}
	})
	t.Run("no ordinary server", func(t *testing.T) {
		newReserveCoreOn(t, "r", "a", "s")
		if err := startFailover(spec, reserveTimings()); !errors.Is(err, ErrFailoverNoServer) {
			t.Fatalf("start: %v", err)
		}
	})
}

// A server named missing whose outbound is open is not replaced.
func TestReserveOpenServerNamedMissingIsNotReplaced(t *testing.T) {
	c := newReserveCore(t)
	if err := startFailover(missingSpec("b"), reserveTimings()); err == nil {
		status, _ := ReadFailover()
		if slices.ContainsFunc(status.Members, func(member FailoverMember) bool { return member.Reserve || member.State == "missing" }) {
			t.Fatalf("the policy holds: %+v", status)
		}
	}
	if err := c.restore("b"); err == nil {
		t.Fatal("an open server was replaced")
	}
}

// A policy none of whose servers has an open outbound does not start, and says so.
func TestReserveWithNoOpenServerDoesNotStart(t *testing.T) {
	newReserveCore(t, "a", "b", "r", "s")
	for name, missing := range map[string][]string{"all missing": {"a", "b", "r", "s"}, "reserves closed": {"a", "b"}} {
		t.Run(name, func(t *testing.T) {
			err := startFailover(missingSpec(missing...), reserveTimings())
			StopFailover()
			if !errors.Is(err, ErrFailoverNoServer) {
				t.Fatalf("start: %v", err)
			}
		})
	}
}

// A replacement that is closed itself restores nothing, directly or by a reload.
func TestReserveDoesNotRestoreAClosedOutbound(t *testing.T) {
	for _, protocol := range []string{"blackhole", "block", "Block", "BlackHole"} {
		t.Run(protocol, func(t *testing.T) {
			// The server is missing under another of the blackhole's names.
			c := newReserveCoreAs(t, "", "BLOCK", "a")
			status := c.startMissing(reserveTimings(), "a")
			closed := json.RawMessage(`{"tag":"a","protocol":"` + protocol + `","settings":{"response":{"type":"http"}}}`)
			if err := RestoreFailover(status.RestoreToken, []json.RawMessage{closed}); err == nil {
				t.Fatal("a closed outbound was restored")
			}
			next := c.reconfigured(func(config map[string]any) {
				var outbound map[string]any
				_ = json.Unmarshal(closed, &outbound)
				config["outbounds"].([]any)[0] = outbound
			})
			if err := ReloadRoutingRestoring(next, status.RestoreToken); err == nil {
				t.Fatal("a reload restored a closed outbound")
			}
			time.Sleep(100 * time.Millisecond)
			if now, _ := ReadFailover(); memberStates(now)["a"] != "missing" {
				t.Fatalf("after the closed replacements: %+v", now)
			}
		})
	}
}

// A network change does not end the verdict that no server works: only a server that qualifies
// on the new path does.
func TestReserveKeepsNoWorkingServerOverANetworkChange(t *testing.T) {
	c := newReserveCore(t)
	c.quiet("a", "b", "r", "s")
	timings := reserveTimings()
	timings.retries = []time.Duration{time.Hour}
	status := c.start(timings)
	if !status.Exhausted {
		t.Fatalf("after the start: %+v", status)
	}
	var cleared atomic.Bool
	stop := make(chan struct{})
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if now, running := ReadFailover(); running && !now.Exhausted {
				cleared.Store(true)
			}
			time.Sleep(time.Millisecond)
		}
	}()
	internet.SocketPathChanged()
	waitFailover(t, "the round on the new path", func(now FailoverStatus) bool { return now.Checks > status.Checks })
	time.Sleep(200 * time.Millisecond)
	close(stop)
	<-watched
	if cleared.Load() {
		t.Fatal("the network change said a server works")
	}
}

// A check that passed on the path before a network change qualifies nothing on the new one.
func TestReserveStartDropsAVerdictFromTheOldPath(t *testing.T) {
	c := newReserveCore(t)
	c.a.delay.Store(int64(150 * time.Millisecond))
	c.a.answers.Store(1)
	if err := startFailover(reserveSpec(), reserveTimings()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for c.a.accepted.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	internet.SocketPathChanged()
	status := waitFailover(t, "the first verdict", func(status FailoverStatus) bool { return !status.Pending })
	if status.Active != "b" {
		t.Fatalf("a verdict of the old path: %+v", status)
	}
}

// A first check of the way back speaks for the reserve that was in use when it passed: after that
// reserve failed and another took the traffic, the way back begins again with two checks.
func TestReserveWayBackStartsOverAfterTheReserveChanged(t *testing.T) {
	c := newReserveCore(t)
	c.quiet("a", "b")
	timings := reserveTimings()
	timings.returns = []time.Duration{100 * time.Millisecond, 200 * time.Millisecond}
	timings.confirm = 2 * time.Second
	if status := c.start(timings); status.Active != "r" {
		t.Fatalf("after the start: %+v", status)
	}
	before := c.a.accepted.Load()
	c.a.silent.Store(false)
	deadline := time.Now().Add(5 * time.Second)
	for c.a.accepted.Load() == before && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	// The first check of a passed; a fails the round that follows the reserve's failure.
	time.Sleep(100 * time.Millisecond)
	c.a.fake.Store(true)
	c.quiet("r")
	go c.fetch("site.test", "/", time.Second)
	waitFailover(t, "the second reserve", func(status FailoverStatus) bool { return status.Active == "s" })
	c.a.fake.Store(false)
	from := c.a.accepted.Load()
	waitFailover(t, "the way back", func(status FailoverStatus) bool { return status.Active == "a" })
	// Two checks and a transfer, each a connection.
	if asked := c.a.accepted.Load() - from; asked < 3 {
		t.Fatalf("back after %d connections", asked)
	}
}

// A restore is bound to the selector and the network path its lookups were made for.
func TestReserveRestoreTokenBindsTheSelectorAndThePath(t *testing.T) {
	c := newReserveCore(t, "a")
	old := c.startMissing(reserveTimings(), "a").RestoreToken
	if old == "" {
		t.Fatal("no restore token")
	}
	if err := c.restoreWith("", "a"); !errors.Is(err, ErrRestoreStale) {
		t.Fatalf("without a token: %v", err)
	}
	internet.SocketPathChanged()
	fresh := waitFailover(t, "the new path's token", func(status FailoverStatus) bool { return status.RestoreToken != old }).RestoreToken
	if err := c.restoreWith(old, "a"); !errors.Is(err, ErrRestoreStale) {
		t.Fatalf("with the old path's token: %v", err)
	}
	if err := ReloadRoutingRestoring(c.reconfigured(func(map[string]any) {}, "a"), old); !errors.Is(err, ErrRestoreStale) {
		t.Fatalf("a reload with the old path's token: %v", err)
	}
	if err := ReloadRouting(c.reconfigured(func(map[string]any) {}, "a")); !errors.Is(err, ErrRestoreStale) {
		t.Fatalf("a reload without a token: %v", err)
	}
	StopFailover()
	c.startMissing(reserveTimings(), "a")
	if err := c.restoreWith(fresh, "a"); !errors.Is(err, ErrRestoreStale) {
		t.Fatalf("with the token of the selector before: %v", err)
	}
	if err := c.restore("a"); err != nil {
		t.Fatal(err)
	}
	waitFailover(t, "the restore", func(status FailoverStatus) bool {
		return memberStates(status)["a"] != "missing" && status.RestoreToken == ""
	})
}

// A restore that fails part of the way changes nothing: no connection goes through a server it
// built before, and those stay missing, closed, and in what the next reload compares with.
func TestReserveRestoreIsAllOrNothing(t *testing.T) {
	c := newReserveCore(t, "a", "b")
	c.startMissing(reserveTimings(), "a", "b")
	coreServerMu.Lock()
	server := coreServer
	coreServerMu.Unlock()
	manager := server.GetFeature(outbound.ManagerType()).(outbound.Manager)
	previous := createRestoredOutbound
	createRestoredOutbound = func(server *core.Instance, config *core.OutboundHandlerConfig) (any, error) {
		if config.Tag != "b" {
			return previous(server, config)
		}
		// While the second one is being built, the first one routes nothing.
		handler, _ := manager.GetHandler("a").(*proxyman.Handler)
		if _, closed := handler.GetOutbound().(*blackhole.Handler); !closed {
			t.Error("the first restored outbound is in use before the restore is")
		}
		dialThrough(server, "a")
		if c.a.accepted.Load() != 0 {
			t.Error("a connection went through the first restored outbound before the restore did")
		}
		return nil, errors.New("refused")
	}
	t.Cleanup(func() { createRestoredOutbound = previous })
	if err := c.restore("a", "b"); err == nil {
		t.Fatal("a restore that failed part of the way succeeded")
	}
	c.checkStillMissing("a", "b")
	createRestoredOutbound = previous
	if err := c.restore("a", "b"); err != nil {
		t.Fatal(err)
	}
}

// dialThrough opens a connection through the outbound tag, asks it for a page and waits a little
// for its server.
func dialThrough(server *core.Instance, tag string) {
	ctx := session.SetForcedOutboundTagToContext(context.Background(), tag)
	connection, err := core.Dial(ctx, server, xnet.TCPDestination(xnet.DomainAddress("site.test"), 80))
	if err != nil {
		return
	}
	defer connection.Close()
	_, _ = fmt.Fprintf(connection, "GET / HTTP/1.1\r\nHost: site.test\r\n\r\n")
	time.Sleep(300 * time.Millisecond)
}

// A network change that comes while the selector commits a verdict waits for it: what was checked
// on the path before is committed before the change, never after.
func TestReserveNetworkChangeWaitsForACommit(t *testing.T) {
	c := newReserveCore(t)
	var once sync.Once
	changed := make(chan struct{})
	var passed atomic.Bool
	failoverCommitting = func() {
		once.Do(func() {
			go func() {
				internet.SocketPathChanged()
				close(changed)
			}()
			select {
			case <-changed:
				passed.Store(true)
			case <-time.After(100 * time.Millisecond):
			}
		})
	}
	t.Cleanup(func() {
		StopFailover()
		failoverCommitting = nil
	})
	status := c.start(reserveTimings())
	<-changed
	if passed.Load() {
		t.Fatal("a network change went past a commit")
	}
	if status.Active != "a" {
		t.Fatalf("after the start: %+v", status)
	}
	// The change comes after the verdict, which took one check: the server in use is checked again on
	// the new path, which may be done before the start's status is read.
	waitFailover(t, "the check on the new path", func(now FailoverStatus) bool { return now.Checks > 1 })
}

// A network change while a reload restores a missing server and builds its rules waits for the
// reload: the restore is committed with the path its lookups were made on, or not at all.
func TestReserveNetworkChangeWaitsForARestoringReload(t *testing.T) {
	c := newReserveCore(t, "a")
	status := c.startMissing(reserveTimings(), "a")
	var once sync.Once
	changed := make(chan struct{})
	var passed atomic.Bool
	failoverCommitting = func() {
		once.Do(func() {
			go func() {
				internet.SocketPathChanged()
				close(changed)
			}()
			select {
			case <-changed:
				passed.Store(true)
			case <-time.After(100 * time.Millisecond):
			}
		})
	}
	t.Cleanup(func() {
		StopFailover()
		failoverCommitting = nil
	})
	// The first commit the hook sees is the reload's.
	if err := ReloadRoutingRestoring(c.reconfigured(func(map[string]any) {}, "a"), status.RestoreToken); err != nil {
		t.Fatal(err)
	}
	<-changed
	if passed.Load() {
		t.Fatal("a network change went past the reload's commit")
	}
	waitFailover(t, "the restore", func(now FailoverStatus) bool { return memberStates(now)["a"] != "missing" })
}

// A reload whose rules do not build restores nothing either.
func TestReserveReloadThatFailsRestoresNothing(t *testing.T) {
	c := newReserveCore(t, "a")
	status := c.startMissing(reserveTimings(), "a")
	broken := c.reconfigured(func(config map[string]any) {
		routing := config["routing"].(map[string]any)
		routing["rules"] = append(routing["rules"].([]any), map[string]any{"type": "field", "domain": []string{"full:x.test"},
			"balancerTag": "nowhere"})
	}, "a")
	if err := ReloadRoutingRestoring(broken, status.RestoreToken); err == nil || errors.Is(err, ErrRestartNeeded) {
		t.Fatalf("a reload whose rules do not build: %v", err)
	}
	c.checkStillMissing("a")
	if err := ReloadRoutingRestoring(c.reconfigured(func(map[string]any) {}, "a"), status.RestoreToken); err != nil {
		t.Fatal(err)
	}
	waitFailover(t, "the restore", func(status FailoverStatus) bool { return memberStates(status)["a"] != "missing" })
}

// checkStillMissing checks that servers tags are missing, closed, and closed in the running
// configuration.
func (c *reserveCore) checkStillMissing(tags ...string) {
	c.t.Helper()
	time.Sleep(100 * time.Millisecond)
	status, _ := ReadFailover()
	coreServerMu.Lock()
	closed := closedOutbounds(runningConfig)
	manager := coreServer.GetFeature(outbound.ManagerType()).(outbound.Manager)
	coreServerMu.Unlock()
	for _, tag := range tags {
		handler, _ := manager.GetHandler(tag).(*proxyman.Handler)
		_, blackholed := handler.GetOutbound().(*blackhole.Handler)
		if memberStates(status)[tag] != "missing" || !closed[tag] || !blackholed {
			c.t.Fatalf("server [%s] after a restore that failed: %+v, closed %v, outbound closed %v", tag, status, closed[tag], blackholed)
		}
	}
	if answer := c.fetch("site.test", "/", 5*time.Second); answer != status.Active {
		c.t.Fatalf("through the core: %q", answer)
	}
}

// A check of a reserve policy's start asks each transfer page at most once, within the time of one
// download, and a check of its way back downloads once: the start's round fits the hosts' start
// deadlines.
func TestReserveChecksDownloadOncePerAttempt(t *testing.T) {
	spec := reserveSpec()
	spec.Transfers = append(spec.Transfers, FailoverTarget{URL: "https://probe.test/big?again"})
	t.Run("start", func(t *testing.T) {
		c := newReserveCore(t)
		c.quiet("a", "b")
		c.r.unavailable.Store(true)
		c.s.unavailable.Store(true)
		if err := startFailover(spec, reserveTimings()); err != nil {
			t.Fatal(err)
		}
		waitFailover(t, "the first verdict", func(status FailoverStatus) bool { return !status.Pending })
		if r, s := c.r.downloads.Load(), c.s.downloads.Load(); r != 2 || s != 2 {
			t.Fatalf("downloads: r %d, s %d", r, s)
		}
	})
	t.Run("way back", func(t *testing.T) {
		c := newReserveCore(t)
		c.quiet("a", "b")
		timings := reserveTimings()
		timings.returns = []time.Duration{100 * time.Millisecond, time.Hour}
		if err := startFailover(spec, timings); err != nil {
			t.Fatal(err)
		}
		waitFailover(t, "the first verdict", func(status FailoverStatus) bool { return !status.Pending })
		c.a.unavailable.Store(true)
		c.a.silent.Store(false)
		time.Sleep(time.Second)
		if a := c.a.downloads.Load(); a != 1 {
			t.Fatalf("downloads of the way back: %d", a)
		}
	})
}

// The worst start round of a policy (three ordinary servers and two reserve ones, each check with
// one download) fits the budget the hosts wait for its verdict.
func TestReserveStartRoundFitsTheVerdictBudget(t *testing.T) {
	if bound := failoverStartBound(defaultFailoverTimings); bound > failoverVerdictBudget {
		t.Fatalf("a start round takes up to %s, the budget is %s", bound, failoverVerdictBudget)
	}
}

// A reserve whose first transfer page is down for it qualifies on its other one at the start.
func TestReserveStartAsksTheOtherTransferPage(t *testing.T) {
	spec := reserveSpec()
	spec.Transfers = append(spec.Transfers, FailoverTarget{URL: "https://probe.test/big?again"})
	c := newReserveCore(t)
	c.quiet("a", "b", "s")
	first := ""
	c.r.lost.Store(&first)
	if err := startFailover(spec, reserveTimings()); err != nil {
		t.Fatal(err)
	}
	status := waitFailover(t, "the first verdict", func(status FailoverStatus) bool { return !status.Pending })
	if status.Active != "r" || status.Exhausted {
		t.Fatalf("after the start: %+v", status)
	}
}

// Each ordinary server's checks of the way back take the transfer pages in turn: with one page down
// everywhere, or down for the server that answers again, and the other ordinary server failing its
// transfers, the traffic still goes back.
func TestReserveWayBackTakesEachServersPagesInTurn(t *testing.T) {
	again := "again"
	first := ""
	for name, down := range map[string]map[string]*string{
		"second page down":                 {"a": &again, "b": &again, "r": &again, "s": &again},
		"first page down for the way back": {"a": &first},
	} {
		t.Run(name, func(t *testing.T) {
			spec := reserveSpec()
			spec.Transfers = append(spec.Transfers, FailoverTarget{URL: "https://probe.test/big?again"})
			c := newReserveCore(t)
			for tag, page := range down {
				c.servers[tag].lost.Store(page)
			}
			c.quiet("a", "b")
			if err := startFailover(spec, reserveTimings()); err != nil {
				t.Fatal(err)
			}
			if status := waitFailover(t, "the first verdict", func(status FailoverStatus) bool { return !status.Pending }); status.Active != "r" {
				t.Fatalf("after the start: %+v", status)
			}
			c.b.unavailable.Store(true)
			c.a.silent.Store(false)
			c.b.silent.Store(false)
			waitFailover(t, "the way back", func(status FailoverStatus) bool { return status.Active == "a" })
		})
	}
}

// A policy that does not run leaves a reserve the core started on for an ordinary server that takes
// connections: not one whose outbound is closed, nor one the core has no outbound for, and the
// traffic goes there.
func TestReserveFallbackTakesOnlyALiveOrdinaryServer(t *testing.T) {
	t.Run("closed first server", func(t *testing.T) {
		c := newReserveCoreAs(t, "r", "Block", "a")
		if err := startFailover(reserveSpec(), reserveTimings()); err != nil {
			t.Fatal(err)
		}
		if status, _ := ReadFailover(); status.Active != "b" {
			t.Fatalf("after the start: %+v", status)
		}
		if status, _ := ReadFailover(); slices.ContainsFunc(status.Members, func(m FailoverMember) bool { return m.Tag == "a" }) {
			t.Fatal("structurally closed ordinary member remained a candidate")
		}
		if answer := c.fetch("site.test", "/", 5*time.Second); answer != "b" {
			t.Fatalf("through the core: %q", answer)
		}
	})
	t.Run("first server without an outbound", func(t *testing.T) {
		c := newReserveCoreOn(t, "r")
		spec := reserveSpec()
		spec.Members = []string{"x", "a", "r", "s"}
		if err := startFailover(spec, reserveTimings()); err == nil || errors.Is(err, ErrFailoverNoServer) {
			t.Fatalf("start: %v", err)
		}
		if answer := c.fetch("site.test", "/", 5*time.Second); answer != "a" {
			t.Fatalf("through the core: %q", answer)
		}
	})
	t.Run("no live ordinary server", func(t *testing.T) {
		newReserveCoreOn(t, "r", "a")
		spec := reserveSpec()
		spec.Members = []string{"x", "a", "r", "s"}
		if err := startFailover(spec, reserveTimings()); !errors.Is(err, ErrFailoverNoServer) {
			t.Fatalf("start: %v", err)
		}
	})
}

// A transfer page that takes the connection and never answers leaves the other page time to qualify
// a server at the start, within the time of one download.
func TestReserveStartOutlastsASilentTransferPage(t *testing.T) {
	spec := reserveSpec()
	spec.Transfers = append(spec.Transfers, FailoverTarget{URL: "https://probe.test/big?again"})
	c := newReserveCore(t)
	c.quiet("a", "b")
	first := ""
	c.r.hung.Store(&first)
	c.s.hung.Store(&first)
	if err := startFailover(spec, reserveTimings()); err != nil {
		t.Fatal(err)
	}
	status := waitFailover(t, "the first verdict", func(status FailoverStatus) bool { return !status.Pending })
	if status.Active != "r" || status.Exhausted {
		t.Fatalf("after the start: %+v", status)
	}
}

// A reload that adds an outbound and restores missing servers shows none of them while it stages
// them: one whose restore fails leaves the outbound it adds out of the core too.
func TestReserveRestoringReloadShowsNothingWhileItStages(t *testing.T) {
	c := newReserveCore(t, "a", "b")
	status := c.startMissing(reserveTimings(), "a", "b")
	coreServerMu.Lock()
	manager := coreServer.GetFeature(outbound.ManagerType()).(outbound.Manager)
	coreServerMu.Unlock()
	previous := createRestoredOutbound
	t.Cleanup(func() { createRestoredOutbound = previous })
	createRestoredOutbound = func(server *core.Instance, config *core.OutboundHandlerConfig) (any, error) {
		if manager.GetHandler("extra") != nil {
			t.Error("the outbound the reload adds is in the core while its restores are staged")
		}
		if config.Tag == "b" {
			return nil, errors.New("refused")
		}
		return previous(server, config)
	}
	next := c.reconfigured(func(config map[string]any) {
		config["outbounds"] = append(config["outbounds"].([]any), map[string]any{"tag": "extra", "protocol": "freedom",
			"settings": map[string]any{"redirect": c.side.address}})
	}, "a", "b")
	if err := ReloadRoutingRestoring(next, status.RestoreToken); err == nil {
		t.Fatal("a reload whose restore failed succeeded")
	}
	if manager.GetHandler("extra") != nil {
		t.Fatal("a reload that failed left the outbound it adds")
	}
	c.checkStillMissing("a", "b")
}

// A restore puts its servers' outbounds, and a reload the outbounds it adds with them, in place in
// one step of the outbound manager (ReplaceHandlers), once a reload's rules are built and before
// they are in use: no connection finds one of them restored while another is still closed.
func TestReserveRestorePublishesItsOutboundsInOneStep(t *testing.T) {
	var batches [][]string
	previous := replaceOutbounds
	t.Cleanup(func() { replaceOutbounds = previous })
	var check func()
	replaceOutbounds = func(manager *proxyman.Manager, handlers []outbound.Handler, removed ...string) ([]outbound.Handler, error) {
		var tags []string
		for _, handler := range handlers {
			tags = append(tags, handler.Tag())
		}
		slices.Sort(tags)
		batches = append(batches, tags)
		if check != nil {
			check()
		}
		return previous(manager, handlers, removed...)
	}
	t.Run("restore", func(t *testing.T) {
		batches = nil
		c := newReserveCore(t, "a", "b")
		c.startMissing(reserveTimings(), "a", "b")
		if err := c.restore("a", "b"); err != nil {
			t.Fatal(err)
		}
		if !slices.EqualFunc(batches, [][]string{{"a", "b"}}, slices.Equal) {
			t.Fatalf("published: %v", batches)
		}
	})
	t.Run("reload", func(t *testing.T) {
		batches = nil
		c := newReserveCore(t, "a", "b")
		status := c.startMissing(reserveTimings(), "a", "b")
		coreServerMu.Lock()
		server := coreServer
		coreServerMu.Unlock()
		manager := server.GetFeature(outbound.ManagerType()).(outbound.Manager)
		routes := server.GetFeature(routing.RouterType()).(routing.Router)
		check = func() {
			for _, tag := range []string{"a", "b"} {
				handler, _ := manager.GetHandler(tag).(*proxyman.Handler)
				if _, closed := handler.GetOutbound().(*blackhole.Handler); !closed {
					t.Errorf("server [%s] was restored before the step", tag)
				}
			}
			if manager.GetHandler("extra") != nil {
				t.Error("the added outbound is in the core before the step")
			}
			if slices.ContainsFunc(routes.ListRule(), func(route routing.Route) bool { return route.GetRuleTag() == "extra" }) {
				t.Error("the reload's rules are in use before their outbounds")
			}
		}
		t.Cleanup(func() { check = nil })
		next := c.reconfigured(func(config map[string]any) {
			config["outbounds"] = append(config["outbounds"].([]any), map[string]any{"tag": "extra", "protocol": "freedom",
				"settings": map[string]any{"redirect": c.side.address}})
			routing := config["routing"].(map[string]any)
			routing["rules"] = append([]any{map[string]any{"type": "field", "domain": []string{"full:extra.test"},
				"outboundTag": "extra", "ruleTag": "extra"}}, routing["rules"].([]any)...)
		}, "a", "b")
		if err := ReloadRoutingRestoring(next, status.RestoreToken); err != nil {
			t.Fatal(err)
		}
		if !slices.EqualFunc(batches, [][]string{{"a", "b", "extra"}}, slices.Equal) {
			t.Fatalf("published: %v", batches)
		}
		if answer := c.fetch("extra.test", "/", 5*time.Second); answer != "side" {
			t.Fatalf("through the added outbound: %q", answer)
		}
	})
}

// A loss of the path that a watcher reports at once (FailoverPathLost), before its debounced network
// change, voids what was checked on the path before: a start verdict, and a restore looked up there.
func TestReservePromptPathLossVoidsTheOldPath(t *testing.T) {
	t.Run("verdict", func(t *testing.T) {
		c := newReserveCore(t)
		c.a.delay.Store(int64(150 * time.Millisecond))
		c.a.answers.Store(1)
		if err := startFailover(reserveSpec(), reserveTimings()); err != nil {
			t.Fatal(err)
		}
		for deadline := time.Now().Add(5 * time.Second); c.a.accepted.Load() == 0 && time.Now().Before(deadline); {
			time.Sleep(time.Millisecond)
		}
		FailoverPathLost()
		if status := waitFailover(t, "the first verdict", func(status FailoverStatus) bool { return !status.Pending }); status.Active != "b" {
			t.Fatalf("a verdict of the old path: %+v", status)
		}
	})
	t.Run("restore", func(t *testing.T) {
		c := newReserveCore(t, "a")
		status := c.startMissing(reserveTimings(), "a")
		FailoverPathLost()
		if err := c.restoreWith(status.RestoreToken, "a"); !errors.Is(err, ErrRestoreStale) {
			t.Fatalf("a restore looked up before the loss: %v", err)
		}
		c.checkStillMissing("a")
	})
}

// A network change whose path generation the core advanced before the selector heard of it voids a
// verdict committed meanwhile.
func TestReserveStartDropsAVerdictOnceThePathGenerationMoved(t *testing.T) {
	c := newReserveCore(t)
	c.a.delay.Store(int64(150 * time.Millisecond))
	c.a.answers.Store(1)
	previous := socketPathGeneration
	var moved atomic.Bool
	socketPathGeneration = func() uint64 {
		if moved.Load() {
			return previous() + 1
		}
		return previous()
	}
	t.Cleanup(func() {
		StopFailover()
		socketPathGeneration = previous
	})
	if err := startFailover(reserveSpec(), reserveTimings()); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); c.a.accepted.Load() == 0 && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	moved.Store(true)
	if status := waitFailover(t, "the first verdict", func(status FailoverStatus) bool { return !status.Pending }); status.Active != "b" {
		t.Fatalf("a verdict of the old path: %+v", status)
	}
}

// After a loss of the path reported at once, the selector checks nothing until the network change
// the watcher makes once the path settled: a probe on a path that is still settling says nothing.
func TestReservePromptPathLossWaitsForTheNetworkChange(t *testing.T) {
	newReserveCore(t)
	timings := reserveTimings()
	timings.moveWait = time.Hour
	if err := startFailover(reserveSpec(), timings); err != nil {
		t.Fatal(err)
	}
	status := waitFailover(t, "the first verdict", func(status FailoverStatus) bool { return !status.Pending })
	FailoverPathLost()
	time.Sleep(200 * time.Millisecond)
	if now, _ := ReadFailover(); now.Checks != status.Checks {
		t.Fatalf("checked while the path settled: %+v", now)
	}
	internet.SocketPathChanged()
	waitFailover(t, "the check on the new path", func(now FailoverStatus) bool { return now.Checks > status.Checks })
}

// A directed connection must not use a reopened handler under a rule that was removed
// in the very same reload. Pause immediately after the manager publishes the handlers.
func TestReserveReloadDispatchUsesOneConfiguration(t *testing.T) {
	c := newReserveCore(t, "a")
	rule := func(target string) map[string]any {
		return map[string]any{"type": "field", "domain": []string{"full:during.test"}, "outboundTag": target}
	}
	c.raw = c.reconfigured(func(config map[string]any) {
		routing := config["routing"].(map[string]any)
		routing["rules"] = append([]any{rule("a")}, routing["rules"].([]any)...)
	})
	if err := StopXray(); err != nil {
		t.Fatal(err)
	}
	if err := RunXrayFromJSON(c.raw); err != nil {
		t.Fatal(err)
	}
	status := c.startMissing(reserveTimings(), "a")
	next := c.reconfigured(func(config map[string]any) {
		config["routing"].(map[string]any)["rules"].([]any)[0] = rule("direct")
	}, "a")
	original := replaceOutbounds
	defer func() { replaceOutbounds = original }()
	answer := make(chan string, 1)
	replaceOutbounds = func(m *proxyman.Manager, h []outbound.Handler, removed ...string) ([]outbound.Handler, error) {
		old, err := original(m, h, removed...)
		go func() { answer <- c.fetch("during.test", "/", 3*time.Second) }()
		select {
		case got := <-answer:
			t.Errorf("connection used a partially published reload: %s", got)
			answer <- got
		case <-time.After(150 * time.Millisecond):
		}
		return old, err
	}
	if err := ReloadRoutingRestoring(next, status.RestoreToken); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-answer:
		if got != "side" {
			t.Fatalf("route after commit: %q", got)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("the connection did not resume")
	}
}
