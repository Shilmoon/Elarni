package xray

import (
	"encoding/json"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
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

// An outbound closed for another reason than a name without an address is a server the policy
// cannot count on: the policy is off, and its reserve is neither asked nor spent.
func TestReserveClosedServerTurnsThePolicyOff(t *testing.T) {
	c := newReserveCore(t, "b")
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
	c := newReserveCore(t, "a")
	status := c.startMissing(reserveTimings(), "a")
	closed := json.RawMessage(`{"tag":"a","protocol":"blackhole","settings":{"response":{"type":"http"}}}`)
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

// A restore that fails part of the way changes nothing: the servers it put in place before stay
// missing, closed, and in what the next reload compares with.
func TestReserveRestoreIsAllOrNothing(t *testing.T) {
	c := newReserveCore(t, "a", "b")
	c.startMissing(reserveTimings(), "a", "b")
	previous := addRestoredOutbound
	addRestoredOutbound = func(server *core.Instance, config *core.OutboundHandlerConfig) error {
		if config.Tag == "b" {
			return errors.New("refused")
		}
		return previous(server, config)
	}
	t.Cleanup(func() { addRestoredOutbound = previous })
	if err := c.restore("a", "b"); err == nil {
		t.Fatal("a restore that failed part of the way succeeded")
	}
	c.checkStillMissing("a", "b")
	addRestoredOutbound = previous
	if err := c.restore("a", "b"); err != nil {
		t.Fatal(err)
	}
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

// Each check of a reserve policy's start and of its way back downloads once, whatever the number
// of transfer pages: the start's round fits the hosts' start deadlines.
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
		if r, s := c.r.downloads.Load(), c.s.downloads.Load(); r != 1 || s != 1 {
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
