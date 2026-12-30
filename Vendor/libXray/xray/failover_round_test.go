package xray

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// roundScene is a core with one selector over servers, whose loop has ended: the test runs a round of it
// after the first server failed.
type roundScene struct {
	*failover
	servers []*failoverServer

	mu     sync.Mutex
	starts []string // the servers the round's probes dialed, in order
	at     []time.Time
}

// newRoundScene has a server for each letter of names: a capital one keeps silent, a small one answers.
func newRoundScene(t *testing.T, names string, timings failoverTimings, spec FailoverSpec) *roundScene {
	t.Helper()
	scene := &roundScene{}
	var outbounds []map[string]any
	spec.Balancer = "elarni-failover"
	for _, name := range strings.Split(names, "") {
		server := newFailoverServer(t, strings.ToLower(name))
		server.silent.Store(name != server.name)
		scene.servers = append(scene.servers, server)
		outbounds = append(outbounds, redirectTo(server.name, server.address))
		spec.Members = append(spec.Members, server.name)
	}
	if spec.Targets == nil {
		spec.Targets = []FailoverTarget{{URL: "http://probe.test/"}}
	}
	if timings.memberKeys == nil {
		// By their address they would share one name, and only two at a time are asked behind one name.
		timings.memberKeys = map[string][]string{}
		for _, tag := range spec.Members {
			timings.memberKeys[tag] = []string{tag + ".example"}
		}
	}
	timings.onDialStart = func(tag string, at time.Time, _ time.Duration) {
		scene.mu.Lock()
		defer scene.mu.Unlock()
		scene.starts, scene.at = append(scene.starts, tag), append(scene.at, at)
	}
	runFailoverOutbounds(t, outbounds...)
	scene.failover = detachedFailover(t, spec, timings)
	return scene
}

func (s *roundScene) dialed() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.starts, "")
}

func (s *roundScene) run() (active string, took time.Duration) {
	began := time.Now()
	s.round(context.Background(), "silent", began)
	return s.members[s.active].tag, time.Since(began)
}

// roundTimings are testFailoverTimings with a probe so long that a round which waits for a dead server
// to use it up fails the test, however busy the machine is.
func roundTimings() failoverTimings {
	timings := testFailoverTimings()
	timings.probe, timings.hedge, timings.step = 20*time.Second, 10*time.Second, 50*time.Millisecond
	return timings
}

// Several dead backups before the one that works do not cost a whole probe each, and one that had no
// time to answer is not held for failed.
func TestFailoverAsksTheNextBackupBesideOneThatKeepsSilent(t *testing.T) {
	timings := roundTimings()
	// The servers of the test share an address, behind which two are asked at a time.
	timings.scheduler = NewProbeScheduler(ProbeSchedulerOptions{MaxGlobalConcurrency: 8, MaxPerKeyConcurrency: 8, MinKeySpacing: time.Millisecond})
	defer timings.scheduler.Stop()
	scene := newRoundScene(t, "ABCDEf", timings, FailoverSpec{})
	if active, took := scene.run(); active != "f" || took >= scene.timings.probe {
		t.Fatalf("after %v the traffic goes to %s", took, active)
	}
	if dialed := scene.dialed(); dialed != "bcdef" {
		t.Fatalf("the servers were asked in the order %q", dialed)
	}
	for _, member := range scene.members[1:] {
		if !member.failedAt.IsZero() {
			t.Fatalf("%s failed although nothing was waited for: %+v", member.tag, member)
		}
	}
}

// The user's order holds: a server that answers within the step is taken with no other one asked, and
// of two that answer later the one whose answer comes first.
func TestFailoverTakesTheEarlierBackupThatAnswersInTime(t *testing.T) {
	for name, test := range map[string]struct {
		step, b, c time.Duration
		dialed     string
	}{
		"within the step": {10 * time.Second, 200 * time.Millisecond, 0, "b"},
		"after the step":  {50 * time.Millisecond, 500 * time.Millisecond, 15 * time.Second, "bc"},
	} {
		t.Run(name, func(t *testing.T) {
			timings := roundTimings()
			timings.step = test.step
			scene := newRoundScene(t, "Abc", timings, FailoverSpec{Targets: []FailoverTarget{{URL: "http://probe.test/slow"}}})
			scene.servers[1].slow, scene.servers[2].slow = test.b, test.c
			if active, _ := scene.run(); active != "b" || scene.dialed() != test.dialed {
				t.Fatalf("the traffic goes to %s after asking %q", active, scene.dialed())
			}
		})
	}
}

// A backup that answers but whose transfers hang is passed over, and those whose probes its answer ended
// are asked again.
func TestFailoverAsksAgainWhomAStalledBackupCutOff(t *testing.T) {
	timings := roundTimings()
	scene := newRoundScene(t, "Abcd", timings, FailoverSpec{
		Targets: []FailoverTarget{{URL: "http://probe.test/slow"}}, Transfers: []FailoverTarget{{URL: "http://probe.test/big"}}})
	scene.servers[1].slow = time.Second // answers long after c, which stalls
	scene.servers[2].frozen.Store(200)
	scene.servers[3].slow = 15 * time.Second
	if active, _ := scene.run(); active != "b" || !strings.HasPrefix(scene.dialed(), "bcb") {
		t.Fatalf("the traffic goes to %s after asking %q", active, scene.dialed())
	}
	if stalled := scene.members[2]; stalled.reason != "stalled" || !scene.members[1].failedAt.IsZero() {
		t.Fatalf("b %+v, c %+v", scene.members[1], stalled)
	}
}

// Nothing starts beside the probe of an XDNS server: an ordinary server whose answer ended it, and whose transfer
// then hangs, had it asked twice.
func TestFailoverAsksNobodyBesideAnXDNSServer(t *testing.T) {
	timings := roundTimings()
	scene := newRoundScene(t, "Abc", timings, FailoverSpec{
		Targets: []FailoverTarget{{URL: "http://probe.test/slow"}}, Transfers: []FailoverTarget{{URL: "http://probe.test/big"}}})
	scene.members[1].xdns = true
	scene.servers[1].slow = 10 * timings.step
	scene.servers[2].frozen.Store(200)
	if active, _ := scene.run(); active != "b" || scene.dialed() != "b" {
		t.Fatalf("the traffic goes to %s after asking %q", active, scene.dialed())
	}
}

// Every request to a reserve server is metered: it is asked for the first page first, whatever its turn, and for
// the next only when that one hangs.
func TestFailoverAsksAReserveForTheFirstPage(t *testing.T) {
	timings := roundTimings()
	timings.probe, timings.returns = 400*time.Millisecond, []time.Duration{time.Hour}
	scene := newRoundScene(t, "ABc", timings, FailoverSpec{
		Targets: []FailoverTarget{{URL: "http://probe.test/", ExpectedStatus: 200}, {URL: "http://probe.test/slow", ExpectedStatus: 200}}})
	scene.policy = true
	scene.members[2].reserve = true
	scene.servers[2].slow = 15 * time.Second
	if active, _ := scene.run(); active != "c" || strings.Count(scene.dialed(), "c") != 1 {
		t.Fatalf("the traffic goes to %s after asking %q", active, scene.dialed())
	}
}

// A metered reserve server, an XDNS server and one that failed lately are asked only once every server
// before them failed.
func TestFailoverKeepsServersForLaterUntilTheOthersFailed(t *testing.T) {
	for name, hold := range map[string]func(*failoverMember){
		"a reserve":           func(member *failoverMember) { member.reserve = true },
		"an XDNS server":      func(member *failoverMember) { member.xdns = true },
		"one that failed now": func(member *failoverMember) { member.failedAt = time.Now().Add(-time.Minute) },
	} {
		t.Run(name, func(t *testing.T) {
			timings := roundTimings()
			timings.probe, timings.cooldown, timings.revisit = 400*time.Millisecond, time.Hour, time.Second
			scene := newRoundScene(t, "ABCd", timings, FailoverSpec{})
			scene.policy = name == "a reserve"
			hold(scene.members[3])
			active, _ := scene.run()
			// Strict probes want a status the reserve's page has not got here: only the order counts.
			if dialed := scene.dialed(); dialed != "bcd" || !scene.policy && active != "d" {
				t.Fatalf("the traffic goes to %s after asking %q", active, dialed)
			}
			scene.mu.Lock()
			defer scene.mu.Unlock()
			if first, last := scene.at[1].Sub(scene.at[0]), scene.at[2].Sub(scene.at[1]); first >= timings.probe || last < timings.probe {
				t.Fatalf("the second server was asked after %v, the last one %v later", first, last)
			}
		})
	}
}

// Where two probes may run at once (iOS, or servers that share a name), the servers' first pages go
// before the second ones of the dead, never more than two at a time and spaced as ever.
func TestFailoverAsksServersBeforeSecondPagesWithTwoProbesAtOnce(t *testing.T) {
	const second = time.Second
	for name, options := range map[string]ProbeSchedulerOptions{
		"two in all":      {MaxGlobalConcurrency: 2},
		"two of one name": {MaxGlobalConcurrency: 8},
	} {
		t.Run(name, func(t *testing.T) {
			base := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
			clock := newFakeProbeClock(base)
			options.MaxPerKeyConcurrency, options.MinKeySpacing, options.Clock = 2, DefaultProbeKeySpacing, clock
			timings := defaultFailoverTimings
			timings.scheduler = NewProbeScheduler(options)
			defer timings.scheduler.Stop()
			timings.memberKeys = map[string][]string{}
			for _, tag := range strings.Split("abcde", "") {
				timings.memberKeys[tag] = []string{tag + ".example"}
				if options.MaxGlobalConcurrency != 2 && tag != "a" {
					timings.memberKeys[tag] = append(timings.memberKeys[tag], "shared.example")
				}
			}
			scene := newRoundScene(t, "ABCDe", timings, FailoverSpec{
				Targets: []FailoverTarget{{URL: "http://probe.test/"}, {URL: "http://probe.test/two"}}})
			done := make(chan struct{})
			go func() {
				defer close(done)
				scene.round(context.Background(), "silent", time.Time{})
			}()
			for running := true; running; {
				select {
				case <-done:
					running = false
				case <-time.After(20 * time.Millisecond): // what the last step started has reached its next timer
					if clock.Now().Sub(base) > time.Minute {
						t.Fatal("the round does not end")
					}
					clock.Advance(100 * time.Millisecond)
				}
			}
			scene.mu.Lock()
			defer scene.mu.Unlock()
			var after []time.Duration
			for _, at := range scene.at {
				after = append(after, at.Sub(base))
			}
			// b and c hold both places until their probes end after 3 s; the queue then has the second
			// page of b and c, and before them d and e.
			if dialed := strings.Join(scene.starts, ""); dialed != "bcde" || scene.members[scene.active].tag != "e" {
				t.Fatalf("asked %q at %v, the traffic goes to %s", dialed, after, scene.members[scene.active].tag)
			}
			if after[1] < 700*time.Millisecond || after[1] > second || after[2] < 3*second || after[3] > 4*second || after[3]-after[2] < DefaultProbeKeySpacing {
				t.Fatalf("asked at %v", after)
			}
		})
	}
}

// A page that no server can reach holds up only every other one.
func TestFailoverBeginsWithAnotherPageForEveryOtherServer(t *testing.T) {
	scene := newRoundScene(t, "Abc", roundTimings(), FailoverSpec{
		Targets: []FailoverTarget{{URL: "http://probe.test/slow"}, {URL: "http://probe.test/"}}})
	scene.servers[1].slow, scene.servers[2].slow = 15*time.Second, 15*time.Second
	if active, took := scene.run(); active != "c" || took >= scene.timings.hedge {
		t.Fatalf("after %v the traffic goes to %s", took, active)
	}
}

// Every backup of a round that finds none is failed, and the round leaves no probe behind.
func TestFailoverRoundWithoutAnAnswerFailsEveryBackup(t *testing.T) {
	timings := roundTimings()
	timings.probe = 300 * time.Millisecond
	scene := newRoundScene(t, "ABCD", timings, FailoverSpec{})
	if active, took := scene.run(); active != "a" || !scene.exhausted || took >= 3*timings.probe {
		t.Fatalf("after %v: %s, exhausted %v", took, active, scene.exhausted)
	}
	for _, member := range scene.members {
		if member.failedAt.IsZero() {
			t.Fatalf("%s is not failed", member.tag)
		}
	}
	if running := scene.scheduler.Stats(); running.InFlight != 0 || running.Queued != 0 {
		t.Fatalf("after the round: %+v", running)
	}
	if !slices.Equal(scene.starts, []string{"b", "c", "d"}) {
		t.Fatal(fmt.Sprint("asked ", scene.starts))
	}
}
