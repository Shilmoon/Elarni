package xray

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
)

func init() {
	// Package xray unit tests exercise the runtime engine directly; production builds
	// bind the build-time -ldflags release stage in package libxray (defaulting fail-closed to legacy).
	SetPolicyReleaseStageProvider(func() string { return "groups" })
}

// checkPolicyGroup checks the running group as a host does: with the guards of the snapshot it has just read.
func checkPolicyGroup(slot int) error {
	snap, err := ReadPolicyGroups()
	if err != nil {
		return err
	}
	req := PolicyCheckRequest{Session: snap.Session, Revision: snap.Revision, Group: slot}
	if slot < len(snap.Groups) {
		req.ExpectedGroupGeneration = snap.Groups[slot].Generation
	}
	_, err = CheckPolicyGroup(req)
	return err
}

func startPolicyFixture(t *testing.T, cfg, manifest map[string]any) (string, PolicyGroupsSnapshot) {
	t.Helper()
	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	manifest["configDigest"] = policySHA256(string(cfgBytes))
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := RunXrayFromJSONWithPolicy(string(cfgBytes), manifestBytes); err != nil {
		t.Fatalf("RunXrayFromJSONWithPolicy failed: %v", err)
	}
	snap, err := ReadPolicyGroups()
	if err != nil {
		t.Fatalf("ReadPolicyGroups after start failed: %v", err)
	}
	return string(cfgBytes), snap
}

func TestPolicyCapabilitiesAndReadPolicyGroupsLiveAvailability(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	caps := CurrentPolicyCapabilities()
	if caps != (PolicyCapabilities{Manifest: 1, Selection: 1, Reload: 1, DNS: 1, ClashGroupImport: 0}) {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}

	if _, err := ReadPolicyGroups(); !errors.Is(err, ErrPolicySessionChanged) {
		t.Fatalf("ReadPolicyGroups while stopped = %v, want ErrPolicySessionChanged", err)
	}

	// Legacy session without policy must cleanly report no active policy session.
	if err := RunXrayFromJSON(`{"log":{"loglevel":"none"},"outbounds":[{"tag":"direct","protocol":"freedom"}]}`); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPolicyGroups(); !errors.Is(err, ErrPolicySessionChanged) {
		t.Fatalf("ReadPolicyGroups on legacy core = %v, want ErrPolicySessionChanged", err)
	}
	if err := StopXray(); err != nil {
		t.Fatal(err)
	}

	exitA := newPolicyHTTPExit(t, "exit-A")
	exitB := newPolicyHTTPExit(t, "exit-B")
	freedomTrap := newFailoverServer(t, "freedom-trap")
	socksPort := freePort(t)
	cfg, manifest := makePolicyFixture(socksPort, exitA.port, exitB.port, freedomTrap.address)
	_, snap := startPolicyFixture(t, cfg, manifest)

	if snap.Session == "" || snap.Revision != 42 || snap.PolicySequence != 1 || len(snap.Groups) != 5 {
		t.Fatalf("unexpected initial snapshot: %+v", snap)
	}
	g0 := snap.Groups[0]
	if g0.Slot != 0 || g0.Strategy != PolicyStrategySelect || g0.State != PolicyGroupStateReady || g0.Active == nil || *g0.Active != 0 || g0.Generation != 1 || g0.Reason != "" {
		t.Fatalf("unexpected group 0 status: %+v", g0)
	}
	if len(g0.Members) != 2 || g0.Members[0].State != PolicyMemberStateActive || g0.Members[1].State != PolicyMemberStateAvailable {
		t.Fatalf("unexpected group 0 members: %+v", g0.Members)
	}
	if g1 := snap.Groups[1]; g1.State != PolicyGroupStateBlocked || g1.Active != nil || g1.Reason != "unselected" {
		t.Fatalf("unexpected group 1 status: %+v", g1)
	}
	if g2 := snap.Groups[2]; g2.Strategy != PolicyStrategyFallback || g2.State != PolicyGroupStateBlocked || g2.Active != nil ||
		len(g2.Members) != 3 || g2.Members[0].State != PolicyMemberStateAvailable ||
		g2.Members[1].State != PolicyMemberStateUnavailable || g2.Members[1].Reason != "unprepared" {
		t.Fatalf("unexpected group 2 status: %+v", g2)
	}
	if g4 := snap.Groups[4]; g4.State != PolicyGroupStateBlocked || g4.Active != nil || g4.Reason != "empty_group" || len(g4.Members) != 0 {
		t.Fatalf("unexpected group 4 status: %+v", g4)
	}

	// Ensure status JSON never leaks raw outbound tags, balancer tags, or addresses.
	rawSnap, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{
		"elarni-policy-", "first-freedom", "127.0.0.1", "selected.test", "r-select-ready",
	} {
		if strings.Contains(string(rawSnap), forbidden) {
			t.Fatalf("status JSON leaked %q: %s", forbidden, rawSnap)
		}
	}

	// If the active member's outbound handler disappears, ReadPolicyGroups must reflect live
	// handler unavailability (blocked, active=nil) rather than reporting stale active.
	coreServerMu.Lock()
	manager := coreServer.GetFeature(outbound.ManagerType()).(outbound.Manager)
	coreServerMu.Unlock()
	if err := manager.RemoveHandler(context.Background(), "elarni-policy-client-a"); err != nil {
		t.Fatalf("RemoveHandler failed: %v", err)
	}

	afterDrop, err := ReadPolicyGroups()
	if err != nil {
		t.Fatalf("ReadPolicyGroups after handler removal failed: %v", err)
	}
	if afterDrop.Groups[0].State != PolicyGroupStateBlocked || afterDrop.Groups[0].Active != nil || afterDrop.Groups[0].Reason != "member_unavailable" {
		t.Fatalf("expected group 0 blocked after active handler removed, got %+v", afterDrop.Groups[0])
	}
	if afterDrop.Groups[0].Members[0].State != PolicyMemberStateUnavailable || afterDrop.Groups[0].Members[1].State != PolicyMemberStateAvailable {
		t.Fatalf("unexpected group 0 members after removal: %+v", afterDrop.Groups[0].Members)
	}
	if body, dialErr := policyDialThroughSOCKS(socksPort, "selected.test", 2*time.Second); dialErr == nil {
		t.Fatalf("selected.test leaked to %q after active handler disappeared", body)
	}
	if freedomTrap.accepted.Load() != 0 {
		t.Fatalf("freedom trap received %d connections after handler removal", freedomTrap.accepted.Load())
	}

	// Selecting the removed member fails closed with ErrPolicyMemberUnavailable.
	_, err = SelectPolicyMember(PolicySelectRequest{
		Session: snap.Session, Revision: 42, ExpectedGroupGeneration: afterDrop.Groups[0].Generation,
		RequestID: "pick-missing", Group: 0, Member: 0,
	})
	if !errors.Is(err, ErrPolicyMemberUnavailable) {
		t.Fatalf("SelectPolicyMember on removed handler = %v, want ErrPolicyMemberUnavailable", err)
	}

	// Selecting the still-live prepared member 1 succeeds and routes to exit-B.
	switched, err := SelectPolicyMember(PolicySelectRequest{
		Session: snap.Session, Revision: 42, ExpectedGroupGeneration: afterDrop.Groups[0].Generation,
		RequestID: "pick-live-b", Group: 0, Member: 1,
	})
	if err != nil {
		t.Fatalf("SelectPolicyMember to live member 1 failed: %v", err)
	}
	if switched.Groups[0].State != PolicyGroupStateReady || switched.Groups[0].Active == nil || *switched.Groups[0].Active != 1 {
		t.Fatalf("unexpected group 0 after switching to live member 1: %+v", switched.Groups[0])
	}
	if got, dialErr := policyDialThroughSOCKS(socksPort, "selected.test", 3*time.Second); dialErr != nil || got != "exit-B" {
		t.Fatalf("selected.test after switch = (%q, %v), want exit-B", got, dialErr)
	}
}

func TestSelectPolicyMemberLiveSwitchReplayEvictionAndRejections(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	coreTold := listenCore(t)
	policyTold := &atomic.Int32{}
	SetPolicyListener(func() { policyTold.Add(1) })
	t.Cleanup(func() { SetPolicyListener(nil) })

	exitA := newPolicyHTTPExit(t, "exit-A")
	exitB := newPolicyHTTPExit(t, "exit-B")
	freedomTrap := newFailoverServer(t, "freedom-trap")
	socksPort := freePort(t)
	cfg, manifest := makePolicyFixture(socksPort, exitA.port, exitB.port, freedomTrap.address)
	// Add an unprepared member slot 2 to select group 0 to test unprepared rejection on select.
	g0Members := manifest["groups"].([]any)[0].(map[string]any)["members"].([]any)
	manifest["groups"].([]any)[0].(map[string]any)["members"] = append(g0Members,
		map[string]any{"slot": 2, "tag": "elarni-policy-unprepared", "prepared": false},
	)
	_, initial := startPolicyFixture(t, cfg, manifest)

	// Keep a raw TCP connection open on the SOCKS listener across live selections to verify
	// manual switches never recreate listeners.
	held, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()

	if got, err := policyDialThroughSOCKS(socksPort, "selected.test", 3*time.Second); err != nil || got != "exit-A" {
		t.Fatalf("initial selected.test = (%q, %v), want exit-A", got, err)
	}

	// Switch group 0 from member 0 -> member 1.
	reqToB := PolicySelectRequest{
		Session: initial.Session, Revision: 42, ExpectedGroupGeneration: 1,
		RequestID: "req-to-b", Group: 0, Member: 1,
	}
	ackToB, err := SelectPolicyMember(reqToB)
	if err != nil {
		t.Fatalf("SelectPolicyMember(0->1) failed: %v", err)
	}
	if ackToB.Groups[0].Active == nil || *ackToB.Groups[0].Active != 1 || ackToB.Groups[0].Generation != 2 {
		t.Fatalf("unexpected ackToB group 0: %+v", ackToB.Groups[0])
	}
	if ackToB.Groups[1].Generation != 1 || ackToB.Groups[2].Generation != 1 {
		t.Fatalf("switching group 0 mutated unrelated group generations: %+v", ackToB.Groups)
	}
	if ackToB.PolicySequence <= initial.PolicySequence {
		t.Fatalf("policySequence did not advance: %d -> %d", initial.PolicySequence, ackToB.PolicySequence)
	}
	waitTold(t, "after live policy switch", policyTold, 1)
	time.Sleep(25 * time.Millisecond)
	if coreTold.Load() != 0 {
		t.Fatalf("manual policy switch spuriously fired coreListener %d times", coreTold.Load())
	}
	coreServerMu.Lock()
	routes := coreServer.GetFeature(routing.RouterType()).(*router.Router)
	coreServerMu.Unlock()
	if routes.RecoverySequence() != 0 {
		t.Fatalf("manual policy switch advanced recoverySequence to %d", routes.RecoverySequence())
	}
	if got, err := policyDialThroughSOCKS(socksPort, "selected.test", 3*time.Second); err != nil || got != "exit-B" {
		t.Fatalf("selected.test after switch to B = (%q, %v), want exit-B", got, err)
	}

	// No-op selection of the already-active member does not bump generation or policySequence.
	noopSnap, err := SelectPolicyMember(PolicySelectRequest{
		Session: initial.Session, Revision: 42, ExpectedGroupGeneration: 2,
		RequestID: "req-noop-b", Group: 0, Member: 1,
	})
	if err != nil {
		t.Fatalf("no-op SelectPolicyMember failed: %v", err)
	}
	if noopSnap.Groups[0].Generation != 2 || noopSnap.PolicySequence != ackToB.PolicySequence {
		t.Fatalf("no-op selection unexpectedly bumped counters: %+v vs %+v", noopSnap, ackToB)
	}

	// Lost-ack retry: the same request while the group is as it left it answers with the present state.
	replayed, err := SelectPolicyMember(reqToB)
	if err != nil {
		t.Fatalf("lost-ack retry failed: %v", err)
	}
	if replayed.Groups[0].Generation != 2 || replayed.Groups[0].Active == nil || *replayed.Groups[0].Active != 1 || replayed.PolicySequence != ackToB.PolicySequence {
		t.Fatalf("lost-ack retry = %+v, want %+v", replayed, ackToB)
	}

	// Switch back to member 0 (advancing generation 2 -> 3).
	ackToA, err := SelectPolicyMember(PolicySelectRequest{
		Session: initial.Session, Revision: 42, ExpectedGroupGeneration: 2,
		RequestID: "req-to-a", Group: 0, Member: 0,
	})
	if err != nil {
		t.Fatalf("SelectPolicyMember(1->0) failed: %v", err)
	}
	if ackToA.Groups[0].Generation != 3 || ackToA.Groups[0].Active == nil || *ackToA.Groups[0].Active != 0 {
		t.Fatalf("unexpected ackToA: %+v", ackToA.Groups[0])
	}

	// Its choice is gone now: the retry is refused instead of confirming a member that no longer carries traffic.
	if _, err := SelectPolicyMember(reqToB); !errors.Is(err, ErrPolicyRevisionConflict) {
		t.Fatalf("retry after another selection = %v, want ErrPolicyRevisionConflict", err)
	}
	// Live routing remains on exit-A (replaying reqToB did not roll back live selection).
	if got, err := policyDialThroughSOCKS(socksPort, "selected.test", 3*time.Second); err != nil || got != "exit-A" {
		t.Fatalf("live routing changed after lost-ack replay: (%q, %v)", got, err)
	}

	// Reusing requestId with a different payload must be rejected with ErrPolicyInvalid.
	for name, mutated := range map[string]PolicySelectRequest{
		"different member":     {Session: initial.Session, Revision: 42, ExpectedGroupGeneration: 1, RequestID: "req-to-b", Group: 0, Member: 0},
		"different generation": {Session: initial.Session, Revision: 42, ExpectedGroupGeneration: 3, RequestID: "req-to-b", Group: 0, Member: 1},
		"different group":      {Session: initial.Session, Revision: 42, ExpectedGroupGeneration: 1, RequestID: "req-to-b", Group: 1, Member: 0},
	} {
		if _, err := SelectPolicyMember(mutated); !errors.Is(err, ErrPolicyInvalid) {
			t.Errorf("requestId reuse (%s) = %v, want ErrPolicyInvalid", name, err)
		}
	}

	// Rejection matrix for session, revision, generation, strategy, bounds, and availability.
	rejections := map[string]struct {
		req  PolicySelectRequest
		want error
	}{
		"stale session":      {PolicySelectRequest{Session: "deadbeef00000000", Revision: 42, ExpectedGroupGeneration: 3, RequestID: "r-sess", Group: 0, Member: 1}, ErrPolicySessionChanged},
		"stale revision":     {PolicySelectRequest{Session: initial.Session, Revision: 41, ExpectedGroupGeneration: 3, RequestID: "r-rev", Group: 0, Member: 1}, ErrPolicyRevisionConflict},
		"stale generation":   {PolicySelectRequest{Session: initial.Session, Revision: 42, ExpectedGroupGeneration: 2, RequestID: "r-gen-old", Group: 0, Member: 1}, ErrPolicyRevisionConflict},
		"zero generation":    {PolicySelectRequest{Session: initial.Session, Revision: 42, ExpectedGroupGeneration: 0, RequestID: "r-gen-0", Group: 0, Member: 1}, ErrPolicyRevisionConflict},
		"fallback strategy":  {PolicySelectRequest{Session: initial.Session, Revision: 42, ExpectedGroupGeneration: 1, RequestID: "r-fb", Group: 2, Member: 0}, ErrPolicyStrategyUnsupported},
		"url-test strategy":  {PolicySelectRequest{Session: initial.Session, Revision: 42, ExpectedGroupGeneration: 1, RequestID: "r-ut", Group: 3, Member: 0}, ErrPolicyStrategyUnsupported},
		"unprepared member":  {PolicySelectRequest{Session: initial.Session, Revision: 42, ExpectedGroupGeneration: 3, RequestID: "r-unprep", Group: 0, Member: 2}, ErrPolicyMemberUnavailable},
		"group oob":          {PolicySelectRequest{Session: initial.Session, Revision: 42, ExpectedGroupGeneration: 1, RequestID: "r-goob", Group: 99, Member: 0}, ErrPolicyInvalid},
		"member oob":         {PolicySelectRequest{Session: initial.Session, Revision: 42, ExpectedGroupGeneration: 3, RequestID: "r-moob", Group: 0, Member: 99}, ErrPolicyInvalid},
		"negative group":     {PolicySelectRequest{Session: initial.Session, Revision: 42, ExpectedGroupGeneration: 3, RequestID: "r-ng", Group: -1, Member: 0}, ErrPolicyInvalid},
		"negative member":    {PolicySelectRequest{Session: initial.Session, Revision: 42, ExpectedGroupGeneration: 3, RequestID: "r-nm", Group: 0, Member: -1}, ErrPolicyInvalid},
		"empty requestId":    {PolicySelectRequest{Session: initial.Session, Revision: 42, ExpectedGroupGeneration: 3, RequestID: "", Group: 0, Member: 1}, ErrPolicyInvalid},
		"blank requestId":    {PolicySelectRequest{Session: initial.Session, Revision: 42, ExpectedGroupGeneration: 3, RequestID: "   ", Group: 0, Member: 1}, ErrPolicyInvalid},
		"oversized reqId":    {PolicySelectRequest{Session: initial.Session, Revision: 42, ExpectedGroupGeneration: 3, RequestID: strings.Repeat("x", MaxPolicyRequestIDBytes+1), Group: 0, Member: 1}, ErrPolicyInvalid},
		"control char reqId": {PolicySelectRequest{Session: initial.Session, Revision: 42, ExpectedGroupGeneration: 3, RequestID: "bad\nid", Group: 0, Member: 1}, ErrPolicyInvalid},
	}
	for name, tc := range rejections {
		if _, err := SelectPolicyMember(tc.req); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", name, err, tc.want)
		}
	}

	// Open listener connection survived every switch and rejection.
	if _, err := held.Write([]byte{5, 1, 0}); err != nil {
		t.Fatalf("live selection closed held listener connection: %v", err)
	}
	reply := make([]byte, 2)
	_ = held.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(held, reply); err != nil || reply[0] != 5 {
		t.Fatalf("held listener connection broken after live switches: %v %v", reply, err)
	}

	// Bounded replay cache eviction: push > maxPolicyReplayEntries distinct acknowledged requests
	// and verify cache stays bounded and evicts oldest entries.
	curGen := ackToA.Groups[0].Generation
	curMember := 0
	for i := range maxPolicyReplayEntries + 8 {
		nextMember := 1 - curMember
		resp, err := SelectPolicyMember(PolicySelectRequest{
			Session: initial.Session, Revision: 42, ExpectedGroupGeneration: curGen,
			RequestID: fmt.Sprintf("evict-%d", i), Group: 0, Member: nextMember,
		})
		if err != nil {
			t.Fatalf("eviction switch %d failed: %v", i, err)
		}
		curGen = resp.Groups[0].Generation
		curMember = nextMember
	}
	coreServerMu.Lock()
	cacheLen := len(corePolicy.replay.entries)
	orderLen := len(corePolicy.replay.order)
	coreServerMu.Unlock()
	if cacheLen != maxPolicyReplayEntries || orderLen != maxPolicyReplayEntries {
		t.Fatalf("replay cache grew past bound: entries=%d order=%d limit=%d", cacheLen, orderLen, maxPolicyReplayEntries)
	}
	// Original req-to-b was evicted; retrying it now hits the stale generation check.
	if _, err := SelectPolicyMember(reqToB); !errors.Is(err, ErrPolicyRevisionConflict) {
		t.Fatalf("evicted req-to-b returned %v, want ErrPolicyRevisionConflict", err)
	}
	// Latest entry still hits the replay cache cleanly.
	lastReq := PolicySelectRequest{
		Session: initial.Session, Revision: 42, ExpectedGroupGeneration: curGen - 1,
		RequestID: fmt.Sprintf("evict-%d", maxPolicyReplayEntries+7), Group: 0, Member: curMember,
	}
	if _, err := SelectPolicyMember(lastReq); err != nil {
		t.Fatalf("most recent replay entry should still hit cache: %v", err)
	}
}

func TestSelectPolicyMemberConcurrentWritersAndStopRace(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	exitA := newPolicyHTTPExit(t, "exit-A")
	exitB := newPolicyHTTPExit(t, "exit-B")
	freedomTrap := newFailoverServer(t, "freedom-trap")
	socksPort := freePort(t)
	cfg, manifest := makePolicyFixture(socksPort, exitA.port, exitB.port, freedomTrap.address)
	_, initial := startPolicyFixture(t, cfg, manifest)

	// 1. 16 concurrent distinct writers racing on generation 1: strictly one winner.
	const writers = 16
	start := make(chan struct{})
	var (
		wg        sync.WaitGroup
		wins      atomic.Int32
		conflicts atomic.Int32
		otherErr  atomic.Int32
		winner    atomic.Int32
	)
	for i := range writers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			<-start
			_, err := SelectPolicyMember(PolicySelectRequest{
				Session: initial.Session, Revision: 42, ExpectedGroupGeneration: 1,
				RequestID: fmt.Sprintf("race-distinct-%d", id), Group: 0, Member: 1,
			})
			switch {
			case err == nil:
				wins.Add(1)
				winner.Store(int32(id))
			case errors.Is(err, ErrPolicyRevisionConflict):
				conflicts.Add(1)
			default:
				otherErr.Add(1)
			}
			_, _ = ReadPolicyGroups()
		}(i)
	}
	close(start)
	wg.Wait()
	if wins.Load() != 1 || conflicts.Load() != writers-1 || otherErr.Load() != 0 {
		t.Fatalf("concurrent distinct writers: wins=%d conflicts=%d other=%d, want 1/%d/0",
			wins.Load(), conflicts.Load(), otherErr.Load(), writers-1)
	}
	afterRace, err := ReadPolicyGroups()
	if err != nil || afterRace.Groups[0].Generation != 2 || afterRace.Groups[0].Active == nil || *afterRace.Groups[0].Active != 1 {
		t.Fatalf("incoherent post-race snapshot: %+v err=%v", afterRace, err)
	}

	// 2. 16 concurrent identical retries (same requestId + payload) on generation 2 -> all succeed identically.
	startDup := make(chan struct{})
	snaps := make([]PolicyGroupsSnapshot, writers)
	errs := make([]error, writers)
	for i := range writers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			<-startDup
			snaps[id], errs[id] = SelectPolicyMember(PolicySelectRequest{
				Session: initial.Session, Revision: 42, ExpectedGroupGeneration: 2,
				RequestID: "race-same-id", Group: 0, Member: 0,
			})
		}(i)
	}
	close(startDup)
	wg.Wait()
	for i := range writers {
		if errs[i] != nil {
			t.Fatalf("idempotent concurrent retry %d failed: %v", i, errs[i])
		}
		if snaps[i].Groups[0].Generation != 3 || snaps[i].Groups[0].Active == nil || *snaps[i].Groups[0].Active != 0 || snaps[i].PolicySequence != snaps[0].PolicySequence {
			t.Fatalf("idempotent concurrent retry %d returned divergent snapshot: %+v vs %+v", i, snaps[i], snaps[0])
		}
	}

	// 3. Stop mid-command race: concurrent selectors + readers while StopXray executes.
	stopRaceStart := make(chan struct{})
	for i := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			<-stopRaceStart
			for j := range 10 {
				_, err := SelectPolicyMember(PolicySelectRequest{
					Session: initial.Session, Revision: 42, ExpectedGroupGeneration: 3,
					RequestID: fmt.Sprintf("stop-race-%d-%d", id, j), Group: 0, Member: 1,
				})
				if err != nil && !errors.Is(err, ErrPolicySessionChanged) && !errors.Is(err, ErrPolicyRevisionConflict) {
					t.Errorf("unexpected error during stop race: %v", err)
					return
				}
				if _, rerr := ReadPolicyGroups(); rerr != nil && !errors.Is(rerr, ErrPolicySessionChanged) {
					t.Errorf("unexpected ReadPolicyGroups error during stop race: %v", rerr)
					return
				}
			}
		}(i)
	}
	close(stopRaceStart)
	if err := StopXray(); err != nil {
		t.Fatalf("StopXray during race failed: %v", err)
	}
	wg.Wait()
	if _, err := SelectPolicyMember(PolicySelectRequest{
		Session: initial.Session, Revision: 42, ExpectedGroupGeneration: 3,
		RequestID: "after-stop", Group: 0, Member: 1,
	}); !errors.Is(err, ErrPolicySessionChanged) {
		t.Fatalf("SelectPolicyMember after StopXray = %v, want ErrPolicySessionChanged", err)
	}
}

func TestPolicyFallbackLeavesSelectAndURLTestUntouched(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	exitA := newPolicyHTTPExit(t, "exit-A")
	exitB := newPolicyHTTPExit(t, "exit-B")
	freedomTrap := newFailoverServer(t, "freedom-trap")
	socksPort := freePort(t)
	cfg, manifest := makePolicyFixture(socksPort, exitA.port, exitB.port, freedomTrap.address)
	_, initial := startPolicyFixture(t, cfg, manifest)

	// A select group has no check.
	if err := checkPolicyGroup(0); !errors.Is(err, ErrPolicyStrategyUnsupported) {
		t.Fatalf("CheckPolicyGroup(select) = %v, want ErrPolicyStrategyUnsupported", err)
	}
	// The guards of a check are those of a selection: the session, the revision and the generation the caller saw.
	current := PolicyCheckRequest{Session: initial.Session, Revision: initial.Revision, ExpectedGroupGeneration: initial.Groups[2].Generation, Group: 2}
	for name, rejection := range map[string]struct {
		change func(*PolicyCheckRequest)
		want   error
	}{
		"other session":    {func(r *PolicyCheckRequest) { r.Session = "other" }, ErrPolicySessionChanged},
		"other revision":   {func(r *PolicyCheckRequest) { r.Revision++ }, ErrPolicyRevisionConflict},
		"other generation": {func(r *PolicyCheckRequest) { r.ExpectedGroupGeneration++ }, ErrPolicyRevisionConflict},
		"negative slot":    {func(r *PolicyCheckRequest) { r.Group = -1 }, ErrPolicyInvalid},
	} {
		req := current
		rejection.change(&req)
		if _, err := CheckPolicyGroup(req); !errors.Is(err, rejection.want) {
			t.Fatalf("CheckPolicyGroup with %s = %v, want %v", name, err, rejection.want)
		}
	}
	if snap, err := CheckPolicyGroup(current); err != nil || snap.Session != initial.Session || len(snap.Groups) != len(initial.Groups) {
		t.Fatalf("CheckPolicyGroup with the present guards = %+v, %v", snap, err)
	}

	clock := newFakeProbeClock(time.Date(2026, 12, 16, 18, 0, 0, 0, time.UTC))
	sched := newFakeFallbackScheduler(t, clock, initial.Session)
	if err := startPolicyFallback(
		PolicyFallbackSpec{Targets: []FailoverTarget{{URL: "http://probe.test/"}}},
		testFallbackTimings(clock, sched),
	); err != nil {
		t.Fatalf("startPolicyFallback failed: %v", err)
	}

	// Only group 2 (fallback) transitions to ready on its prepared member 0; select (0, 1, 4)
	// and url-test (3) keep exact initial generations and selections.
	snap := waitPolicyGroupState(t, 3*time.Second, 2, "fallback group 2 ready", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
	})
	if snap.Groups[0].Generation != initial.Groups[0].Generation || *snap.Groups[0].Active != 0 {
		t.Fatalf("select group 0 mutated: %+v", snap.Groups[0])
	}
	if snap.Groups[1].Generation != initial.Groups[1].Generation || snap.Groups[1].State != PolicyGroupStateBlocked {
		t.Fatalf("unselected select group 1 mutated: %+v", snap.Groups[1])
	}
	if snap.Groups[3].Generation != initial.Groups[3].Generation || snap.Groups[3].State != PolicyGroupStateBlocked || snap.Groups[3].Active != nil {
		t.Fatalf("url-test group 3 mutated: %+v", snap.Groups[3])
	}
	if snap.Groups[4].Generation != initial.Groups[4].Generation || snap.Groups[4].Reason != "empty_group" {
		t.Fatalf("empty group 4 mutated: %+v", snap.Groups[4])
	}
	if exitB.hits.Load() != 0 || freedomTrap.accepted.Load() != 0 {
		t.Fatalf("unrelated exits received unexpected hits: exitB=%d freedom=%d", exitB.hits.Load(), freedomTrap.accepted.Load())
	}
	// Capabilities reflect PR 21 DNS enablement while ClashGroupImport stays 0.
	if caps := CurrentPolicyCapabilities(); caps.DNS != 1 || caps.ClashGroupImport != 0 {
		t.Fatalf("unexpected policy capabilities: %+v", caps)
	}
}

func TestPolicyLatencyLeavesSelectAndFallbackUntouched(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	exitA := newPolicyHTTPExit(t, "exit-A")
	exitB := newPolicyHTTPExit(t, "exit-B")
	freedomTrap := newFailoverServer(t, "freedom-trap")
	socksPort := freePort(t)
	cfg, manifest := makePolicyFixture(socksPort, exitA.port, exitB.port, freedomTrap.address)
	_, initial := startPolicyFixture(t, cfg, manifest)

	if err := checkPolicyGroup(0); !errors.Is(err, ErrPolicyStrategyUnsupported) {
		t.Fatalf("CheckPolicyGroup(select) = %v, want ErrPolicyStrategyUnsupported", err)
	}

	clock := newFakeProbeClock(time.Date(2026, 12, 16, 18, 10, 0, 0, time.UTC))
	sched := newFakeFallbackScheduler(t, clock, initial.Session)
	if err := startPolicyLatency(
		PolicyLatencySpec{Targets: []FailoverTarget{{URL: "http://probe.test/"}}},
		testLatencyTimings(clock, sched),
	); err != nil {
		t.Fatalf("startPolicyLatency failed: %v", err)
	}

	// Only group 3 (url-test) transitions to ready on its prepared member 0; select (0, 1, 4)
	// and fallback (2) keep exact initial generations and selections.
	snap := waitPolicyGroupState(t, 3*time.Second, 3, "url-test group 3 ready", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
	})
	if snap.Groups[0].Generation != initial.Groups[0].Generation || *snap.Groups[0].Active != 0 {
		t.Fatalf("select group 0 mutated: %+v", snap.Groups[0])
	}
	if snap.Groups[1].Generation != initial.Groups[1].Generation || snap.Groups[1].State != PolicyGroupStateBlocked {
		t.Fatalf("unselected select group 1 mutated: %+v", snap.Groups[1])
	}
	if snap.Groups[2].Generation != initial.Groups[2].Generation || snap.Groups[2].State != PolicyGroupStateBlocked || snap.Groups[2].Active != nil {
		t.Fatalf("fallback group 2 mutated: %+v", snap.Groups[2])
	}
	if snap.Groups[4].Generation != initial.Groups[4].Generation || snap.Groups[4].Reason != "empty_group" {
		t.Fatalf("empty group 4 mutated: %+v", snap.Groups[4])
	}
	if exitA.hits.Load() != 0 || freedomTrap.accepted.Load() != 0 {
		t.Fatalf("unrelated exits received unexpected hits: exitA=%d freedom=%d", exitA.hits.Load(), freedomTrap.accepted.Load())
	}
	if caps := CurrentPolicyCapabilities(); caps.DNS != 1 || caps.ClashGroupImport != 0 {
		t.Fatalf("unexpected policy capabilities: %+v", caps)
	}
}

func TestPolicyManifestIntervalAndToleranceValidation(t *testing.T) {
	if caps := CurrentPolicyCapabilities(); caps.ClashGroupImport != 0 {
		t.Fatalf("ClashGroupImport capability broadened unexpectedly: %+v", caps)
	}
	digest := strings.Repeat("a", 64)
	makeManifest := func(group map[string]any) []byte {
		raw, err := json.Marshal(map[string]any{
			"version":              1,
			"revision":             1,
			"configDigest":         digest,
			"blockTag":             "elarni-policy-block",
			"requiresDefaultProxy": true,
			"groups":               []any{group},
			"rules":                []any{map[string]any{"slot": 0, "tags": []string{"elarni-policy-provider-rule-0-0"}, "group": 0}},
			"owners":               []any{map[string]any{"tag": "elarni-policy-provider-1", "group": 0, "member": 0}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	members := []any{map[string]any{"slot": 0, "tag": "elarni-policy-provider-1", "prepared": true}}

	// Valid boundary cases.
	for _, valid := range []map[string]any{
		{"slot": 0, "balancer": "elarni-policy-provider-group-0", "strategy": "url-test", "members": members, "intervalSeconds": 60, "toleranceMs": 0},
		{"slot": 0, "balancer": "elarni-policy-provider-group-0", "strategy": "url-test", "members": members, "intervalSeconds": 3600, "toleranceMs": 60000},
		{"slot": 0, "balancer": "elarni-policy-provider-group-0", "strategy": "fallback", "members": members, "intervalSeconds": 90},
		{"slot": 0, "balancer": "elarni-policy-group-0", "strategy": "select", "members": members, "selected": 0},
	} {
		if _, err := DecodePolicyManifest(makeManifest(valid)); err != nil {
			t.Fatalf("expected valid manifest %v, got %v", valid, err)
		}
		if _, err := DecodePolicyManifest(bytes.Replace(makeManifest(valid), []byte("{"), []byte(`{"requiredRuleSets":[],`), 1)); err != nil {
			t.Fatalf("expected a valid manifest without required lists, got %v", err)
		}
	}

	// Invalid cases: out of range, null, wrong strategy.
	for name, bad := range map[string]map[string]any{
		"interval below 60":     {"slot": 0, "balancer": "elarni-policy-provider-group-0", "strategy": "url-test", "members": members, "intervalSeconds": 59},
		"interval above 3600":   {"slot": 0, "balancer": "elarni-policy-provider-group-0", "strategy": "fallback", "members": members, "intervalSeconds": 3601},
		"interval null":         {"slot": 0, "balancer": "elarni-policy-provider-group-0", "strategy": "url-test", "members": members, "intervalSeconds": nil},
		"interval on select":    {"slot": 0, "balancer": "elarni-policy-group-0", "strategy": "select", "members": members, "selected": 0, "intervalSeconds": 120},
		"tolerance negative":    {"slot": 0, "balancer": "elarni-policy-provider-group-0", "strategy": "url-test", "members": members, "toleranceMs": -1},
		"tolerance above max":   {"slot": 0, "balancer": "elarni-policy-provider-group-0", "strategy": "url-test", "members": members, "toleranceMs": 60001},
		"tolerance null":        {"slot": 0, "balancer": "elarni-policy-provider-group-0", "strategy": "url-test", "members": members, "toleranceMs": nil},
		"tolerance on fallback": {"slot": 0, "balancer": "elarni-policy-provider-group-0", "strategy": "fallback", "members": members, "toleranceMs": 50},
		"tolerance on select":   {"slot": 0, "balancer": "elarni-policy-group-0", "strategy": "select", "members": members, "selected": 0, "toleranceMs": 0},
	} {
		if _, err := DecodePolicyManifest(makeManifest(bad)); !errors.Is(err, ErrPolicyInvalid) {
			t.Fatalf("%s: DecodePolicyManifest = %v, want ErrPolicyInvalid", name, err)
		}
	}

	// Reload compatibility rejects changed intervalSeconds or toleranceMs.
	m1, err := DecodePolicyManifest(makeManifest(map[string]any{
		"slot": 0, "balancer": "elarni-policy-provider-group-0", "strategy": "url-test", "members": members, "intervalSeconds": 120, "toleranceMs": 50,
	}))
	if err != nil {
		t.Fatal(err)
	}
	m2, err := DecodePolicyManifest(makeManifest(map[string]any{
		"slot": 0, "balancer": "elarni-policy-provider-group-0", "strategy": "url-test", "members": members, "intervalSeconds": 120, "toleranceMs": 60,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if policyManifestsEqual(m1, m2) {
		t.Fatal("policyManifestsEqual ignored toleranceMs difference")
	}
	if err := checkPolicyManifestReloadCompatible(m1, m2); !errors.Is(err, ErrRestartNeeded) {
		t.Fatalf("checkPolicyManifestReloadCompatible(toleranceMs change) = %v, want ErrRestartNeeded", err)
	}
	m3, err := DecodePolicyManifest(makeManifest(map[string]any{
		"slot": 0, "balancer": "elarni-policy-provider-group-0", "strategy": "url-test", "members": members, "intervalSeconds": 180, "toleranceMs": 50,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if err := checkPolicyManifestReloadCompatible(m1, m3); !errors.Is(err, ErrRestartNeeded) {
		t.Fatalf("checkPolicyManifestReloadCompatible(intervalSeconds change) = %v, want ErrRestartNeeded", err)
	}
}

func TestImportedMatchAutoLatencyToleranceIntervalAndFailClosed(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	exitA := newPolicyHTTPExit(t, "auto-A")
	exitB := newPolicyHTTPExit(t, "auto-B")
	localExit := newPolicyHTTPExit(t, "local-C")
	out0Trap := newFailoverServer(t, "out0-trap")
	freedomTrap := newFailoverServer(t, "freedom-trap")
	socksPort := freePort(t)

	cfg := map[string]any{
		"log":          map[string]any{"loglevel": "none"},
		"elarniPolicy": map[string]any{"version": 1, "revision": 7, "blockTag": "elarni-policy-block"},
		"inbounds": []any{
			map[string]any{"tag": "socks-in", "listen": "127.0.0.1", "port": socksPort, "protocol": "socks", "settings": map[string]any{"auth": "noauth", "udp": false}},
		},
		"outbounds": []any{
			// outbounds[0] points at out0Trap so any unintended fallback to outbounds[0] is detected.
			map[string]any{"tag": "provider-first", "protocol": "freedom", "settings": map[string]any{"redirect": out0Trap.address}},
			map[string]any{"tag": "DIRECT", "protocol": "freedom", "settings": map[string]any{"redirect": freedomTrap.address}},
			map[string]any{"tag": "elarni-policy-block", "protocol": "blackhole", "settings": map[string]any{"response": map[string]any{"type": "none"}}},
			map[string]any{"tag": "elarni-policy-group-local", "protocol": "http", "settings": map[string]any{"servers": []any{map[string]any{"address": "127.0.0.1", "port": localExit.port}}}},
			map[string]any{"tag": "elarni-policy-provider-a", "protocol": "http", "settings": map[string]any{"servers": []any{map[string]any{"address": "127.0.0.1", "port": exitA.port}}}},
			map[string]any{"tag": "elarni-policy-provider-b", "protocol": "http", "settings": map[string]any{"servers": []any{map[string]any{"address": "127.0.0.1", "port": exitB.port}}}},
		},
		"routing": map[string]any{
			"balancers": []any{
				map[string]any{"tag": "elarni-policy-group-0", "selector": []string{"elarni-exact:elarni-policy-block"}},
				map[string]any{"tag": "elarni-policy-provider-group-0", "selector": []string{"elarni-exact:elarni-policy-block"}},
				map[string]any{"tag": "elarni-policy-provider-group-1", "selector": []string{"elarni-exact:elarni-policy-block"}},
			},
			"rules": []any{
				map[string]any{"type": "field", "domain": []string{"full:local-auto.test"}, "balancerTag": "elarni-policy-group-0", "ruleTag": "elarni-policy-group-rule-0"},
				map[string]any{"type": "field", "domain": []string{"full:fb.test"}, "balancerTag": "elarni-policy-provider-group-1", "ruleTag": "elarni-policy-provider-rule-2-0"},
				map[string]any{"type": "field", "network": "tcp,udp", "balancerTag": "elarni-policy-provider-group-0", "ruleTag": "elarni-policy-provider-rule-1-0"},
			},
		},
	}
	manifest := map[string]any{
		"version":              1,
		"revision":             7,
		"blockTag":             "elarni-policy-block",
		"requiresDefaultProxy": true,
		"groups": []any{
			map[string]any{
				"slot": 0, "balancer": "elarni-policy-group-0", "strategy": "select", "selected": 0,
				"members": []any{map[string]any{"slot": 0, "tag": "elarni-policy-group-local", "prepared": true}},
			},
			map[string]any{
				"slot": 1, "balancer": "elarni-policy-provider-group-0", "strategy": "url-test",
				"intervalSeconds": 120, "toleranceMs": 50,
				"members": []any{
					map[string]any{"slot": 0, "tag": "elarni-policy-provider-a", "prepared": true},
					map[string]any{"slot": 1, "tag": "elarni-policy-provider-b", "prepared": true},
				},
			},
			map[string]any{
				"slot": 2, "balancer": "elarni-policy-provider-group-1", "strategy": "fallback",
				"intervalSeconds": 90,
				"members": []any{
					map[string]any{"slot": 0, "tag": "elarni-policy-provider-b", "prepared": true},
					map[string]any{"slot": 1, "tag": "elarni-policy-provider-a", "prepared": true},
				},
			},
		},
		"rules": []any{
			map[string]any{"slot": 0, "tags": []string{"elarni-policy-group-rule-0"}, "group": 0},
			map[string]any{"slot": 1, "tags": []string{"elarni-policy-provider-rule-1-0"}, "group": 1},
			map[string]any{"slot": 2, "tags": []string{"elarni-policy-provider-rule-2-0"}, "group": 2},
		},
		"owners": []any{
			map[string]any{"tag": "elarni-policy-group-local", "group": 0, "member": 0},
			map[string]any{"tag": "elarni-policy-provider-a", "group": 1, "member": 0},
			map[string]any{"tag": "elarni-policy-provider-b", "group": 1, "member": 1},
			map[string]any{"tag": "elarni-policy-provider-b", "group": 2, "member": 0},
			map[string]any{"tag": "elarni-policy-provider-a", "group": 2, "member": 1},
		},
	}

	_, initial := startPolicyFixture(t, cfg, manifest)

	// Before automatic controllers pick a member, MATCH,AUTO fails closed (no leak to DIRECT or outbounds[0]).
	if body, err := policyDialThroughSOCKS(socksPort, "any.example.test", 2*time.Second); err == nil {
		t.Fatalf("MATCH,AUTO leaked to %q before selection", body)
	}
	if out0Trap.accepted.Load() != 0 || freedomTrap.accepted.Load() != 0 {
		t.Fatalf("fail-closed violation before selection: out0=%d freedom=%d", out0Trap.accepted.Load(), freedomTrap.accepted.Load())
	}
	// Local colliding-name group 0 routes independently to localExit.
	if body, err := policyDialThroughSOCKS(socksPort, "local-auto.test", 2*time.Second); err != nil || body != "local-C" {
		t.Fatalf("local-auto.test = (%q, %v), want local-C", body, err)
	}

	// Drive imported url-test (group 1: intervalSeconds=120, toleranceMs=50) and fallback (group 2: intervalSeconds=90)
	// using a fake clock and deterministic probe latencies.
	var (
		probeMu   sync.Mutex
		latA      = 100 * time.Millisecond
		latB      = 200 * time.Millisecond
		failA     = false
		failB     = false
		fbFail0   = true // fallback slot 0 (exitB) initially fails so fallback picks slot 1 (exitA)
		fbSweeps0 atomic.Int32
	)
	clock := newFakeProbeClock(time.Date(2026, 12, 16, 19, 0, 0, 0, time.UTC))
	sched := newFakeFallbackScheduler(t, clock, initial.Session)

	latTimings := testLatencyTimings(clock, sched)
	latTimings.sweepInterval = 300 * time.Second  // default overridden by group 1's intervalSeconds=120
	latTimings.minAbsGain = 20 * time.Millisecond // default overridden by group 1's toleranceMs=50
	latTimings.hold = 60 * time.Second
	latTimings.probeFunc = func(_ context.Context, groupSlot, memberSlot int, _ string, _ ProbeType, _ ProbePriority) (ProbeResult, error) {
		probeMu.Lock()
		defer probeMu.Unlock()
		if memberSlot == 0 {
			if failA {
				return ProbeResult{Outcome: ProbeOutcomeFailed, CompletedAt: clock.Now()}, nil
			}
			return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: latA, CompletedAt: clock.Now()}, nil
		}
		if failB {
			return ProbeResult{Outcome: ProbeOutcomeFailed, CompletedAt: clock.Now()}, nil
		}
		return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: latB, CompletedAt: clock.Now()}, nil
	}

	fbTimings := testFallbackTimings(clock, sched)
	fbTimings.recoveryInterval = 60 * time.Second // default overridden by group 2's intervalSeconds=90
	fbTimings.failbackConfirmations = 1
	fbTimings.probeFunc = func(_ context.Context, groupSlot, memberSlot int, _ string, _ ProbeType, _ ProbePriority) (ProbeResult, error) {
		probeMu.Lock()
		defer probeMu.Unlock()
		if memberSlot == 0 {
			fbSweeps0.Add(1)
			if fbFail0 {
				return ProbeResult{Outcome: ProbeOutcomeFailed, CompletedAt: clock.Now()}, nil
			}
			return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: 30 * time.Millisecond, CompletedAt: clock.Now()}, nil
		}
		return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: 40 * time.Millisecond, CompletedAt: clock.Now()}, nil
	}

	if err := startPolicyLatency(PolicyLatencySpec{Targets: []FailoverTarget{{URL: "http://probe.test/"}}}, latTimings); err != nil {
		t.Fatalf("startPolicyLatency failed: %v", err)
	}
	if err := startPolicyFallback(PolicyFallbackSpec{Targets: []FailoverTarget{{URL: "http://probe.test/"}}}, fbTimings); err != nil {
		t.Fatalf("startPolicyFallback failed: %v", err)
	}

	// Initial selection: url-test picks member 0 (exitA, 100ms < 200ms); fallback degrades to member 1 (exitA).
	waitPolicyGroupState(t, 3*time.Second, 1, "url-test initial ready on 0", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
	})
	waitPolicyGroupState(t, 3*time.Second, 2, "fallback degraded on 1", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateDegraded && g.Active != nil && *g.Active == 1
	})

	// Real MATCH,AUTO traffic flows through exitA!
	if body, err := policyDialThroughSOCKS(socksPort, "any.example.test", 2*time.Second); err != nil || body != "auto-A" {
		t.Fatalf("MATCH,AUTO traffic = (%q, %v), want auto-A", body, err)
	}

	// Verify imported fallback intervalSeconds=90 (not default 60s):
	// Restore member 0, advance 65s -> must still be on member 1; advance another 30s (95s total) -> recovers to 0.
	probeMu.Lock()
	fbFail0 = false
	latA = 200 * time.Millisecond
	latB = 160 * time.Millisecond // 40ms improvement = 20% relative, BUT < 50ms imported toleranceMs!
	probeMu.Unlock()

	clock.Advance(65 * time.Second)
	time.Sleep(40 * time.Millisecond)
	snap65, err := ReadPolicyGroups()
	if err != nil {
		t.Fatal(err)
	}
	if snap65.Groups[2].Active == nil || *snap65.Groups[2].Active != 1 {
		t.Fatalf("fallback recovered before imported 90s interval: %+v", snap65.Groups[2])
	}
	if snap65.Groups[1].Active == nil || *snap65.Groups[1].Active != 0 {
		t.Fatalf("url-test switched before imported 120s sweepInterval: %+v", snap65.Groups[1])
	}

	clock.Advance(30 * time.Second) // t=95s: fallback 90s recovery fires; url-test 120s sweep still pending.
	waitPolicyGroupState(t, 3*time.Second, 2, "fallback recovered to 0 at 90s", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
	})
	if body, err := policyDialThroughSOCKS(socksPort, "fb.test", 2*time.Second); err != nil || body != "auto-B" {
		t.Fatalf("fb.test after recovery = (%q, %v), want auto-B", body, err)
	}

	// Advance to t=125s: url-test 120s sweep runs with latA=200ms, latB=160ms (40ms < 50ms toleranceMs).
	// Must STAY on member 0 despite 20% relative gain!
	clock.Advance(30 * time.Second)
	waitPolicyGroupState(t, 3*time.Second, 1, "url-test sampled 200ms/160ms without switching", func(g PolicyGroupStatus) bool {
		return g.Active != nil && *g.Active == 0 && len(g.Members) == 2 &&
			g.Members[0].LatencyMs != nil && *g.Members[0].LatencyMs == 200 &&
			g.Members[1].LatencyMs != nil && *g.Members[1].LatencyMs == 160
	})
	if body, err := policyDialThroughSOCKS(socksPort, "any.example.test", 2*time.Second); err != nil || body != "auto-A" {
		t.Fatalf("MATCH,AUTO switched below toleranceMs: (%q, %v)", body, err)
	}

	// Now make B 60ms faster (200ms -> 140ms >= 50ms toleranceMs) and advance another 125s -> MUST switch to B!
	probeMu.Lock()
	latB = 140 * time.Millisecond
	probeMu.Unlock()
	clock.Advance(125 * time.Second)
	waitPolicyGroupState(t, 3*time.Second, 1, "url-test switched to 1 above 50ms toleranceMs", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 1
	})
	if body, err := policyDialThroughSOCKS(socksPort, "any.example.test", 2*time.Second); err != nil || body != "auto-B" {
		t.Fatalf("MATCH,AUTO after latency switch = (%q, %v), want auto-B", body, err)
	}

	// Fail ALL members of AUTO and trigger sweep -> MUST transition to blocked and fail closed (0 hits to DIRECT or outbounds[0])!
	probeMu.Lock()
	failA = true
	failB = true
	probeMu.Unlock()
	if err := checkPolicyGroup(1); err != nil {
		t.Fatalf("CheckPolicyGroup failed: %v", err)
	}
	waitPolicyGroupState(t, 3*time.Second, 1, "url-test blocked when all members fail", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateBlocked && g.Active == nil
	})
	if body, err := policyDialThroughSOCKS(socksPort, "any.example.test", 2*time.Second); err == nil {
		t.Fatalf("MATCH,AUTO leaked to %q when all members failed", body)
	}
	if out0Trap.accepted.Load() != 0 || freedomTrap.accepted.Load() != 0 {
		t.Fatalf("fail-closed violation when all members failed: out0=%d freedom=%d", out0Trap.accepted.Load(), freedomTrap.accepted.Load())
	}
	// Local group 0 still works untouched!
	if body, err := policyDialThroughSOCKS(socksPort, "local-auto.test", 2*time.Second); err != nil || body != "local-C" {
		t.Fatalf("local-auto.test impacted by provider AUTO outage: (%q, %v)", body, err)
	}
}

func TestActivePolicyReleaseCapabilitiesFailsClosedWhenUnsetOrLegacy(t *testing.T) {
	t.Cleanup(func() { SetPolicyReleaseStageProvider(func() string { return "groups" }) })
	for name, provider := range map[string]func() string{
		"nil provider": nil,
		"empty stage":  func() string { return "" },
		"legacy stage": func() string { return "legacy" },
		"unknown":      func() string { return "experimental" },
	} {
		SetPolicyReleaseStageProvider(provider)
		if got := ActivePolicyReleaseCapabilities(); got != (PolicyCapabilities{}) {
			t.Fatalf("%s: ActivePolicyReleaseCapabilities() = %+v, want all zeros", name, got)
		}
		if _, err := CheckPolicyGroup(PolicyCheckRequest{Session: "s"}); !errors.Is(err, ErrPolicyRuntimeUnsupported) {
			t.Fatalf("%s: CheckPolicyGroup err = %v, want ErrPolicyRuntimeUnsupported", name, err)
		}
	}
}
