package main

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/xtls/libxray/xray"
)

// N6-16: nft flush ruleset while connected removed the DNS redirect and the guard for good.
func TestFirewallKeeperPutsTheFirewallBack(t *testing.T) {
	state, restores := firewallWhole, 0
	var failure error
	keeper := firewallKeeper{
		check: func() firewallState { return state },
		restore: func() error {
			restores++
			if failure == nil {
				state = firewallWhole
			}
			return failure
		},
	}
	start := time.Unix(1_800_000_000, 0)
	lines := func(after int64, text string) []string {
		var found []string
		for _, entry := range xray.ReadLogs(after).Entries {
			if strings.Contains(entry.Text, text) {
				found = append(found, entry.Text)
			}
		}
		return found
	}
	logged := func(after int64) int { return len(lines(after, "they were put back")) }
	cursor := xray.LastLogSeq()
	for second := range 3 {
		if err := keeper.keep(start.Add(time.Duration(second) * time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	if restores != 0 || logged(cursor) != 0 {
		t.Fatalf("a firewall that is there was restored %d times, logged %d", restores, logged(cursor))
	}

	state = firewallMissing
	if err := keeper.keep(start.Add(3 * time.Second)); err != nil || restores != 1 || logged(cursor) != 1 {
		t.Fatalf("missing firewall: error %v, %d restores, %d log lines; want nil, 1, 1", err, restores, logged(cursor))
	}
	// Removed again at once, as by a second flush: within the second nothing runs.
	state = firewallMissing
	if err := keeper.keep(start.Add(3*time.Second + 400*time.Millisecond)); err != nil || restores != 1 {
		t.Fatalf("a second restore within a second: error %v, %d restores", err, restores)
	}
	if err := keeper.keep(start.Add(4 * time.Second)); err != nil || restores != 2 || logged(cursor) != 2 {
		t.Fatalf("the next second: error %v, %d restores, %d log lines; want nil, 2, 2", err, restores, logged(cursor))
	}

	state, failure = firewallMissing, fmt.Errorf("%w: Error: Could not process rule: Operation not permitted", errors.New("vpn_firewall_failed"))
	if err := keeper.keep(start.Add(5 * time.Second)); !errors.Is(err, failure) {
		t.Fatalf("a failed restore returned %v, want %v so the worker ends the tunnel", err, failure)
	}
	if logged(cursor) != 2 {
		t.Fatal("a failed restore was logged as restored")
	}
	// One line says why the tunnel ends, with what nft said.
	if failed := lines(cursor, "could not be put back"); len(failed) != 1 || !strings.Contains(failed[0], "Operation not permitted") {
		t.Fatalf("a failed restore logged %q, want one line with the nft error", failed)
	}
}

// A table that is still there but lost its chains or rules (nft flush table, a deleted chain) is
// put back like a missing one; a check that tells nothing (a transient netlink error while
// another program changes the ruleset) puts nothing back and warns of nothing.
func TestFirewallKeeperRestoresOnlyWhatItKnowsIsGone(t *testing.T) {
	for _, test := range []struct {
		state    firewallState
		restored bool
	}{{firewallIncomplete, true}, {firewallMissing, true}, {firewallUnknown, false}, {firewallWhole, false}} {
		restores := 0
		keeper := firewallKeeper{check: func() firewallState { return test.state }, restore: func() error { restores++; return nil }}
		cursor := xray.LastLogSeq()
		if err := keeper.keep(time.Unix(1_800_000_000, 0)); err != nil {
			t.Fatal(err)
		}
		warned := false
		for _, entry := range xray.ReadLogs(cursor).Entries {
			warned = warned || strings.Contains(entry.Text, "Another program removed")
		}
		if (restores == 1) != test.restored || warned != test.restored {
			t.Errorf("state %d: %d restores, warned %v; want restored %v", test.state, restores, warned, test.restored)
		}
	}
}

// 200.2: a connection opened while the table was missing got no tag; once it is back, its next
// packet looks older than the firewall. A mover pass runs after each restore that worked, as after
// a reload, and only then: not while the table is whole, not when nothing is known, and not after a
// restore that failed, which ends the tunnel.
func TestFirewallKeeperRunsTheMoverAfterARestore(t *testing.T) {
	for _, test := range []struct {
		state  firewallState
		failed bool
		passes int
	}{{firewallMissing, false, 1}, {firewallIncomplete, false, 1}, {firewallWhole, false, 0}, {firewallUnknown, false, 0}, {firewallMissing, true, 0}} {
		passes := 0
		keeper := firewallKeeper{
			check: func() firewallState { return test.state },
			restore: func() error {
				if test.failed {
					return errors.New("vpn_firewall_failed")
				}
				return nil
			},
			afterRestore: func() { passes++ },
		}
		_ = keeper.keep(time.Unix(1_800_000_000, 0))
		// Within the second nothing is restored, so nothing runs again either.
		_ = keeper.keep(time.Unix(1_800_000_000, 400_000_000))
		if passes != test.passes {
			t.Errorf("state %d, restore failed %t: %d mover passes, want %d", test.state, test.failed, passes, test.passes)
		}
	}
}

// The supervisor deletes the table before it stops the worker; a paused keeper must not put it back.
func TestFirewallKeeperPausedPutsNothingBack(t *testing.T) {
	checks, restores := 0, 0
	keeper := firewallKeeper{check: func() firewallState { checks++; return firewallMissing }, restore: func() error { restores++; return nil }}
	keeper.paused = true
	if err := keeper.keep(time.Unix(1_800_000_000, 0)); err != nil || checks != 0 || restores != 0 {
		t.Fatalf("a paused keeper: error %v, %d checks, %d restores", err, checks, restores)
	}
}

func TestFirewallKeeperChecksOnChangesAndRecheck(t *testing.T) {
	var count uint64
	up, bump, state, checks, restores, wholes := true, false, firewallWhole, 0, 0, 0
	keeper := firewallKeeper{
		changes: func() (uint64, bool) { return count, up },
		check: func() firewallState {
			checks++
			if bump {
				count, bump = count+1, false
			}
			return state
		},
		restore: func() error { restores++; state = firewallWhole; return nil },
		whole:   func() { wholes++ },
	}
	now := time.Unix(1_800_000_000, 0)
	step := func(wantChecks, wantRestores int, label string) {
		t.Helper()
		now = now.Add(time.Second)
		if err := keeper.keep(now); err != nil || checks != wantChecks || restores != wantRestores {
			t.Fatalf("%s: err %v, %d checks, %d restores; want nil, %d, %d", label, err, checks, restores, wantChecks, wantRestores)
		}
	}
	step(1, 0, "first call")
	for range 9 {
		step(1, 0, "quiet second")
	}
	step(2, 0, "recheck at 10 s")
	count, state = count+1, firewallMissing
	step(3, 1, "after notification")
	count, bump = count+1, true
	step(4, 1, "concurrent change")
	step(5, 1, "follow-up after concurrent change")
	count, state = count+1, firewallUnknown
	step(6, 1, "unknown check")
	state = firewallWhole
	step(7, 1, "retry after unknown")
	up = false
	step(8, 1, "watch down 1")
	step(9, 1, "watch down 2")
	// All but the check that found nothing and the one that learned nothing.
	if wholes != 7 {
		t.Fatalf("%d looks after a whole firewall, want 7", wholes)
	}
}

func TestFirewallKeeperRecheckAllowsTickJitter(t *testing.T) {
	state, checks, restores := firewallWhole, 0, 0
	keeper := firewallKeeper{
		changes: func() (uint64, bool) { return 0, true },
		check:   func() firewallState { checks++; return state },
		restore: func() error { restores++; state = firewallWhole; return nil },
	}
	start := time.Unix(1_800_000_000, 0)
	if err := keeper.keep(start); err != nil || checks != 1 || restores != 0 {
		t.Fatalf("first call: err %v, %d checks, %d restores; want nil, 1, 0", err, checks, restores)
	}
	state = firewallMissing
	if err := keeper.keep(start.Add(9 * time.Second)); err != nil || checks != 1 || restores != 0 {
		t.Fatalf("at 9 s: err %v, %d checks, %d restores; want nil, 1, 0", err, checks, restores)
	}
	if err := keeper.keep(start.Add(firewallRecheck - time.Microsecond)); err != nil || checks != 2 || restores != 1 {
		t.Fatalf("1 us short of recheck: err %v, %d checks, %d restores; want nil, 2, 1", err, checks, restores)
	}
}
