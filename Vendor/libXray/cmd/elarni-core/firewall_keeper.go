package main

import (
	"time"

	"github.com/xtls/xray-core/common/log"
)

// firewallState is what a check of the tunnel's firewall found.
type firewallState int

const (
	// firewallUnknown: the check failed for another reason than a missing table (a netlink
	// error while another program changes the ruleset, a timeout). The firewall may be there.
	firewallUnknown firewallState = iota
	firewallMissing
	// firewallIncomplete: the table is there without one of its chains or a chain's marker
	// rule, as after nft flush table or a deleted chain.
	firewallIncomplete
	firewallWhole
)

const (
	firewallRecheck = 10 * time.Second
	// firewallRecheckSlack lets the 10th 1 s tick trigger a recheck even when ticker jitter
	// makes it arrive slightly before firewallRecheck has elapsed.
	firewallRecheckSlack = 500 * time.Millisecond
)

// firewallKeeper puts the tunnel's firewall back when another program removed it, as a
// firewall service does that reloads its rules with nft flush ruleset. Without it, DNS sent
// to a resolver outside the tunnel leaves unredirected and the guard stops nothing, while
// the tunnel still shows connected. The Linux worker calls keep every second, and with a
// ruleset subscription it lists the table only after a notification or every firewallRecheck.
type firewallKeeper struct {
	check   func() firewallState
	restore func() error
	// afterRestore, when set, runs after each restore that worked: the Linux worker starts a mover
	// pass there, for the connections opened while the table was missing.
	afterRestore func()
	// whole, when set, runs after each check that found the firewall whole: the Linux worker looks
	// there after the tables that hide its addresses, which the tunnel can run without.
	whole func()
	// changes, when set, counts the ruleset notifications of a subscription and says whether it is still up.
	// While it is up the firewall is listed only after a notification or when the last listing is
	// firewallRecheck old; without one it is listed at every call.
	changes  func() (count uint64, up bool)
	seen     uint64
	checked  time.Time
	restored time.Time
	// paused is set when the supervisor is about to remove the firewall itself.
	paused bool
}

// keep puts the firewall back when it is missing or incomplete, at most once a second, and logs
// each time. A check that tells nothing waits for the next one, with nothing put back. An error is
// a firewall that is missing and could not be put back; its line says why.
func (keeper *firewallKeeper) keep(now time.Time) error {
	if keeper.paused || !keeper.restored.IsZero() && now.Sub(keeper.restored) < time.Second {
		return nil
	}
	var count uint64
	if keeper.changes != nil {
		var up bool
		count, up = keeper.changes()
		if up && count == keeper.seen && !keeper.checked.IsZero() && now.Sub(keeper.checked) < firewallRecheck-firewallRecheckSlack {
			return nil
		}
	}
	state := keeper.check()
	if state != firewallUnknown {
		keeper.seen, keeper.checked = count, now
	}
	if state == firewallWhole && keeper.whole != nil {
		keeper.whole()
	}
	if state != firewallMissing && state != firewallIncomplete {
		return nil
	}
	if err := keeper.restore(); err != nil {
		log.Record(&log.GeneralMessage{Severity: log.Severity_Error,
			Content: "Another program removed the VPN firewall rules (DNS redirect and kill switch guard), and they could not be put back, so the VPN stops: " + err.Error()})
		return err
	}
	keeper.restored = now
	log.Record(&log.GeneralMessage{Severity: log.Severity_Warning,
		Content: "Another program removed the VPN firewall rules (DNS redirect and kill switch guard); they were put back"})
	if keeper.afterRestore != nil {
		keeper.afterRestore()
	}
	return nil
}
