//go:build linux

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// On Linux a systemd unit loads the block as an nftables table of its own before any network comes
// up. The lift deletes the table, so the next start of the computer has it again.
const (
	linuxBootBlockUnit  = "elarni-boot-block.service"
	linuxBootBlockTable = "elarni_boot_block"
)

// linuxBootBlockMarker is the unit's runtime directory. Accounts that cannot read the tables see by
// it that the block is there; the lift removes it.
var linuxBootBlockMarker = "/run/elarni-boot-block"

// linuxBootBlockRules is one nft command line, which replaces a table that is there already. Every
// tunnel's and probe's sockets carry a mark of linuxNetwork's range, which only root can set.
func linuxBootBlockRules() string {
	var local4, local6 []string
	for _, prefix := range bootBlockLocal {
		if prefix.Addr().Is4() {
			local4 = append(local4, prefix.String())
		} else {
			local6 = append(local6, prefix.String())
		}
	}
	table := "inet " + linuxBootBlockTable
	rules := []string{"add table " + table, "delete table " + table, "add table " + table}
	for _, chain := range []string{"output", "forward"} {
		place := table + " " + chain
		rules = append(rules, "add chain "+place+" { type filter hook "+chain+" priority 0; policy accept; }")
		if chain == "output" {
			rules = append(rules, fmt.Sprintf("add rule %s meta mark and 0xffff0000 == %#x return", place, linuxNetworkMarks), "add rule "+place+" oifname lo return")
		}
		rules = append(rules,
			// Who connects from outside, to SSH say, is answered: nothing this computer opened goes out by it.
			"add rule "+place+" ct direction reply return",
			// The local network's resolver would pass a name on.
			"add rule "+place+" meta l4proto { tcp, udp } th dport 53 reject",
			"add rule "+place+" ip daddr != { "+strings.Join(local4, ", ")+" } reject",
			"add rule "+place+" ip6 daddr != { "+strings.Join(local6, ", ")+" } reject")
	}
	return strings.Join(rules, "; ")
}

// linuxBootBlockUnitText has systemd run nft itself: no helper that an update or a deleted
// portable build replaces. The rules hold none of the characters systemd expands in quotes.
func linuxBootBlockUnitText(nft string) string {
	return `[Unit]
Description=Elarni: block internet until connected
DefaultDependencies=no
Wants=network-pre.target
After=nftables.service
Before=network-pre.target shutdown.target
Conflicts=shutdown.target

[Service]
Type=oneshot
RemainAfterExit=yes
RuntimeDirectory=` + filepath.Base(linuxBootBlockMarker) + `
ExecStart=` + nft + ` '` + linuxBootBlockRules() + `'

[Install]
WantedBy=sysinit.target
`
}

// bootBlock turns the option on or off. Turning it on blocks nothing before the next start. A change
// that fails leaves the option as it was.
func (host linuxServiceHost) bootBlock(on bool, nft string) error {
	lock, err := host.acquire()
	if err != nil {
		return err
	}
	defer lock.Close()
	unit := filepath.Join(host.units, linuxBootBlockUnit)
	before, readErr := readLinuxUnit(unit)
	if on {
		if nft == "" {
			return errors.New("vpn_firewall_unavailable")
		}
		if err := host.write(linuxBootBlockUnit, linuxBootBlockUnitText(nft)); err != nil {
			return err
		}
		err := errors.Join(host.systemctl("daemon-reload"), host.systemctl("enable", linuxBootBlockUnit))
		if err == nil && !host.bootBlockEnabled() {
			err = errors.New("vpn_service_failed")
		}
		if err != nil && readErr == nil {
			return errors.Join(err, host.write(linuxBootBlockUnit, before), host.systemctl("daemon-reload"))
		}
		if err != nil {
			return errors.Join(err, host.removeBootBlock(unit))
		}
		return nil
	}
	if errors.Is(readErr, os.ErrNotExist) {
		return liftBootBlock()
	}
	// What blocks now goes last: a refusal leaves both it and the next start's.
	if err := host.disableBootBlock(); err != nil {
		return err
	}
	if err := liftBootBlock(); err != nil {
		return errors.Join(err, host.systemctl("enable", linuxBootBlockUnit))
	}
	return host.removeBootBlock(unit)
}

func (host linuxServiceHost) disableBootBlock() error {
	err := host.systemctl("disable", linuxBootBlockUnit)
	if host.bootBlockEnabled() {
		return errors.Join(errors.New("vpn_service_failed"), err)
	}
	return nil
}

// removeBootBlock takes the unit out, whose file stays while something starts it.
func (host linuxServiceHost) removeBootBlock(unit string) error {
	if host.bootBlockEnabled() {
		if err := host.disableBootBlock(); err != nil {
			return err
		}
	}
	if err := os.Remove(unit); err != nil {
		return err
	}
	return host.systemctl("daemon-reload")
}

// bootBlockEnabled says, for any account, whether the next start of the computer loads the block.
func (host linuxServiceHost) bootBlockEnabled() bool {
	_, err := os.Stat(filepath.Join(host.units, "sysinit.target.wants", linuxBootBlockUnit))
	return err == nil
}

// bootBlocks says whether the block is in place now.
func bootBlocks() bool {
	_, err := os.Lstat(linuxBootBlockMarker)
	return err == nil
}

// liftBootBlock lets everything out until the next start of the computer.
func liftBootBlock() error {
	if !bootBlocks() {
		return nil
	}
	if detail, err := nftWithOutput("delete table inet " + linuxBootBlockTable + "\n"); err != nil && !nftTableMissing(detail) {
		return err
	}
	return os.Remove(linuxBootBlockMarker)
}

// setBootBlock turns the option on or off behind one pkexec prompt.
func setBootBlock(payload json.RawMessage) (any, error) {
	var request struct {
		Enabled bool `json:"enabled"`
	}
	if decodeStrictJSON(payload, &request) != nil {
		return nil, errors.New("invalid_vpn_request")
	}
	if !linuxServiceBooted() {
		return nil, errors.New("vpn_service_unsupported")
	}
	executable, err := os.Executable()
	if err != nil {
		return nil, errors.New("native_unavailable")
	}
	change := "off"
	if request.Enabled {
		change = "on"
	}
	if err := elevateLinuxChange(executable, "--boot-block", change, linuxHelperTrusted); err != nil {
		return nil, err
	}
	return vpnServiceStatus(), nil
}

// changeBootBlock is the root side: on and off of setBootBlock, and the lift.
func changeBootBlock(change string) error {
	switch change {
	case "on", "off":
		if !linuxServiceBooted() {
			return errors.New("vpn_service_failed")
		}
		return linuxServiceSystem.bootBlock(change == "on", linuxTool("nft"))
	case "lift":
		reapLinuxNetworks(linuxNetworkRecords, linuxNetwork.cleanup)
		return liftBootBlock()
	}
	return errors.New("invalid_arguments")
}
