//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/xtls/libxray/share"
	"github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	"golang.org/x/sys/unix"
)

type linuxNetwork struct {
	Name     string `json:"name"`
	Table    int    `json:"table"`
	Priority int    `json:"priority"`
	Mark     uint32 `json:"mark"`
	DNSPort  int    `json:"dnsPort"`
	NoIPv6   bool   `json:"noIPv6,omitempty"`
	// KeepOlder is set by the worker for the whole tunnel, before its firewall goes in: see firewall.
	KeepOlder bool `json:"keepOlder,omitempty"`
	// older is set with KeepOlder: the connections that keep their network.
	older *linuxOlder
}

// linuxOlder holds the connections open before the firewall that keep the network they were
// opened on under KeepOlder: those the mover left outside the tunnel (xray.OpenedOutside before
// the firewall goes in, then each pass's outside list). They are the elements of the firewall's
// older sets, which install, restoreFirewall and keepOlder write under the lock.
type linuxOlder struct {
	sync.Mutex
	connections []xnet.TCPConnection
}

// Records outlive both root processes, so the next supervisor can reap a table
// whose DNS redirect would otherwise break name resolution after a SIGKILL.
const linuxNetworkRecords = "/run/elarni-vpn"

// linuxVPNLock admits one tunnel per machine across users and the system
// service. It sits outside linuxNetworkRecords, whose reaper deletes other files.
const linuxVPNLock = "/run/elarni-vpn.lock"

// acquireLinuxVPNLock holds the lock until the file is closed; the kernel drops
// it if the supervisor dies.
func acquireLinuxVPNLock(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, errors.New("vpn_resources_failed")
	}
	if unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		unix.Close(fd)
		return nil, errors.New("vpn_guard_busy")
	}
	return os.NewFile(uintptr(fd), path), nil
}

type linuxNetworkRecord struct {
	linuxNetwork
	PID int `json:"pid"`
}

// valid rejects identities that must never reach netlink or nft's input language.
func (network linuxNetwork) valid() bool {
	if len(network.Name) != 14 || network.Name[:2] != "rv" || network.Table < 12000 || network.Table >= 28000 || network.Priority != network.Table || network.DNSPort < 1024 || network.DNSPort > 65535 || network.Mark == 0 {
		return false
	}
	_, err := hex.DecodeString(network.Name[2:])
	return err == nil
}

func (network linuxNetwork) families() []int {
	if network.NoIPv6 {
		return []int{netlink.FAMILY_V4}
	}
	return []int{netlink.FAMILY_V4, netlink.FAMILY_V6}
}

// linuxIPv6 reports whether a new interface can take IPv6 addresses. It cannot
// after ipv6.disable=1 or net.ipv6.conf.default.disable_ipv6=1.
func linuxIPv6() bool {
	value, err := os.ReadFile("/proc/sys/net/ipv6/conf/default/disable_ipv6")
	return err == nil && strings.TrimSpace(string(value)) == "0"
}

func (network linuxNetwork) record(directory string) error {
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(linuxNetworkRecord{linuxNetwork: network, PID: os.Getpid()})
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(directory, network.Name+".json"), data, 0o600)
}

func (network linuxNetwork) forget(directory string) {
	_ = os.Remove(filepath.Join(directory, network.Name+".json"))
}

// linuxSupervisorAlive reports whether pid is a supervisor: the process pkexec or root started
// (--linux-supervisor), or the one the VPN service started for a connection (--linux-broker).
func linuxSupervisorAlive(pid int) bool {
	cmdline, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	return err == nil && (bytes.Contains(cmdline, []byte("\x00--linux-supervisor")) ||
		bytes.Contains(cmdline, []byte("\x00--linux-broker\x00")))
}

// reapLinuxNetworks releases recorded resources whose supervisor has died.
func reapLinuxNetworks(directory string, release func(linuxNetwork) error) {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return
	}
	for _, entry := range entries {
		path := filepath.Join(directory, entry.Name())
		var record linuxNetworkRecord
		data, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(data, &record) != nil || !record.valid() || entry.Name() != record.Name+".json" {
			_ = os.Remove(path)
			continue
		}
		if !linuxSupervisorAlive(record.PID) && release(record.linuxNetwork) == nil {
			_ = os.Remove(path)
		}
	}
}

// deadLinuxNetwork is the one network a dead supervisor left recorded: its kill switch, when its
// app was killed or quit for an update. The next supervisor takes it over by carrying its mark,
// and a socket has one mark: several leftovers (an earlier cleanup failed) are the reaper's.
func deadLinuxNetwork(directory string) (linuxNetwork, bool) {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return linuxNetwork{}, false
	}
	var left []linuxNetwork
	for _, entry := range entries {
		var record linuxNetworkRecord
		data, err := os.ReadFile(filepath.Join(directory, entry.Name()))
		if err != nil || json.Unmarshal(data, &record) != nil || !record.valid() || entry.Name() != record.Name+".json" {
			continue
		}
		if !linuxSupervisorAlive(record.PID) {
			left = append(left, record.linuxNetwork)
		}
	}
	if len(left) != 1 {
		return linuxNetwork{}, false
	}
	return left[0], true
}

// linuxGuardLeft reports, without root, whether a tunnel's policy rule outlived
// every supervisor. Its DNS redirect then sends all lookups to a dead listener,
// route planning's included, until a helper reaps it.
func linuxGuardLeft() bool {
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		rules, err := netlink.RuleList(family)
		if err != nil {
			continue
		}
		for _, rule := range rules {
			if rule.Protocol == 186 && rule.Table >= 12000 && rule.Table < 28000 {
				return !linuxSupervisorRunning()
			}
		}
	}
	return false
}

// linuxSupervisorRunning treats an unreadable /proc as a live supervisor, so
// nothing asks for consent it may not need.
func linuxSupervisorRunning() bool {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return true
	}
	for _, entry := range entries {
		if pid, err := strconv.Atoi(entry.Name()); err == nil && linuxSupervisorAlive(pid) {
			return true
		}
	}
	return false
}

func linuxPolicy(policy *share.WindowsRoutePolicy) *share.WindowsRoutePolicy {
	if policy == nil {
		return nil
	}
	copy := *policy
	copy.HideVPNIcon = false // Linux has no hide-icon route workaround.
	return &copy
}

func linuxTunnelConfig(raw []byte, network linuxNetwork, policy *share.WindowsRoutePolicy) ([]byte, error) {
	validated, err := share.WindowsTunnelConfig(raw, network.Name, linuxPolicy(policy))
	if err != nil {
		return nil, err
	}
	var config map[string]any
	if json.Unmarshal(validated, &config) != nil {
		return nil, errors.New("invalid_vpn_config")
	}
	hasPolicy := false
	if rawPolicy := config["elarniPolicy"]; rawPolicy != nil {
		hasPolicy = true
		if pm, _ := rawPolicy.(map[string]any); pm != nil {
			if bt, _ := pm["blockTag"].(string); isReservedLinuxDNSTag(bt) {
				return nil, errors.New("invalid_vpn_config")
			}
		}
	}
	outbounds := config["outbounds"].([]any)
	for i, entry := range outbounds {
		outbound := entry.(map[string]any)
		if outbound["tag"] == "elarni-linux-dns" {
			return nil, errors.New("invalid_vpn_config")
		}
		if ps, _ := outbound["proxySettings"].(map[string]any); ps != nil && ps["tag"] == "elarni-linux-dns" {
			return nil, errors.New("invalid_vpn_config")
		}
		if ss, _ := outbound["streamSettings"].(map[string]any); ss != nil {
			if so, _ := ss["sockopt"].(map[string]any); so != nil && so["dialerProxy"] == "elarni-linux-dns" {
				return nil, errors.New("invalid_vpn_config")
			}
		}
		if i == len(outbounds)-1 {
			outbound["tag"] = "elarni-linux-dns"
		}
	}
	inbounds := config["inbounds"].([]any)
	for _, entry := range inbounds {
		if inbound, _ := entry.(map[string]any); inbound != nil {
			if tag, _ := inbound["tag"].(string); tag == "elarni-linux-dns0" || tag == "elarni-linux-dns1" {
				return nil, errors.New("invalid_vpn_config")
			}
		}
	}
	settings := inbounds[0].(map[string]any)["settings"].(map[string]any)
	settings["autoSystemRoutingTable"] = []string{} // Only the owned policy table captures traffic.
	dnsAddresses := []string{"127.0.0.1", "::1"}
	dnsTags := []string{"elarni-tun", "elarni-linux-dns0", "elarni-linux-dns1"}
	if network.NoIPv6 {
		// The kernel refuses IPv6 addresses and listeners; IPv4 still works.
		for _, key := range []string{"gateway", "dns"} {
			values, _ := settings[key].([]any)
			kept := []any{}
			for _, value := range values {
				if address, _ := value.(string); !strings.Contains(address, ":") {
					kept = append(kept, value)
				}
			}
			settings[key] = kept
		}
		dnsAddresses, dnsTags = dnsAddresses[:1], dnsTags[:2]
	}
	for i, address := range dnsAddresses {
		inbounds = append(inbounds, map[string]any{"tag": fmt.Sprintf("elarni-linux-dns%d", i), "protocol": "dokodemo-door", "listen": address,
			"port": network.DNSPort, "settings": map[string]any{"address": share.TunDNS4, "port": 53, "network": "tcp,udp"}})
	}
	config["inbounds"] = inbounds
	routing := config["routing"].(map[string]any)
	rules := routing["rules"].([]any)
	for _, entry := range rules[1:] {
		if rule, _ := entry.(map[string]any); rule != nil &&
			(rule["outboundTag"] == "elarni-linux-dns" || rule["balancerTag"] == "elarni-linux-dns") {
			return nil, errors.New("invalid_vpn_config")
		}
	}
	if !validateLinuxRoutingBalancers(routing) {
		return nil, errors.New("invalid_vpn_config")
	}
	dnsRule := rules[0].(map[string]any)
	dnsRule["outboundTag"] = "elarni-linux-dns"
	dnsRule["inboundTag"] = dnsTags
	// Under a backup's rule set (xray/rule_sets.go) the DNS is captured as under the tunnel's
	// own rules; the validation above gave every rule set that rule and the outbound's settings.
	if section, _ := config["elarniRuleSets"].(map[string]any); section != nil {
		sets, _ := section["sets"].([]any)
		for _, entry := range sets {
			set := entry.(map[string]any)
			its := set["dnsOutbounds"].(map[string]any)
			if _, taken := its["elarni-linux-dns"]; taken {
				return nil, errors.New("invalid_vpn_config")
			}
			its["elarni-linux-dns"] = its["elarni-windows-dns"]
			delete(its, "elarni-windows-dns")
			setRouting := set["routing"].(map[string]any)
			setRules := setRouting["rules"].([]any)
			for _, ruleEntry := range setRules[1:] {
				if rule, _ := ruleEntry.(map[string]any); rule != nil &&
					(rule["outboundTag"] == "elarni-linux-dns" || rule["balancerTag"] == "elarni-linux-dns") {
					return nil, errors.New("invalid_vpn_config")
				}
			}
			if !validateLinuxRoutingBalancers(setRouting) {
				return nil, errors.New("invalid_vpn_config")
			}
			setRule := setRules[0].(map[string]any)
			setRule["outboundTag"] = "elarni-linux-dns"
			setRule["inboundTag"] = dnsTags
		}
	}
	// Recheck outbound count and serialized byte budgets after Linux TUN DNS insertion.
	if len(outbounds) > share.MaxTunnelOutbounds {
		if hasPolicy {
			return nil, share.ErrTunnelBudgetExceeded
		}
		return nil, errors.New("invalid_vpn_config")
	}
	encoded, err := json.Marshal(config)
	if err != nil {
		return nil, errors.New("invalid_vpn_config")
	}
	if len(encoded) > share.MaxTunnelConfigBytes {
		if hasPolicy {
			return nil, share.ErrTunnelBudgetExceeded
		}
		return nil, errors.New("invalid_vpn_config")
	}
	return encoded, nil
}

const linuxExactSelectorPrefix = "elarni-exact:"

func isReservedLinuxDNSTag(tag string) bool {
	return tag == "elarni-linux-dns" || tag == "elarni-linux-dns0" || tag == "elarni-linux-dns1"
}

// selectorTargetsReservedLinuxDNS mirrors share.selectorTargetsReservedWindowsDNS and Xray's
// outbound.Manager.Select so no balancer (ordinary or managed) can match the elevated Linux DNS
// outbound via exact or prefix selectors.
func selectorTargetsReservedLinuxDNS(selector string) bool {
	if exact, isExact := strings.CutPrefix(selector, linuxExactSelectorPrefix); isExact {
		return exact == "elarni-linux-dns"
	}
	return strings.HasPrefix("elarni-linux-dns", selector)
}

func validateLinuxRoutingBalancers(routing map[string]any) bool {
	rawBalancers, exists := routing["balancers"]
	if !exists || rawBalancers == nil {
		return true
	}
	balancers, ok := rawBalancers.([]any)
	if !ok {
		return false
	}
	for _, entry := range balancers {
		b, ok := entry.(map[string]any)
		if !ok {
			return false
		}
		if rawTag, hasTag := b["tag"]; hasTag && rawTag != nil {
			tag, ok := rawTag.(string)
			if !ok || isReservedLinuxDNSTag(tag) {
				return false
			}
		}
		if rawFB, hasFB := b["fallbackTag"]; hasFB && rawFB != nil {
			fb, ok := rawFB.(string)
			if !ok || isReservedLinuxDNSTag(fb) {
				return false
			}
		}
		if rawSel, hasSel := b["selector"]; hasSel && rawSel != nil {
			switch sel := rawSel.(type) {
			case string:
				// Match Xray StringList.UnmarshalJSON (`infra/conf/common.go:37`), which splits
				// string selectors on "," before passing each selector to outbound.Manager.Select.
				for _, part := range strings.Split(sel, ",") {
					if selectorTargetsReservedLinuxDNS(part) {
						return false
					}
				}
			case []any:
				for _, item := range sel {
					s, ok := item.(string)
					if !ok || selectorTargetsReservedLinuxDNS(s) {
						return false
					}
				}
			default:
				return false
			}
		}
	}
	return true
}

var errLinuxFirewallUnavailable = errors.New("vpn_firewall_unavailable")

func nft(script string) error {
	_, err := nftWithOutput(script)
	return err
}

// nftWithOutput is nft that also returns, on one line, what nft printed about a script it
// did not apply.
func nftWithOutput(script string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, linuxTool("nft"), "-f", "-")
	command.Stdin = strings.NewReader(script)
	var stderr bytes.Buffer
	command.Stderr = &stderr
	if err := command.Run(); err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) && ctx.Err() == nil {
			return "", errLinuxFirewallUnavailable // nftables is not installed
		}
		if ctx.Err() != nil {
			return "nft did not finish in 5 seconds", errors.New("vpn_firewall_failed")
		}
		return strings.Join(strings.Fields(stderr.String()), " "), errors.New("vpn_firewall_failed")
	}
	return "", nil
}

// The supervisor reserves an empty private firewall table before starting a
// worker. Both processes know the exact resources to reap after either dies.
func reserveLinuxNetwork() (linuxNetwork, error) {
	for attempt := 0; attempt < 32; attempt++ {
		var random [8]byte
		if _, err := rand.Read(random[:]); err != nil {
			return linuxNetwork{}, err
		}
		network := linuxNetwork{Name: "rv" + hex.EncodeToString(random[:6]), Table: 12000 + int(binary.LittleEndian.Uint16(random[6:]))%16000}
		network.Priority = network.Table
		network.Mark = 0x52560000 | uint32(network.Table)
		network.NoIPv6 = !linuxIPv6()
		if _, err := net.InterfaceByName(network.Name); err == nil {
			continue
		}
		occupied := false
		for _, family := range network.families() {
			rules, err := netlink.RuleList(family)
			if err != nil {
				return linuxNetwork{}, errors.New("vpn_routes_failed")
			}
			if !network.free(rules) {
				occupied = true
			}
			routes, err := netlink.RouteListFiltered(family, &netlink.Route{Table: network.Table}, netlink.RT_FILTER_TABLE)
			if err != nil {
				return linuxNetwork{}, errors.New("vpn_routes_failed")
			}
			if len(routes) != 0 {
				occupied = true
			}
		}
		if occupied {
			continue
		}
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return linuxNetwork{}, errors.New("vpn_dns_failed")
		}
		network.DNSPort = listener.Addr().(*net.TCPAddr).Port
		listener.Close()
		if err := nft("create table inet " + network.Name + "\n"); err != nil {
			if errors.Is(err, errLinuxFirewallUnavailable) {
				return linuxNetwork{}, err
			}
			continue
		}
		return network, nil
	}
	return linuxNetwork{}, errors.New("vpn_resources_busy")
}

// free reports that no rule uses this network's table or sits within a band of its
// priority, on either side. Every network has a rule at its own priority, so the bands
// of two networks never overlap and staleRules can tell them apart by priority.
func (network linuxNetwork) free(rules []netlink.Rule) bool {
	for _, rule := range rules {
		if rule.Table == network.Table || rule.Priority > network.Priority-linuxRulePriorities && rule.Priority < network.Priority+linuxRulePriorities {
			return false
		}
	}
	return true
}

func (network linuxNetwork) rule(family int) *netlink.Rule {
	rule := netlink.NewRule()
	rule.Family, rule.Priority, rule.Table = family, network.Priority, network.Table
	rule.Mark = network.Mark
	mask := uint32(0xffffffff)
	rule.Mask = &mask
	rule.Invert = true
	rule.Protocol = 186
	return rule
}

// linuxRulePriorities bounds policyRules: two for each of the 129 IPv6 prefix lengths.
const linuxRulePriorities = 258

// policyRules send unmarked traffic into the tunnel table. As on Windows, and on
// macOS unless routes are enforced or include all networks, a longer physical
// route (a LAN, a container bridge) wins: before the tunnel's routes of each
// length, the main table answers with any longer route of its own.
func (network linuxNetwork) policyRules(family int, routes []netip.Prefix, policy *share.WindowsRoutePolicy) []*netlink.Rule {
	rules := []*netlink.Rule{network.rule(family)}
	if policy != nil && (policy.EnforceRoutes || policy.IncludeAllNetworks) {
		return rules
	}
	lengths := map[int]bool{}
	for _, prefix := range routes {
		if prefix.Addr().Is4() == (family == netlink.FAMILY_V4) {
			lengths[prefix.Bits()] = true
		}
	}
	priority := network.Priority
	for i, length := range slices.Sorted(maps.Keys(lengths)) {
		if i > 0 {
			priority--
			tunnel := network.rule(family)
			tunnel.Priority, tunnel.SuppressPrefixlen = priority, length-1
			rules = append(rules, tunnel)
		}
		priority--
		physical := network.rule(family)
		physical.Priority, physical.Table, physical.SuppressPrefixlen = priority, unix.RT_TABLE_MAIN, length
		rules = append(rules, physical)
	}
	return rules
}

// addRule installs a policyRules rule. netlink v1.3.1 drops suppress_prefixlength
// for tables above 255, so those rules are encoded here.
func addRule(rule *netlink.Rule) error {
	if rule.Table < 256 || rule.SuppressPrefixlen < 0 {
		return netlink.RuleAdd(rule)
	}
	request := nl.NewNetlinkRequest(unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ACK)
	message := nl.NewRtMsg()
	message.Family, message.Type, message.Flags = uint8(rule.Family), unix.FR_ACT_TO_TBL, netlink.FibRuleInvert
	request.AddData(message)
	for _, attribute := range [][2]uint32{{unix.FRA_PRIORITY, uint32(rule.Priority)}, {unix.FRA_FWMARK, rule.Mark}, {unix.FRA_FWMASK, *rule.Mask}, {unix.FRA_TABLE, uint32(rule.Table)}, {unix.FRA_SUPPRESS_PREFIXLEN, uint32(rule.SuppressPrefixlen)}} {
		request.AddData(nl.NewRtAttr(int(attribute[0]), nl.Uint32Attr(attribute[1])))
	}
	request.AddData(nl.NewRtAttr(unix.FRA_PROTOCOL, nl.Uint8Attr(rule.Protocol)))
	_, err := request.Execute(unix.NETLINK_ROUTE, 0)
	return err
}

func resolvectl(timeout time.Duration, arguments ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return resolvectlContext(ctx, arguments...)
}

func resolvectlContext(ctx context.Context, arguments ...string) (string, error) {
	tool := linuxTool("resolvectl")
	if tool == "" {
		return "", errors.New("resolvectl is not installed")
	}
	command := exec.CommandContext(ctx, tool, arguments...)
	command.Env = []string{"LC_ALL=C", "SYSTEMD_COLORS=0", "SYSTEMD_PAGER="}
	output, err := command.Output()
	return string(output), err
}

// linuxResolvedPlain says whether systemd-resolved runs here and asks its resolvers plainly, so
// the tunnel's DNS can answer in their place (resolvedIsPlain). Anything else, a resolvectl that
// is missing or does not answer included, leaves the redirect as it was before.
func linuxResolvedPlain() bool {
	validation, err := resolvectl(3*time.Second, "dnssec")
	if err != nil {
		return false
	}
	encryption, err := resolvectl(3*time.Second, "dnsovertls")
	if err != nil || !resolvedIsPlain(validation, encryption) {
		return false
	}
	// The tunnel's own lookups go past it, to the resolvers it names for them.
	_, known := linuxResolvedScopes()
	return known
}

// linuxResolvedScopes asks systemd-resolved where it sends which lookup.
func linuxResolvedScopes() ([]resolvedScope, bool) {
	var answers [3]string
	for i, question := range []string{"dns", "domain", "default-route"} {
		answer, err := resolvectl(2*time.Second, question)
		if err != nil {
			return nil, false
		}
		answers[i] = answer
	}
	return resolvedScopes(answers[0], answers[1], answers[2])
}

// Do not send scoped names to an uplink unless it is still a plain DNS scope.
// Unlike startup discovery these commands share the question's cancellation and deadline.
func linuxDirectScopes(ctx context.Context) ([]resolvedScope, bool) {
	var answers [5]string
	for i, question := range []string{"dnssec", "dnsovertls", "dns", "domain", "default-route"} {
		answer, err := resolvectlContext(ctx, question)
		if err != nil {
			return nil, false
		}
		answers[i] = answer
		if i == 1 && !resolvedIsPlain(answers[0], answers[1]) {
			return nil, false
		}
	}
	return resolvedScopes(answers[2], answers[3], answers[4])
}

// linuxResolverDial is the dial of this process's own resolver: the tunnel's worker, which looks
// up the server it connects to, and a probe, which looks up the server it measures. Every lookup
// carries the tunnel's mark, which the redirect lets through. Beside a systemd-resolved that asks
// through the tunnel (plain), a lookup to its stub goes to the resolvers it names for that lookup
// instead (uplinkLookups): through the stub, the tunnel's server would be asked for in the tunnel.
func linuxResolverDial(mark uint32, plain func() bool) func(ctx context.Context, network, address string) (net.Conn, error) {
	marked := func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{Control: linuxMarkControl(mark)}).DialContext(ctx, network, address)
	}
	uplinks := (&uplinkLookups{routes: resolvedRoutes{read: linuxResolvedScopes}, dial: marked, now: time.Now}).dialer()
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if resolvedStub(address) && plain() {
			return uplinks(ctx, network, address)
		}
		return marked(ctx, network, address)
	}
}

// linuxFlushResolved drops the answers systemd-resolved keeps: the ones from before the tunnel
// came from the network's resolver, and the ones from the tunnel can be FakeDNS addresses that
// mean nothing once it is gone. Without systemd-resolved there is nothing to drop.
func linuxFlushResolved() {
	_, _ = resolvectl(2*time.Second, "flush-caches")
}

// forgetDNSFlows deletes the conntrack entries of this computer's UDP lookups to port 53 that
// would not take the path the firewall gives a new lookup. The DNS redirect is a NAT rule, and NAT
// is decided at a flow's first packet: a lookup from a socket that asked within the UDP timeout
// keeps that one's path, and a socket that keeps asking keeps the entry alive. With the firewall
// in place (claim: install, restore, a change of the other VPNs' devices) those are the lookups
// not redirected to this network's listener: sent before the firewall, while it was missing, or
// through a device that is no other VPN's any more (the dns_guard chain drops them meanwhile), or
// redirected to an earlier tunnel's. A loopback resolver the redirect leaves alone keeps its own
// translation. Once the firewall is gone (release, also when someone else deleted the table), the
// lookups redirected to this network's listener, which is gone too, would get no answer.
func (network linuxNetwork) forgetDNSFlows(claim bool, dns linuxDNS) error {
	var err error
	// An interrupted dump is incomplete, a delete can race the flow's own end: read again.
	for attempt := 0; attempt < 3; attempt++ {
		var local []*net.IPNet
		if local, err = linuxLocalPrefixes(); err != nil {
			continue
		}
		flows := linuxDNSFlows{
			local:           local,
			port:            uint16(network.DNSPort),
			claim:           claim,
			throughResolved: dns.throughResolved,
			throughOtherVPN: linuxThroughOtherVPN(dns.others),
		}
		var failures []error
		for _, family := range []netlink.InetFamily{unix.AF_INET, unix.AF_INET6} {
			if _, err := netlink.ConntrackDeleteFilters(netlink.ConntrackTable, family, flows); err != nil {
				failures = append(failures, err)
			}
		}
		if err = errors.Join(failures...); err == nil {
			return nil
		}
	}
	return err
}

// forgetDNSFlowsOrWarn is forgetDNSFlows for a caller that goes on whatever happens: the kept
// sockets' lookups get no answer then (the guard drops those of a claim), and the log says why.
func (network linuxNetwork) forgetDNSFlowsOrWarn(claim bool, dns linuxDNS) {
	if err := network.forgetDNSFlows(claim, dns); err != nil {
		log.Record(&log.GeneralMessage{Severity: log.Severity_Warning,
			Content: "DNS: lookups that kept an earlier path could not be reset: " + err.Error()})
	}
}

// linuxLocalPrefixes are the addresses this computer sends from: the local routes of the kernel's
// local table, one for each of its addresses, and any range it owns as a whole (an AnyIP route).
func linuxLocalPrefixes() ([]*net.IPNet, error) {
	var prefixes []*net.IPNet
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		routes, err := netlink.RouteListFiltered(family, &netlink.Route{Table: unix.RT_TABLE_LOCAL, Type: unix.RTN_LOCAL},
			netlink.RT_FILTER_TABLE|netlink.RT_FILTER_TYPE)
		if err != nil {
			return nil, err
		}
		for _, route := range routes {
			if route.Dst != nil {
				prefixes = append(prefixes, route.Dst)
			}
		}
	}
	return prefixes, nil
}

// linuxDNSFlows matches the flows forgetDNSFlows deletes. The redirect hooks output, so it sees
// only lookups this computer sends, from one of its own addresses; it redirects them to its
// listener on loopback.
type linuxDNSFlows struct {
	local                  []*net.IPNet
	port                   uint16
	claim, throughResolved bool
	throughOtherVPN        func(src, dst net.IP) bool
}

func (flows linuxDNSFlows) MatchConntrackFlow(flow *netlink.ConntrackFlow) bool {
	forward, reverse := flow.Forward, flow.Reverse
	if forward.Protocol != unix.IPPROTO_UDP || forward.DstPort != 53 || !slices.ContainsFunc(flows.local, func(prefix *net.IPNet) bool { return prefix.Contains(forward.SrcIP) }) {
		return false
	}
	redirected := reverse.SrcIP.IsLoopback() && reverse.SrcPort == flows.port
	if !flows.claim {
		return redirected
	}
	if redirected || flows.answersItself(forward.DstIP) || flow.Mark == linuxExemptDNSFlow {
		return false
	}
	if flows.throughOtherVPN != nil && flows.throughOtherVPN(forward.SrcIP, forward.DstIP) {
		return false
	}
	return true
}

// linuxThroughOtherVPN reports whether a packet from src to dst currently routes out of one of the
// other VPN interfaces still in others, so claim-mode conntrack cleanup spares in-flight lookups on
// other VPNs while still clearing flows whose VPN device went away.
func linuxThroughOtherVPN(others []string) func(src, dst net.IP) bool {
	if len(others) == 0 {
		return nil
	}
	indexes := map[int]bool{}
	for _, name := range others {
		if link, err := netlink.LinkByName(name); err == nil {
			indexes[link.Attrs().Index] = true
		}
	}
	if len(indexes) == 0 {
		return nil
	}
	return func(src, dst net.IP) bool {
		routes, err := netlink.RouteGetWithOptions(dst, &netlink.RouteGetOptions{SrcAddr: src})
		if err != nil || len(routes) == 0 {
			routes, err = netlink.RouteGet(dst)
		}
		return err == nil && len(routes) > 0 && indexes[routes[0].LinkIndex]
	}
}

// answersItself says whether the redirect leaves a lookup to the address alone, as the firewall's
// loopback rules do.
func (flows linuxDNSFlows) answersItself(address net.IP) bool {
	if ipv4 := address.To4(); ipv4 != nil {
		stub := ipv4[1] == 0 && ipv4[2] == 0 && (ipv4[3] == 53 || ipv4[3] == 54)
		return ipv4[0] == 127 && (flows.throughResolved || !stub)
	}
	return address.Equal(net.IPv6loopback)
}

// readLinuxLinks reads the links for linuxOtherVPNLinks; false when the kernel's answer is not whole.
func readLinuxLinks() ([]linuxLink, bool) {
	links, err := netlink.LinkList()
	if err != nil {
		return nil, false
	}
	read := make([]linuxLink, 0, len(links))
	for _, link := range links {
		read = append(read, linuxLink{name: link.Attrs().Name, kind: link.Type(), up: link.Attrs().Flags&net.FlagUp != 0})
	}
	return read, true
}

func (network linuxNetwork) install(policy *share.WindowsRoutePolicy, dns linuxDNS) error {
	routes, err := share.WindowsRoutes(linuxPolicy(policy))
	if err != nil {
		return err
	}
	link, err := netlink.LinkByName(network.Name)
	if err != nil {
		return errors.New("vpn_adapter_failed")
	}
	for _, prefix := range routes {
		family := netlink.FAMILY_V6
		if prefix.Addr().Is4() {
			family = netlink.FAMILY_V4
		} else if network.NoIPv6 {
			continue
		}
		_, destination, _ := net.ParseCIDR(prefix.String())
		route := netlink.Route{LinkIndex: link.Attrs().Index, Dst: destination, Table: network.Table, Family: family, Protocol: 186, Scope: netlink.SCOPE_LINK}
		if netlink.RouteAdd(&route) != nil {
			return errors.New("vpn_routes_failed")
		}
	}
	protected, err := linuxGuardedRoutes(network, policy)
	if err != nil {
		return err
	}
	// An unprivileged linuxGuardLeft sees only rules, so a marker rule goes first: it names an
	// interface that doesn't exist and matches no packet. The guard and DNS redirect then go in
	// before any rule routes traffic into the tunnel, so a start that fails or is killed between
	// them leaves no traffic routed past a missing guard, and is still reported.
	for _, family := range network.families() {
		if addRule(network.markerRule(family)) != nil {
			return errors.New("vpn_routes_failed")
		}
	}
	script := network.firewall(protected, policy != nil && policy.AnswerInbound, dns)
	if older := network.older; older != nil {
		older.Lock()
		defer older.Unlock()
		script += network.olderElements(older.connections)
	}
	if err := nft(script); err != nil {
		return err
	}
	network.forgetDNSFlowsOrWarn(true, dns)
	for _, family := range network.families() {
		for _, rule := range network.policyRules(family, routes, policy) {
			if addRule(rule) != nil {
				return errors.New("vpn_routes_failed")
			}
		}
	}
	return nil
}

// markerRule carries this network's mark, so cleanup removes it, and matches only packets
// that arrive on a device name no link has.
func (network linuxNetwork) markerRule(family int) *netlink.Rule {
	rule := network.rule(family)
	rule.Invert, rule.IifName = false, network.Name+"m"
	return rule
}

// linuxGuardedRoutes lists destinations the guard rejects outside the tunnel.
// A tunnel without IPv6 rejects its IPv6 routes instead of leaking them.
func linuxGuardedRoutes(network linuxNetwork, policy *share.WindowsRoutePolicy) ([]netip.Prefix, error) {
	policy = linuxPolicy(policy)
	protected, err := share.WindowsProtectedRoutes(policy)
	if err != nil || !network.NoIPv6 {
		return protected, err
	}
	routes, err := share.WindowsRoutes(policy)
	if err != nil {
		return nil, err
	}
	var guarded, ipv6 []netip.Prefix
	for _, prefix := range protected {
		if prefix.Addr().Is4() {
			guarded = append(guarded, prefix)
		}
	}
	for _, prefix := range routes {
		if !prefix.Addr().Is4() {
			ipv6 = append(ipv6, prefix)
		}
	}
	ipv6, err = share.ProtectedPrefixes(ipv6)
	return append(guarded, ipv6...), err
}

// The conntrack marks of answerInbound and KeepOlder, Elarni's own values; no network's Mark equals
// them. They outlive the table, so a connection keeps its tag through a restart and under the next
// supervisor.
const (
	// linuxInboundFlow tags a connection whose first packet came from outside, not through the
	// tunnel, to one of this host's addresses.
	linuxInboundFlow = 0x52560001
	// linuxSeenFlow tags every other connection that began while the firewall was in, those that
	// came in through the tunnel among them: they never take the core's mark.
	linuxSeenFlow = 0x52560002
	// linuxOlderFlow tags a TCP connection of this host that began before the firewall.
	linuxOlderFlow = 0x52560003
	// linuxExemptDNSFlow tags a local UDP port 53 lookup that the dns chain deliberately left
	// unredirected (the core's marked lookups and systemd-resolved's upstream queries), so
	// forgetDNSFlows in claim mode leaves its conntrack entry alone.
	linuxExemptDNSFlow = 0x52560004
)

// otherVPNSet is the nftables set of the other VPNs' devices. It exists only without protected
// routes: with them nothing may leave outside the tunnel, a lookup included.
const otherVPNSet = "other_vpn"

func otherVPNElements(others []string) string {
	quoted := make([]string, len(others))
	for i, name := range others {
		quoted[i] = strconv.Quote(name) // linuxOtherVPNLinks leaves no name that needs an escape
	}
	return strings.Join(quoted, ", ")
}

// otherVPNUpdate replaces the devices in the set of a firewall that is in place.
func (network linuxNetwork) otherVPNUpdate(others []string) string {
	script := fmt.Sprintf("flush set inet %s %s\n", network.Name, otherVPNSet)
	if len(others) > 0 {
		script += fmt.Sprintf("add element inet %s %s { %s }\n", network.Name, otherVPNSet, otherVPNElements(others))
	}
	return script
}

func (network linuxNetwork) firewall(protected []netip.Prefix, answerInbound bool, dns linuxDNS) string {
	name := network.Name
	var script strings.Builder
	if answerInbound {
		// The policy rule sends every unmarked packet into the tunnel, the replies of connections
		// that came in from outside too: SSH and the published ports stop answering. A connection is
		// tagged where its first packet arrives: from outside to one of this host's addresses, or
		// anything else (through the tunnel, opened here or by a container). Only the first kind
		// takes the core's mark and with it the main table, so a peer that first writes to an app
		// through the tunnel (full-cone UDP) is answered through the tunnel too.
		// A connection with no tag began before the firewall: the session that starts the tunnel,
		// which the tunnel would reset. Its replies are answered outside, as nothing came in through
		// the tunnel before it. That holds as well for a connection that began while another
		// program had removed the table, until the keeper put it back: one of those that came in
		// through the tunnel then is answered outside. So is one that a tunnel without this
		// setting let in, when a tunnel with it replaces that one. A connection that a tunnel with a
		// per-app gate tagged as older (KeepOlder below) began before a firewall too: the tag
		// outlives that table, so the reply rules take it as one with no tag.
		fmt.Fprintf(&script, "add chain inet %s inbound { type filter hook prerouting priority mangle; policy accept; }\n", name)
		fmt.Fprintf(&script, "add rule inet %s inbound ct state new ct mark 0 iifname != { \"lo\", %q } fib daddr type local ct mark set %d comment \"elarni inbound\"\n", name, name, linuxInboundFlow)
		fmt.Fprintf(&script, "add rule inet %s inbound ct state new ct mark 0 ct mark set %d\n", name, linuxSeenFlow)
		// The replies of a container or a VM behind a forwarded port are routed after prerouting;
		// what is delivered to this host keeps its mark as it was. Under Block traffic without VPN
		// the forward guard below still rejects forwarded traffic outside the tunnel, so there only
		// this host's own services answer.
		fmt.Fprintf(&script, "add rule inet %s inbound ct mark %d meta mark 0 fib daddr type != local meta mark set %d\n", name, linuxInboundFlow, network.Mark)
		fmt.Fprintf(&script, "add rule inet %s inbound ct mark { 0, %d } ct direction reply iifname != { \"lo\", %q } meta mark 0 fib daddr type != local meta mark set %d\n", name, linuxOlderFlow, name, network.Mark)
		// The host's replies are routed before the output hook; a route chain looks again. What the
		// host opens is tagged too, so no tag means older than the firewall here as well.
		fmt.Fprintf(&script, "add chain inet %s inbound_reply { type route hook output priority mangle; policy accept; }\n", name)
		fmt.Fprintf(&script, "add rule inet %s inbound_reply ct state new ct mark 0 ct mark set %d comment \"elarni inbound_reply\"\n", name, linuxSeenFlow)
		fmt.Fprintf(&script, "add rule inet %s inbound_reply ct mark %d meta mark 0 meta mark set %d\n", name, linuxInboundFlow, network.Mark)
		fmt.Fprintf(&script, "add rule inet %s inbound_reply ct mark { 0, %d } ct direction reply meta mark 0 meta mark set %d\n", name, linuxOlderFlow, network.Mark)
	}
	if network.KeepOlder {
		// With a per-app gate, a TCP connection this host had open before the firewall keeps the
		// network it was opened on, as Windows keeps it. The policy rule would send its next packet
		// into the tunnel, whose stack resets a connection it does not know, and an app the gate
		// sends direct would lose its call, download or SSH session. The core resets instead those
		// of the programs the tunnel takes, which reconnect through it (moveOpenedConnections).
		// A connection that begins while the firewall is in starts with a SYN, from either side: one
		// tagged here keeps the way the policy rule gives it. older_in runs after inbound, which tags
		// first when answerInbound is on. Without it, the replies to a connection that came in would
		// look older than the firewall and leave outside the tunnel with that setting off.
		fmt.Fprintf(&script, "add chain inet %s older_in { type filter hook prerouting priority mangle + 1; policy accept; }\n", name)
		fmt.Fprintf(&script, "add rule inet %s older_in meta l4proto tcp ct mark 0 tcp flags & (syn | ack) == syn ct mark set %d comment \"elarni older_in\"\n", name, linuxSeenFlow)
		// Any other TCP packet this host sends with no tag belongs to a connection older than the
		// firewall, also one that conntrack picks up only now, mid-stream. older runs before
		// inbound_reply, which would tag such a packet as a new connection's.
		fmt.Fprintf(&script, "add chain inet %s older { type route hook output priority mangle - 1; policy accept; }\n", name)
		fmt.Fprintf(&script, "add rule inet %s older meta l4proto tcp ct mark 0 tcp flags & (syn | ack) == syn ct mark set %d comment \"elarni older\"\n", name, linuxSeenFlow)
		fmt.Fprintf(&script, "add rule inet %s older meta l4proto tcp ct mark 0 ct mark set %d\n", name, linuxOlderFlow)
		// What the policy rule sends of it into the tunnel takes the core's mark, so the route chain
		// sends it by the main table, from the address it has; the guard lets it out as it does the
		// core's own traffic. Only a connection in the older sets does: one the mover leaves outside
		// the tunnel, of a program the per-app gate sends direct or a session this host accepted
		// (linuxOlder). Any other goes into the tunnel, which cuts it, as without a gate: one whose
		// program the mover cannot find (an NFS mount's), or that it could not reset. One from the
		// tunnel's own addresses went through a tunnel from the start and stays there.
		for _, family := range []struct{ name, gateway, set, kind string }{
			{"ip", share.TunGateway4, "older4", "ipv4_addr"}, {"ip6", share.TunGateway6, "older6", "ipv6_addr"},
		} {
			fmt.Fprintf(&script, "add set inet %s %s { type %s . inet_service . %s . inet_service; }\n", name, family.set, family.kind, family.kind)
			fmt.Fprintf(&script, "add rule inet %s older ct mark %d meta mark 0 oifname %q %s saddr != %s %s saddr . tcp sport . %s daddr . tcp dport @%s meta mark set %d\n",
				name, linuxOlderFlow, name, family.name, netip.MustParsePrefix(family.gateway).Masked(), family.name, family.name, family.set, network.Mark)
		}
		// Replies to kept IPv6 connections arrive on a physical link before any IPv6 rpfilter hook
		// (firewalld's IPv6_rpfilter runs in prerouting at raw + 10 and checks fib saddr . mark . iif).
		// Marking them with the core's mark here lets the fib lookup follow the main table instead of
		// the policy rule into the tunnel, so strict IPv6 reverse-path filtering does not drop them.
		fmt.Fprintf(&script, "add chain inet %s older_rp { type filter hook prerouting priority raw - 1; policy accept; }\n", name)
		fmt.Fprintf(&script, "add rule inet %s older_rp iifname != { \"lo\", %q } meta mark 0 meta l4proto tcp tcp flags & syn == 0 ip6 daddr . tcp dport . ip6 saddr . tcp sport @older6 meta mark set %d comment \"elarni older_rp\"\n", name, name, network.Mark)
	}
	if len(protected) == 0 {
		fmt.Fprintf(&script, "add set inet %s %s { type ifname; }\n", name, otherVPNSet)
		if len(dns.others) > 0 {
			fmt.Fprintf(&script, "add element inet %s %s { %s }\n", name, otherVPNSet, otherVPNElements(dns.others))
		}
	}
	fmt.Fprintf(&script, "add chain inet %s dns { type nat hook output priority -100; policy accept; }\n", name)
	network.dnsExemptions(&script, "dns", len(protected) == 0, dns)
	fmt.Fprintf(&script, "add rule inet %s dns meta l4proto { tcp, udp } th dport 53 redirect to :%d\n", name, network.DNSPort)
	// NAT is decided at a flow's first packet, so a lookup from a socket that asked before (before
	// the firewall, while it was missing, or through a device that is no other VPN's any more) is
	// not redirected until forgetDNSFlows deletes its entry: it is dropped instead of leaving
	// outside the tunnel. One into the tunnel is inside it already. TCP is left to the policy for
	// connections older than the firewall.
	fmt.Fprintf(&script, "add chain inet %s dns_guard { type filter hook output priority 0; policy accept; }\n", name)
	network.dnsExemptions(&script, "dns_guard", len(protected) == 0, dns)
	fmt.Fprintf(&script, "add rule inet %s dns_guard oifname %q return\n", name, name)
	fmt.Fprintf(&script, "add rule inet %s dns_guard udp dport 53 ct direction original ct status & dnat == 0 drop\n", name)
	if len(protected) != 0 {
		fmt.Fprintf(&script, "add chain inet %s guard { type filter hook output priority 0; policy accept; }\n", name)
		fmt.Fprintf(&script, "add rule inet %s guard meta mark %d return comment \"elarni guard\"\n", name, network.Mark)
		// DNS redirection can retain the tunnel's local source address. Replies
		// to local sockets must not be rejected by the physical-route guard.
		fmt.Fprintf(&script, "add rule inet %s guard oifname \"lo\" return\n", name)
		fmt.Fprintf(&script, "add rule inet %s guard oifname %q return\n", name, name)
		// Forwarded container/VM traffic follows the same policy rule; reject it
		// too when it would leave outside the tunnel.
		fmt.Fprintf(&script, "add chain inet %s forward_guard { type filter hook forward priority 0; policy accept; }\n", name)
		fmt.Fprintf(&script, "add rule inet %s forward_guard oifname %q return comment \"elarni forward_guard\"\n", name, name)
		for _, ipv4 := range []bool{true, false} {
			prefixes := []string{}
			for _, prefix := range protected {
				if prefix.Addr().Is4() == ipv4 {
					prefixes = append(prefixes, prefix.String())
				}
			}
			if len(prefixes) == 0 {
				continue
			}
			family, set := "ip6", "protected6"
			if ipv4 {
				family, set = "ip", "protected4"
			}
			kind := "ipv6_addr"
			if ipv4 {
				kind = "ipv4_addr"
			}
			fmt.Fprintf(&script, "add set inet %s %s { type %s; flags interval; elements = { %s }; }\n", name, set, kind, strings.Join(prefixes, ", "))
			fmt.Fprintf(&script, "add rule inet %s guard %s daddr @%s reject\n", name, family, set)
			fmt.Fprintf(&script, "add rule inet %s forward_guard %s daddr @%s reject\n", name, family, set)
		}
	}
	return script.String()
}

// dnsExemptions are the lookups the DNS redirect leaves alone, as rules that end the chain for them:
// the dns chain's and the same in dns_guard, which drops what the redirect should have taken. The
// first carries the chain's marker. In the dns NAT chain, permanently exempt UDP:53 flows (the
// core's own marked lookups and systemd-resolved's upstream queries) are tagged with
// linuxExemptDNSFlow so claim-mode conntrack cleanup leaves them alone.
func (network linuxNetwork) dnsExemptions(script *strings.Builder, chain string, followOthers bool, dns linuxDNS) {
	name := network.Name
	if chain == "dns" {
		fmt.Fprintf(script, "add rule inet %s %s meta mark %d udp dport 53 ct mark set %d return comment \"elarni %s\"\n", name, chain, network.Mark, linuxExemptDNSFlow, chain)
		fmt.Fprintf(script, "add rule inet %s %s meta mark %d return\n", name, chain, network.Mark)
	} else {
		fmt.Fprintf(script, "add rule inet %s %s meta mark %d return comment \"elarni %s\"\n", name, chain, network.Mark, chain)
	}
	if followOthers {
		// A lookup that leaves through another VPN's device goes to that VPN's own resolver, which
		// knows the names of its network: systemd-resolved's lookup of such a name, that VPN's own
		// forwarding, a program that asks its resolver directly. The policy rules send only
		// the addresses that VPN routes through its device. The set exists only without protected
		// routes: with them nothing may leave outside the tunnel, a lookup included.
		fmt.Fprintf(script, "add rule inet %s %s oifname @%s return\n", name, chain, otherVPNSet)
	}
	if dns.throughResolved {
		// A resolver on loopback answers itself: one the user runs (dnsmasq, dnscrypt-proxy,
		// unbound) and systemd-resolved's stub. Its own plain lookups upstream are not exempt, so
		// the redirect takes them. systemd-resolved sends them through the physical link itself,
		// past the tunnel's routes; the redirect is what keeps them inside. The tunnel's own
		// lookups do not pass through the stub any more (the worker's resolver).
		fmt.Fprintf(script, "add rule inet %s %s ip daddr 127.0.0.0/8 return\n", name, chain)
	} else {
		// A systemd-resolved that validates strictly or encrypts cannot take the tunnel's DNS in
		// place of its resolvers, or its state is not known. Marked bootstrap lookups use its
		// stub, so its upstream requests stay physical, and ordinary applications are intercepted
		// before reaching it.
		if account, err := user.Lookup("systemd-resolve"); err == nil {
			if uid, err := strconv.ParseUint(account.Uid, 10, 32); err == nil {
				if chain == "dns" {
					fmt.Fprintf(script, "add rule inet %s %s meta skuid %d udp dport 53 ct mark set %d return\n", name, chain, uid, linuxExemptDNSFlow)
				}
				fmt.Fprintf(script, "add rule inet %s %s meta skuid %d return\n", name, chain, uid)
			}
		}
		fmt.Fprintf(script, "add rule inet %s %s ip daddr 127.0.0.0/8 ip daddr != { 127.0.0.53, 127.0.0.54 } return\n", name, chain)
	}
	fmt.Fprintf(script, "add rule inet %s %s ip6 daddr ::1 return\n", name, chain)
}

// firewallMarkers are the comments of the one rule in each chain of a firewall script that marks
// the chain as Elarni's: a chain that was removed or flushed lacks its marker.
func firewallMarkers(script string) []string {
	var markers []string
	for _, match := range firewallMarker.FindAllStringSubmatch(script, -1) {
		markers = append(markers, match[1])
	}
	return markers
}

var firewallMarker = regexp.MustCompile(`comment "([^"]*)"`)

// nftTableMissing says whether nft, failing, said the table is not there.
func nftTableMissing(detail string) bool {
	return strings.Contains(detail, "No such file or directory")
}

// firewallState is what nft says about this network's table, listed without the elements of its
// sets: whether it is there, and with it the marker rule of each chain markers names. Only nft
// saying the table is not there counts as missing; a listing that failed otherwise, timed out or
// did not run tells nothing.
func (network linuxNetwork) firewallState(markers []string) firewallState {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, linuxTool("nft"), "-t", "list", "table", "inet", network.Name)
	var listing, detail bytes.Buffer
	command.Stdout, command.Stderr = &listing, &detail
	err := command.Run()
	return listedFirewall(err, ctx.Err() != nil, detail.String(), listing.String(), markers)
}

func listedFirewall(err error, timedOut bool, detail, listing string, markers []string) firewallState {
	var exit *exec.ExitError
	switch {
	case err == nil:
		for _, marker := range markers {
			if !strings.Contains(listing, `comment "`+marker+`"`) {
				return firewallIncomplete
			}
		}
		return firewallWhole
	case errors.As(err, &exit) && !timedOut && nftTableMissing(detail):
		return firewallMissing
	}
	return firewallUnknown
}

// firewallCheck checks for the firewall install put in for this policy: its table, and in each of
// its chains the marker rule.
func (network linuxNetwork) firewallCheck(policy *share.WindowsRoutePolicy) func() firewallState {
	var markers []string
	// install built the same firewall, so the guarded routes do not fail here; if they did, the
	// table alone is checked.
	if protected, err := linuxGuardedRoutes(network, policy); err == nil {
		markers = firewallMarkers(network.firewall(protected, policy != nil && policy.AnswerInbound, linuxDNS{}))
	}
	return func() firewallState { return network.firewallState(markers) }
}

// restoredFirewall is the firewall that install put in, as one transaction that replaces
// whatever is left of the table, so a table that was there after all is not doubled.
func (network linuxNetwork) restoredFirewall(protected []netip.Prefix, answerInbound bool, dns linuxDNS) string {
	name := network.Name
	return "add table inet " + name + "\ndelete table inet " + name + "\nadd table inet " + name + "\n" + network.firewall(protected, answerInbound, dns)
}

// olderElements is the script that puts connections into the older sets (KeepOlder), each as its
// local address and port, then its remote ones; an IPv4 connection of a dual-stack socket goes
// into older4. It is empty without any.
func (network linuxNetwork) olderElements(connections []xnet.TCPConnection) string {
	var older4, older6 []string
	seen := map[string]bool{}
	for _, connection := range connections {
		// A zone is not part of a packet's address, and nft would not read it.
		local, remote := connection.Local.Addr().Unmap().WithZone(""), connection.Remote.Addr().Unmap().WithZone("")
		element := fmt.Sprintf("%s . %d . %s . %d", local, connection.Local.Port(), remote, connection.Remote.Port())
		switch {
		case seen[element] || !local.IsValid() || !remote.IsValid():
		case local.Is4() && remote.Is4():
			older4 = append(older4, element)
		case local.Is6() && remote.Is6():
			older6 = append(older6, element)
		}
		seen[element] = true
	}
	var script strings.Builder
	for _, set := range []struct {
		name     string
		elements []string
	}{{"older4", older4}, {"older6", older6}} {
		if len(set.elements) > 0 {
			fmt.Fprintf(&script, "add element inet %s %s { %s }\n", network.Name, set.name, strings.Join(set.elements, ", "))
		}
	}
	return script.String()
}

// keepOlder makes connections the ones of those open before the firewall that keep their network
// (KeepOlder): a mover pass's outside list. Any other older connection goes into the tunnel at its
// next packet, which cuts it. It does nothing without KeepOlder. If the table is missing, the
// keeper puts it back with these.
func (network linuxNetwork) keepOlder(connections []xnet.TCPConnection) error {
	older := network.older
	if older == nil {
		return nil
	}
	older.Lock()
	defer older.Unlock()
	older.connections = connections
	// One transaction: no packet sees the sets empty.
	return nft(fmt.Sprintf("flush set inet %s older4\nflush set inet %s older6\n", network.Name, network.Name) + network.olderElements(connections))
}

func (network linuxNetwork) restoreFirewall(policy *share.WindowsRoutePolicy, dns linuxDNS) error {
	protected, err := linuxGuardedRoutes(network, policy)
	if err != nil {
		return err
	}
	script := network.restoredFirewall(protected, policy != nil && policy.AnswerInbound, dns)
	if older := network.older; older != nil {
		older.Lock()
		defer older.Unlock()
		script += network.olderElements(older.connections)
	}
	detail, err := nftWithOutput(script)
	if err == nil {
		// Lookups sent while the table was missing went to the network's resolver.
		network.forgetDNSFlowsOrWarn(true, dns)
	}
	if err != nil && detail != "" {
		// nft repeats the rule it rejected, which can hold every guarded route.
		if len(detail) > 512 {
			detail = detail[:512] + "..."
		}
		return fmt.Errorf("%w: %s", err, detail)
	}
	return err
}

func (network linuxNetwork) cleanup() error {
	var failures []error
	// Remove interception before removing its DNS listener or tunnel. Only a table nft says is not
	// there is left alone: a listing that failed otherwise may hide it. A table that is gone by the
	// time of the delete, or an nft that is not installed, leaves nothing to delete.
	redirect := false
	if network.firewallState(nil) != firewallMissing {
		if detail, err := nftWithOutput("delete table inet " + network.Name + "\n"); err != nil && !errors.Is(err, errLinuxFirewallUnavailable) && !nftTableMissing(detail) {
			failures = append(failures, err)
			redirect = true
		} else if err == nil {
			// Once per tunnel: the next cleanup of this network finds no table.
			linuxFlushResolved()
		}
	}
	// Also when the table was gone before: whoever deleted it left the redirected lookups' entries.
	network.forgetDNSFlowsOrWarn(false, linuxDNS{})

	for _, family := range network.families() {
		rules, err := netlink.RuleList(family)
		if err != nil {
			failures = append(failures, err)
		}
		for _, rule := range network.staleRules(rules, redirect) {
			if err := netlink.RuleDel(&rule); err != nil && !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ESRCH) {
				failures = append(failures, err)
			}
		}
		routes, err := netlink.RouteListFiltered(family, &netlink.Route{Table: network.Table, Protocol: 186}, netlink.RT_FILTER_TABLE|netlink.RT_FILTER_PROTOCOL)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		for _, route := range routes {
			if err := netlink.RouteDel(&route); err != nil && !errors.Is(err, unix.ESRCH) {
				failures = append(failures, err)
			}
		}
	}
	return errors.Join(failures...)
}

// staleRules are this network's rules to delete; the mark and its priorities name them
// whatever policy installed them. A supervisor's networks share its mark, and during a
// restart the old one is cleaned up beside the new one. While its DNS redirect may
// remain, the marker rule stays, so an unprivileged linuxGuardLeft still reports the
// leftover and Repair can clear it.
func (network linuxNetwork) staleRules(rules []netlink.Rule, redirect bool) []netlink.Rule {
	var stale []netlink.Rule
	for _, rule := range rules {
		if rule.Protocol == 186 && rule.Mark == network.Mark && rule.Priority > network.Priority-linuxRulePriorities && rule.Priority <= network.Priority &&
			(!redirect || rule.IifName != network.markerRule(rule.Family).IifName) {
			stale = append(stale, rule)
		}
	}
	return stale
}

func linuxMarkControl(mark uint32) func(string, string, syscall.RawConn) error {
	return func(_, _ string, raw syscall.RawConn) error {
		var result error
		if err := raw.Control(func(fd uintptr) { result = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark)) }); err != nil {
			return err
		}
		return result
	}
}

func decodeLinuxJSON(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(target) != nil {
		return errors.New("invalid_request")
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return errors.New("invalid_request")
	}
	return nil
}
