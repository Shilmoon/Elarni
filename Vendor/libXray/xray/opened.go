package xray

import (
	"encoding/json"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/router"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
)

// Elarni: a listed app that was running before the tunnel started may keep connections that
// skip per-app routing: Windows keeps a connection on the network it opened it on. After the
// tunnel is up, its owner asks the core to reset them, so the app reconnects through the tunnel,
// and the connections view lists them, with those this system would not reset. On Windows, and
// on Linux while a per-app gate is on, the same holds for every program: a connection opened
// before the tunnel, or between two tunnels, runs outside it for as long as it lives, so the core
// resets those too.

// perAppRule is one listed rule of the per-app gate: the router tries them in order, own rules
// before "children:" rules, and the first that matches a program decides where its traffic goes.
type perAppRule struct {
	processes []string
	tunnel    bool // its target is not a direct (freedom) outbound, so the tunnel takes the traffic
}

// gateRouting is what the per-app gate reads of routing rules.
type gateRouting struct {
	Rules []struct {
		RuleTag     string   `json:"ruleTag"`
		OutboundTag string   `json:"outboundTag"`
		Process     []string `json:"process"`
	} `json:"rules"`
}

// gateConfig is what the per-app gate reads of a configuration.
type gateConfig struct {
	Outbounds []struct{ Tag, Protocol string } `json:"outbounds"`
	Routing   gateRouting                      `json:"routing"`
}

// gate is the per-app gate of the rules r in a configuration with the outbounds of c.
func (c *gateConfig) gate(r gateRouting) (rules []perAppRule, rest bool) {
	direct := map[string]bool{}
	for _, outbound := range c.Outbounds {
		if strings.EqualFold(outbound.Protocol, "freedom") {
			direct[outbound.Tag] = true
		}
	}
	rest = true
	for _, rule := range r.Rules {
		if strings.HasPrefix(rule.RuleTag, "elarni-per-app-listed-") && len(rule.Process) > 0 {
			rules = append(rules, perAppRule{processes: rule.Process, tunnel: !direct[rule.OutboundTag]})
		} else if rule.RuleTag == "elarni-per-app-other" {
			rest = !direct[rule.OutboundTag]
		}
	}
	return rules, rest
}

// perAppGate returns the listed rules of the per-app gate in the router's order, and whether the
// tunnel takes a program none of them matches: it does unless the gate sends the other programs
// direct.
func perAppGate(configJSON string) (rules []perAppRule, rest bool) {
	var config gateConfig
	if json.Unmarshal([]byte(configJSON), &config) != nil {
		return nil, true
	}
	return config.gate(config.Routing)
}

// keepsPerAppGate reports whether a rule set of the configuration (rule_sets.go) has the per-app
// gate of the tunnel's own rules. A core has one gate: what a program had open before the tunnel
// is reset or left by it when the tunnel starts and when the gate changes, not when the tunnel
// moves to a server with other rules. The gate is the user's per-app setting, which the rules of
// every server begin with, so it is one for all of them; a rule set that has another is not what
// this core can move to.
func keepsPerAppGate(configJSON string, ruleSet json.RawMessage) bool {
	var config gateConfig
	var set struct {
		Routing gateRouting `json:"routing"`
	}
	if json.Unmarshal(ruleSet, &set) != nil {
		return false
	}
	// A configuration that cannot be read has no gate (perAppGate).
	if json.Unmarshal([]byte(configJSON), &config) != nil {
		config = gateConfig{}
	}
	own, ownRest := config.gate(config.Routing)
	its, itsRest := config.gate(set.Routing)
	return ownRest == itsRest && slices.EqualFunc(own, its, func(one, other perAppRule) bool {
		return one.tunnel == other.tunnel && slices.Equal(one.processes, other.processes)
	})
}

// HasPerAppGate reports whether the configuration routes by program: its per-app gate lists one,
// or sends the programs it does not list direct.
func HasPerAppGate(configJSON string) bool {
	rules, rest := perAppGate(configJSON)
	return len(rules) > 0 || !rest
}

// perAppTunnel tells which programs the per-app gate sends into the tunnel.
type perAppTunnel struct {
	rules    []perAppRule
	matchers []*router.ProcessNameMatcher
	rest     bool // where a program goes that no listed rule matches
}

func newPerAppTunnel(rules []perAppRule) *perAppTunnel {
	tunnel := &perAppTunnel{rules: rules}
	for _, rule := range rules {
		tunnel.matchers = append(tunnel.matchers, router.NewProcessNameMatcher(rule.processes))
	}
	return tunnel
}

// takes reports whether the first listed rule that matches the program sends it into the tunnel.
func (t *perAppTunnel) takes(process xnet.Process) bool {
	tunnel, listed := t.decides(process)
	return tunnel && listed
}

// decides reports whether the tunnel takes the program's traffic, and whether a listed rule says so.
func (t *perAppTunnel) decides(process xnet.Process) (tunnel, listed bool) {
	for i, matcher := range t.matchers {
		if matcher.MatchesProcess(process.PID, process.Name, process.Path) {
			return t.rules[i].tunnel, true
		}
	}
	return t.rest, false
}

// tunnelRules and tunnelRest are the running core's perAppGate; keptOpened holds the
// connections a pass could not reset, or kept as accepted here, which a later pass leaves out:
// true for one the mover leaves outside the tunnel (see MoveOpenedConnectionsSince's outside).
var (
	tunnelRules []perAppRule
	tunnelRest  bool
	keptOpened  map[xnet.TCPConnection]bool
)

// listProcesses lists the running programs, which the mover ties connections to.
var (
	listProcesses             = xnet.ListProcesses
	establishedTCPConnections = xnet.EstablishedTCPConnections
	resetTCPConnection        = xnet.ResetTCPConnection
)

// TunnelGeneration identifies a running core instance and its active per-app gate.
// Multi-pass opened-connection movers capture it upfront so a delayed settle pass or
// mid-pass tunnel replacement/reload cannot reset or cut a new tunnel's connections.
type TunnelGeneration struct {
	server *core.Instance
	rules  []perAppRule
	rest   bool
}

func samePerAppGate(a []perAppRule, aRest bool, b []perAppRule, bRest bool) bool {
	return aRest == bRest && slices.EqualFunc(a, b, func(one, other perAppRule) bool {
		return one.tunnel == other.tunnel && slices.Equal(one.processes, other.processes)
	})
}

// CurrentTunnelGeneration captures the active core instance and per-app gate.
func CurrentTunnelGeneration() TunnelGeneration {
	coreServerMu.Lock()
	defer coreServerMu.Unlock()
	if coreServer == nil {
		return TunnelGeneration{}
	}
	rules := make([]perAppRule, len(tunnelRules))
	for i, r := range tunnelRules {
		rules[i] = perAppRule{
			processes: slices.Clone(r.processes),
			tunnel:    r.tunnel,
		}
	}
	return TunnelGeneration{
		server: coreServer,
		rules:  rules,
		rest:   tunnelRest,
	}
}

func (g TunnelGeneration) activeLocked() bool {
	return g.server != nil && coreServer == g.server && samePerAppGate(tunnelRules, tunnelRest, g.rules, g.rest)
}

// Active reports whether this generation is still the running core and active per-app gate.
func (g TunnelGeneration) Active() bool {
	coreServerMu.Lock()
	defer coreServerMu.Unlock()
	return g.activeLocked()
}

var sharedAddressSpace = netip.MustParsePrefix("100.64.0.0/10")

// outsideTunnel reports whether a connection skips the tunnel to another network: it is not
// from the tunnel's own addresses, and not to this computer or a local network (private,
// link-local or carrier-grade NAT addresses, as Tailscale uses), which keep their route. With
// routed, the system's routes tell which remote addresses the tunnel takes, a private one
// among them, so the caller asks those instead.
var outsideTunnel = func(connection xnet.TCPConnection, tunnel []netip.Prefix, routed bool) bool {
	local, remote := connection.Local.Addr().Unmap(), connection.Remote.Addr().Unmap()
	for _, prefix := range tunnel {
		if prefix.Contains(local) {
			return false
		}
	}
	if local.IsLoopback() || remote.IsLoopback() {
		return false
	}
	return routed || remote.IsGlobalUnicast() && !remote.IsPrivate() && !sharedAddressSpace.Contains(remote)
}

// MoveOpenedConnections resets the listed apps' TCP connections that were open before this core
// started and run outside the tunnel, whose addresses tunnel holds, and lists them in the recent
// connections: reset, or kept where this system does not let the core reset them.
//
// routed is for a system that keeps a connection on the network it was opened on (Windows, and
// Linux while a per-app gate is on): it tells whether the system now routes an address into the
// tunnel. With it, the connections to
// those addresses are reset for every program the tunnel takes, listed or not, and only those:
// one to an excluded route keeps its way. They are not listed unless a listed app owns them, and
// this program's other processes keep theirs, which they bind to the physical network. On Linux a
// connection this host accepted is kept too, and listed as kept: see acceptedHere.
func MoveOpenedConnections(tunnel []netip.Prefix, routed func(netip.Addr) bool) (reset, kept int) {
	reset, kept, _ = MoveOpenedConnectionsSince(tunnel, routed, nil, nil)
	return reset, kept
}

// PerAppGate is a core's per-app gate as it was at one moment.
type PerAppGate struct {
	rules []perAppRule
	rest  bool
}

// replacedGate is the gate the running core's last ReloadRouting replaced.
var replacedGate *PerAppGate

// ReplacedPerAppGate returns the gate the last ReloadRouting replaced, nil before any.
func ReplacedPerAppGate() *PerAppGate {
	coreServerMu.Lock()
	defer coreServerMu.Unlock()
	return replacedGate
}

// MoveOpenedConnectionsSince is MoveOpenedConnections for the programs the tunnel takes now and
// did not take under the since gate: after a reload, the programs it put into the tunnel. What
// the others have outside the tunnel was looked at when it started; a connection they have
// there since, they opened that way on purpose (an excluded route, a socket bound to the
// physical network), and a reload must not cut it. A nil since takes every program.
//
// cut tells whether the system itself moves a connection to an address into the tunnel at its
// next packet, which closes it (Linux, where the firewall keeps only what outside lists): one
// the core could not reset there is counted and listed as reset, not as kept.
//
// outside lists the connections, open now, that the mover leaves outside the tunnel on purpose:
// those of the programs the per-app gate sends direct, this program's other processes', and
// those this host accepted. It leaves out a connection whose program it cannot find and one it
// could not reset. With routed, Linux's firewall lets only these keep their network
// (linuxNetwork.KeepOlder). It is nil when the pass could not tell: the connections or the
// programs could not be listed, or no core runs.
func MoveOpenedConnectionsSince(tunnel []netip.Prefix, routed, cut func(netip.Addr) bool, since *PerAppGate) (reset, kept int, outside []xnet.TCPConnection) {
	return moveOpened(CurrentTunnelGeneration(), tunnel, routed, cut, since, true)
}

// MoveOpenedConnectionsForGeneration is MoveOpenedConnectionsSince scoped to a previously
// captured TunnelGeneration. If the tunnel has stopped, restarted, or reloaded its per-app
// gate before or during the pass, it stops resetting/cutting and returns a nil outside list.
func MoveOpenedConnectionsForGeneration(gen TunnelGeneration, tunnel []netip.Prefix, routed, cut func(netip.Addr) bool, since *PerAppGate) (reset, kept int, outside []xnet.TCPConnection) {
	return moveOpened(gen, tunnel, routed, cut, since, true)
}

// OpenedOutside is the outside list of MoveOpenedConnectionsSince with routed set, without a
// pass: it resets and lists nothing, and takes every destination as routed into the tunnel. The
// Linux worker asks it before its firewall goes in, which then lets only these out.
func OpenedOutside(tunnel []netip.Prefix) []xnet.TCPConnection {
	_, _, outside := moveOpened(CurrentTunnelGeneration(), tunnel, func(netip.Addr) bool { return true }, nil, nil, false)
	return outside
}

var moveOpenedMu sync.Mutex

func canonicalExecutablePath(path string) string {
	if path == "" {
		return ""
	}
	cleaned := filepath.Clean(path)
	if resolved, err := filepath.EvalSymlinks(cleaned); err == nil {
		return filepath.Clean(resolved)
	}
	return cleaned
}

func isOwnExecutable(processPath, ownPath string) bool {
	if processPath == "" || ownPath == "" {
		return false
	}
	if runtime.GOOS == "linux" {
		return canonicalExecutablePath(processPath) == canonicalExecutablePath(ownPath)
	}
	return strings.EqualFold(filepath.Base(processPath), filepath.Base(ownPath))
}

func moveOpened(gen TunnelGeneration, tunnel []netip.Prefix, routed, cut func(netip.Addr) bool, since *PerAppGate, move bool) (reset, kept int, outside []xnet.TCPConnection) {
	if move {
		moveOpenedMu.Lock()
		defer moveOpenedMu.Unlock()
	}
	if !gen.Active() {
		return 0, 0, nil
	}
	server, rules, rest := gen.server, gen.rules, gen.rest
	everyProgram := routed != nil && rest
	// With routed, outside is wanted even when the tunnel takes no program that was running.
	if server == nil || routed == nil && !slices.ContainsFunc(rules, func(rule perAppRule) bool { return rule.tunnel }) {
		return 0, 0, nil
	}
	connections, err := establishedTCPConnections()
	if err != nil {
		return 0, 0, nil
	} else if len(connections) == 0 {
		if !gen.Active() {
			return 0, 0, nil
		}
		return 0, 0, []xnet.TCPConnection{}
	}
	var listening map[netip.AddrPort]struct{}
	var ephemeral [2]uint16
	if routed != nil && listeningHere != nil {
		if listening, err = listeningHere(); err != nil {
			return 0, 0, nil
		}
		if ephemeralPorts != nil {
			ephemeral, _ = ephemeralPorts()
		}
	}
	listed, err := listProcesses()
	if err != nil {
		return 0, 0, nil
	}
	outside = []xnet.TCPConnection{}
	processes := make(map[int]xnet.Process, len(listed))
	for _, process := range listed {
		processes[process.PID] = process
	}
	gate := newPerAppTunnel(rules)
	gate.rest = everyProgram
	var was *perAppTunnel
	if since != nil {
		was = newPerAppTunnel(since.rules)
		was.rest = routed != nil && since.rest
	}
	// tunnel: the gate sends the program into the tunnel; taken: the since gate did already.
	type decision struct{ tunnel, listed, taken bool }
	decisions := map[int]decision{}
	self := os.Getpid()
	own := ""
	if executable, err := os.Executable(); err == nil {
		own = canonicalExecutablePath(executable)
	}
	coreServerMu.Lock()
	if !gen.activeLocked() {
		coreServerMu.Unlock()
		return 0, 0, nil
	}
	before := maps.Clone(keptOpened)
	coreServerMu.Unlock()
	var entries []dispatcher.RecentConnection
	keeps := map[xnet.TCPConnection]bool{}
	for _, connection := range connections {
		process, ok := processes[connection.PID]
		if !ok || connection.PID == self || !outsideTunnel(connection, tunnel, routed != nil) {
			continue
		}
		if stays, known := before[connection]; known {
			if stays {
				outside = append(outside, connection)
			}
			continue
		}
		decided, seen := decisions[connection.PID]
		if !seen {
			decided.tunnel, decided.listed = gate.decides(process)
			if !decided.listed && isOwnExecutable(process.Path, own) {
				decided.tunnel = false
			}
			if was != nil && decided.tunnel {
				decided.taken, _ = was.decides(process)
			}
			decisions[connection.PID] = decided
		}
		if !decided.tunnel {
			outside = append(outside, connection)
			continue
		}
		if decided.taken || routed != nil && !routed(connection.Remote.Addr().Unmap()) {
			continue
		}
		before := "reset"
		switch {
		case acceptedHere(connection, listening, ephemeral):
			before = "kept"
			outside = append(outside, connection)
			keeps[connection] = true
			kept++
		case !move:
			continue
		default:
			if !gen.Active() {
				return reset, kept, nil
			}
			if resetTCPConnection(connection) == nil {
				reset++
			} else if !gen.Active() {
				return reset, kept, nil
			} else if cut != nil && cut(connection.Remote.Addr().Unmap()) {
				// The system moves it into the tunnel at its next packet, which closes it.
				keeps[connection] = false
				reset++
			} else {
				before = "kept"
				keeps[connection] = false
				kept++
			}
		}
		if decided.listed {
			entries = append(entries, dispatcher.RecentConnection{Network: "tcp", Host: connection.Remote.Addr().Unmap().String(),
				Port: connection.Remote.Port(), Owner: "found", PID: process.PID, Name: process.Name, Path: process.Path, Before: before})
		}
	}
	if !move {
		if !gen.Active() {
			return 0, 0, nil
		}
		return 0, 0, outside
	}
	coreServerMu.Lock()
	defer coreServerMu.Unlock()
	if !gen.activeLocked() {
		return reset, kept, nil
	}
	if keptOpened == nil {
		keptOpened = map[xnet.TCPConnection]bool{}
	}
	for connection, stays := range keeps {
		keptOpened[connection] = stays
	}
	if recent, ok := server.GetFeature(routing.DispatcherType()).(*dispatcher.DefaultDispatcher); ok {
		recent.NoteOpenedBefore(entries)
	}
	return reset, kept, outside
}

// acceptedHere reports whether this host accepted connection: a socket in listening listens on its
// local port, at its local address or at the wildcard address of either family, or its local port
// lies outside ephemeral, the range the system picks a connection's own port from ({0, 0}: not
// known), so a program asked for that port. Its peer reached a service here from outside, and the
// firewall answers it there (answerInbound, KeepOlder on Linux), so a reset would only cut the
// session: the peer would not reconnect through the tunnel.
func acceptedHere(connection xnet.TCPConnection, listening map[netip.AddrPort]struct{}, ephemeral [2]uint16) bool {
	port := connection.Local.Port()
	if ephemeral[1] != 0 && (port < ephemeral[0] || port > ephemeral[1]) {
		return true
	}
	for _, address := range []netip.Addr{connection.Local.Addr().Unmap(), netip.IPv4Unspecified(), netip.IPv6Unspecified()} {
		if _, ok := listening[netip.AddrPortFrom(address, port)]; ok {
			return true
		}
	}
	return false
}

// portRange reads the range of ip_local_port_range, two numbers apart by white space.
func portRange(text string) (ports [2]uint16, ok bool) {
	fields := strings.Fields(text)
	if len(fields) != 2 {
		return ports, false
	}
	for i, field := range fields {
		port, err := strconv.ParseUint(field, 10, 16)
		if err != nil || port == 0 {
			return [2]uint16{}, false
		}
		ports[i] = uint16(port)
	}
	if ports[0] > ports[1] {
		return [2]uint16{}, false
	}
	return ports, true
}

// ClosePolicyGroupConnections ends currently open connections in the running core owned strictly
// by managed policy group balancer (optionally restricted to memberTag and groupGeneration <=
// maxGroupGen, where 0 means any generation). Connections owned by other policy groups, Direct,
// Fixed, Per-App, or global Recovery are never closed, even when sharing an outbound tag.
func ClosePolicyGroupConnections(balancer, memberTag string, maxGroupGen uint64) int {
	coreServerMu.Lock()
	server := coreServer
	coreServerMu.Unlock()
	if server == nil {
		return 0
	}
	open, ok := server.GetFeature(routing.DispatcherType()).(*dispatcher.DefaultDispatcher)
	if !ok || open == nil {
		return 0
	}
	return open.ClosePolicyGroupConnections(balancer, memberTag, maxGroupGen)
}

// ClosePolicyOwnerConnections ends currently open connections in the running core whose
// dispatch-time logical ownership matches filter. An empty filter closes nothing.
func ClosePolicyOwnerConnections(filter routing.FlowOwnerFilter) int {
	coreServerMu.Lock()
	server := coreServer
	coreServerMu.Unlock()
	if server == nil {
		return 0
	}
	open, ok := server.GetFeature(routing.DispatcherType()).(*dispatcher.DefaultDispatcher)
	if !ok || open == nil {
		return 0
	}
	return open.ClosePolicyOwnerConnections(filter)
}

// PolicyGroupHealthView returns passive outbound health observations attributed strictly to
// managed policy group balancer on declared member memberTag. Calling this enables health tracking
// on that member's outbound handler if not already active.
func PolicyGroupHealthView(balancer, memberTag string, after time.Time) (proxyman.HealthView, bool) {
	coreServerMu.Lock()
	server, pol := coreServer, corePolicy
	coreServerMu.Unlock()
	if server == nil || pol == nil || !pol.GroupHasMemberTag(balancer, memberTag) {
		return proxyman.HealthView{}, false
	}
	manager, ok := server.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if !ok || manager == nil {
		return proxyman.HealthView{}, false
	}
	handler, ok := manager.GetHandler(memberTag).(*proxyman.Handler)
	if !ok || handler == nil {
		return proxyman.HealthView{}, false
	}
	return handler.Health().ViewOwner(proxyman.PolicyGroupHealthOwner(balancer), after), true
}

// ClosePolicyGroupStalledConnections closes stalled (and optionally idle) physical outbound
// connections on declared member memberTag owned strictly by managed policy group balancer,
// leaving connections of any other policy group or owner sharing the handler untouched.
func ClosePolicyGroupStalledConnections(balancer, memberTag string, now time.Time, olderThan time.Duration, idle bool) int {
	coreServerMu.Lock()
	server, pol := coreServer, corePolicy
	coreServerMu.Unlock()
	if server == nil || pol == nil || !pol.GroupHasMemberTag(balancer, memberTag) {
		return 0
	}
	manager, ok := server.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if !ok || manager == nil {
		return 0
	}
	handler, ok := manager.GetHandler(memberTag).(*proxyman.Handler)
	if !ok || handler == nil {
		return 0
	}
	return handler.Health().CloseStalledOlderThanForOwner(proxyman.PolicyGroupHealthOwner(balancer), now, olderThan, idle)
}
