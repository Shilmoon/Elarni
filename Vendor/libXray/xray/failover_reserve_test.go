package xray

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"slices"
	"testing"
	"time"

	appdns "github.com/xtls/xray-core/app/dns"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	featuredns "github.com/xtls/xray-core/features/dns"
	proxydns "github.com/xtls/xray-core/proxy/dns"
	"github.com/xtls/xray-core/transport/internet"
)

// reserveCertificate is a certificate for probe.test signed by itself, and a pool that trusts it.
func reserveCertificate(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "probe.test"},
		DNSNames: []string{"probe.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}, pool
}

// reserveCore is a running core whose balancer holds the ordinary servers a and b and the
// provider's reserve servers r and s, each answering the probe's HTTPS 204 page. A server named
// closed has a closed outbound, as one whose name had no address at the start.
type reserveCore struct {
	*failoverCore
	r, s    *failoverServer
	servers map[string]*failoverServer
	// The configuration the core started with.
	raw string
}

func newReserveCore(t *testing.T, closed ...string) *reserveCore {
	t.Helper()
	return newReserveCoreOn(t, "", closed...)
}

// newReserveCoreOn is newReserveCore whose tunnel starts on server start, as one a core before it
// had moved to; "" for the first one.
func newReserveCoreOn(t *testing.T, start string, closed ...string) *reserveCore {
	t.Helper()
	return newReserveCoreAs(t, start, "blackhole", closed...)
}

// newReserveCoreAs is newReserveCoreOn whose closed outbounds have protocol, a name of Xray's blackhole.
func newReserveCoreAs(t *testing.T, start, protocol string, closed ...string) *reserveCore {
	t.Helper()
	trusted, pool := reserveCertificate(t)
	previous := failoverRoots
	failoverRoots = pool
	t.Cleanup(func() { failoverRoots = previous })
	c := &reserveCore{failoverCore: &failoverCore{t: t, port: freePort(t), a: newFailoverServer(t, "a"), b: newFailoverServer(t, "b"),
		side: newFailoverServer(t, "side")}, r: newFailoverServer(t, "r"), s: newFailoverServer(t, "s")}
	c.servers = map[string]*failoverServer{"a": c.a, "b": c.b, "r": c.r, "s": c.s}
	for _, server := range c.servers {
		server.tls = trusted
	}
	outbound := func(tag string, server *failoverServer) any {
		if slices.Contains(closed, tag) {
			return map[string]any{"tag": tag, "protocol": protocol, "settings": map[string]any{}}
		}
		return map[string]any{"tag": tag, "protocol": "freedom", "settings": map[string]any{"redirect": server.address}}
	}
	config := map[string]any{
		"log":    map[string]any{"loglevel": "none"},
		"policy": map[string]any{"levels": map[string]any{"0": map[string]any{"downlinkOnly": 0}}},
		"inbounds": []any{map[string]any{"tag": "in", "listen": "127.0.0.1", "port": c.port, "protocol": "socks",
			"settings": map[string]any{"auth": "noauth"}}},
		"outbounds": []any{outbound("a", c.a), outbound("b", c.b), outbound("r", c.r), outbound("s", c.s), outbound("direct", c.side)},
		"routing": map[string]any{"domainStrategy": "AsIs",
			"rules":     []any{map[string]any{"type": "field", "network": "tcp,udp", "balancerTag": "elarni-failover"}},
			"balancers": []any{map[string]any{"tag": "elarni-failover", "selector": []string{"elarni-exact:a"}}}},
	}
	if start != "" {
		config["elarniRuleSets"] = map[string]any{"sets": []any{}, "start": map[string]any{"balancer": "elarni-failover", "member": start}}
	}
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := RunXrayFromJSON(string(raw)); err != nil {
		t.Fatal(err)
	}
	c.raw = string(raw)
	t.Cleanup(func() { _ = StopXray() })
	return c
}

// outbound is server tag's outbound as the host prepares it once its name has an address.
func (c *reserveCore) outbound(tag string) map[string]any {
	return map[string]any{"tag": tag, "protocol": "freedom", "settings": map[string]any{"redirect": c.servers[tag].address}}
}

// restore gives the core the outbounds of servers whose names have an address now, under the
// selector's restore token now.
func (c *reserveCore) restore(tags ...string) error {
	status, _ := ReadFailover()
	return c.restoreWith(status.RestoreToken, tags...)
}

func (c *reserveCore) restoreWith(token string, tags ...string) error {
	var outbounds []json.RawMessage
	for _, tag := range tags {
		raw, err := json.Marshal(c.outbound(tag))
		if err != nil {
			c.t.Fatal(err)
		}
		outbounds = append(outbounds, raw)
	}
	return RestoreFailover(token, outbounds)
}

// reserveTimings are the test timings with the way back from a reserve in milliseconds.
func reserveTimings() failoverTimings {
	timings := testFailoverTimings()
	timings.returns = []time.Duration{100 * time.Millisecond, 200 * time.Millisecond}
	timings.confirm = 50 * time.Millisecond
	return timings
}

func reserveSpec() FailoverSpec {
	return FailoverSpec{Balancer: "elarni-failover", Members: []string{"a", "b", "r", "s"}, Reserve: []string{"r", "s"},
		Targets:   []FailoverTarget{{URL: "https://probe.test/204", ExpectedStatus: 204}},
		Transfers: []FailoverTarget{{URL: "https://probe.test/big"}}}
}

func (c *reserveCore) start(timings failoverTimings) FailoverStatus {
	c.t.Helper()
	if err := startFailover(reserveSpec(), timings); err != nil {
		c.t.Fatal(err)
	}
	return waitFailover(c.t, "the first verdict", func(status FailoverStatus) bool { return !status.Pending })
}

func (c *reserveCore) quiet(tags ...string) {
	for _, tag := range tags {
		c.servers[tag].silent.Store(true)
	}
}

// The policy's start checks its first server at once, strictly, and does no more while it works:
// no reserve server is asked, after a network change either.
func TestReserveLeavesTheReserveAloneWhileTheFirstServerWorks(t *testing.T) {
	c := newReserveCore(t)
	status := c.start(reserveTimings())
	if status.Active != "a" || status.Exhausted || status.Checks == 0 {
		t.Fatalf("after the start: %+v", status)
	}
	if !slices.Equal([]bool{status.Members[0].Reserve, status.Members[2].Reserve, status.Members[3].Reserve}, []bool{false, true, true}) {
		t.Fatalf("members: %+v", status.Members)
	}
	internet.SocketPathChanged()
	waitFailover(t, "after the network change", func(status FailoverStatus) bool { return status.Checks >= 2 })
	time.Sleep(300 * time.Millisecond)
	if c.r.accepted.Load() != 0 || c.s.accepted.Load() != 0 || c.b.accepted.Load() != 0 {
		t.Fatalf("the reserve was asked: b %d, r %d, s %d", c.b.accepted.Load(), c.r.accepted.Load(), c.s.accepted.Load())
	}
}

// A first server that does not answer at the start hands the traffic to the next ordinary one,
// not to the reserve.
func TestReserveStartsOnTheNextOrdinaryServer(t *testing.T) {
	c := newReserveCore(t)
	c.quiet("a")
	status := c.start(reserveTimings())
	if status.Active != "b" || status.Exhausted {
		t.Fatalf("after the start: %+v", status)
	}
	if c.r.accepted.Load() != 0 {
		t.Fatalf("the reserve was asked %d times", c.r.accepted.Load())
	}
	if !FailoverStartWorks() {
		t.Fatal("the start does not work on the next ordinary server")
	}
	if answer := c.fetch("site.test", "/", 5*time.Second); answer != "b" {
		t.Fatalf("through the core: %q", answer)
	}
}

// A page that answers but not with the 204 the target expects, or a certificate that does not
// verify, qualifies no server: the traffic goes to the reserve that answers as it should. A move
// to the reserve takes a transfer that passed; one between ordinary servers only one that did
// not stall.
func TestReserveQualifiesOnlyAVerifiedAnswer(t *testing.T) {
	for name, test := range map[string]struct {
		fault  func(*reserveCore)
		active string
	}{
		"silent":   {func(c *reserveCore) { c.quiet("a", "b") }, "r"},
		"fake 200": {func(c *reserveCore) { c.a.fake.Store(true); c.b.fake.Store(true) }, "r"},
		"bad cert": {func(c *reserveCore) { untrusted, _ := reserveCertificate(c.t); c.a.tls, c.b.tls = untrusted, untrusted }, "r"},
		"stalled":  {func(c *reserveCore) { c.quiet("a"); c.b.frozen.Store(4000) }, "r"},
		// The next ordinary server's transfer says nothing: it takes the traffic, as without a policy.
		"ordinary transfer unknown": {func(c *reserveCore) { c.quiet("a"); c.b.unavailable.Store(true) }, "b"},
		// The reserve's transfer says nothing: it does not take the traffic.
		"reserve transfer unknown": {func(c *reserveCore) { c.quiet("a", "b"); c.r.unavailable.Store(true) }, "s"},
	} {
		t.Run(name, func(t *testing.T) {
			c := newReserveCore(t)
			test.fault(c)
			status := c.start(reserveTimings())
			if status.Active != test.active || status.Exhausted {
				t.Fatalf("after the start: %+v", status)
			}
		})
	}
}

// With no server that answers, the start's verdict says so; the selector keeps asking, and the
// first server that answers again takes the traffic.
func TestReserveReportsNoWorkingServer(t *testing.T) {
	c := newReserveCore(t)
	c.quiet("a", "b", "r", "s")
	status := c.start(reserveTimings())
	if !status.Exhausted || status.Active != "a" {
		t.Fatalf("after the start: %+v", status)
	}
	// The host's start fails rather than say it is connected.
	if FailoverStartWorks() {
		t.Fatal("the start works with no server that answers")
	}
	c.s.silent.Store(false)
	waitFailover(t, "after the second reserve came back", func(status FailoverStatus) bool {
		return status.Active == "s" && !status.Exhausted
	})
}

// On a reserve the ordinary servers are asked one at a time, and the traffic goes back to one only
// after two checks in a row and a transfer: the reserve's flows stay, and it is not failed.
func TestReserveGoesBackAfterTwoChecksAndATransfer(t *testing.T) {
	c := newReserveCore(t)
	c.quiet("a", "b")
	timings := reserveTimings()
	c.start(timings)
	held := c.hold("site.test")
	if held.server != "r" {
		t.Fatalf("held through %q", held.server)
	}
	c.a.silent.Store(false)
	status := waitFailover(t, "after the first server came back", func(status FailoverStatus) bool { return status.Active == "a" })
	if status.Members[2].State != "standby" || status.Exhausted {
		t.Fatalf("back on the first server: %+v", status)
	}
	if answer := c.fetch("site.test", "/", 5*time.Second); answer != "a" {
		t.Fatalf("after the way back: %q", answer)
	}
	if !held.echoes() {
		t.Fatal("the way back ended a flow of the reserve")
	}
}

// One check that passes is not enough: a server that answers once and then not again stays
// behind the reserve.
func TestReserveStaysAfterOneLuckyCheck(t *testing.T) {
	c := newReserveCore(t)
	c.quiet("a", "b")
	timings := reserveTimings()
	timings.returns = []time.Duration{100 * time.Millisecond, time.Hour}
	c.start(timings)
	c.a.silent.Store(false)
	c.a.answers.Store(1)
	time.Sleep(time.Second)
	if status, _ := ReadFailover(); status.Active != "r" {
		t.Fatalf("after one lucky check: %+v", status)
	}
}

// A check that passes on a server whose transfers stall does not take the traffic back.
func TestReserveStaysWhileTheWayBackStalls(t *testing.T) {
	c := newReserveCore(t)
	c.quiet("a", "b")
	c.start(reserveTimings())
	c.a.frozen.Store(4000)
	c.a.silent.Store(false)
	time.Sleep(time.Second)
	if status, _ := ReadFailover(); status.Active != "r" {
		t.Fatalf("with a stalling first server: %+v", status)
	}
	c.a.frozen.Store(0)
	waitFailover(t, "after the stall ended", func(status FailoverStatus) bool { return status.Active == "a" })
}

// A network change while the way back is being checked drops that check: what passed on the old
// path says nothing on the new one.
func TestReserveDropsTheWayBackTheNetworkChangedUnder(t *testing.T) {
	c := newReserveCore(t)
	c.quiet("a", "b")
	timings := reserveTimings()
	timings.returns = []time.Duration{100 * time.Millisecond, time.Hour}
	timings.confirm = 300 * time.Millisecond
	c.start(timings)
	c.a.silent.Store(false)
	// The first check passes, then the path changes before the second.
	deadline := time.Now().Add(5 * time.Second)
	for c.a.accepted.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	internet.SocketPathChanged()
	c.a.silent.Store(true)
	time.Sleep(time.Second)
	if status, _ := ReadFailover(); status.Active != "r" {
		t.Fatalf("after the network change: %+v", status)
	}
}

// A reserve that fails hands the traffic to an ordinary server first.
func TestReserveFailureTriesTheOrdinaryServersFirst(t *testing.T) {
	c := newReserveCore(t)
	c.quiet("a", "b")
	timings := reserveTimings()
	timings.returns = []time.Duration{time.Hour}
	c.start(timings)
	c.b.silent.Store(false)
	c.r.silent.Store(true)
	go c.fetch("site.test", "/", time.Second)
	waitFailover(t, "after the reserve failed", func(status FailoverStatus) bool { return status.Active == "b" })
	if c.s.accepted.Load() != 0 {
		t.Fatalf("the second reserve was asked %d times", c.s.accepted.Load())
	}
}

// A stop while the way back is being checked waits for that check.
func TestReserveStopsDuringTheWayBack(t *testing.T) {
	c := newReserveCore(t)
	c.quiet("a", "b")
	c.start(reserveTimings())
	c.a.slow = 200 * time.Millisecond
	c.a.silent.Store(false)
	time.Sleep(150 * time.Millisecond)
	StopFailover()
	if _, running := ReadFailover(); running {
		t.Fatal("the selector still runs")
	}
}

// A policy the core cannot hold to is no policy: its reserve servers leave, and the ordinary ones
// keep the selector.
func TestReserveSpecIsChecked(t *testing.T) {
	newReserveCore(t)
	for name, change := range map[string]func(*FailoverSpec){
		"unknown reserve":  func(spec *FailoverSpec) { spec.Reserve = []string{"x"} },
		"repeated reserve": func(spec *FailoverSpec) { spec.Reserve = []string{"r", "r"} },
		"reserve first":    func(spec *FailoverSpec) { spec.Members = []string{"r", "a", "b", "s"} },
		"only reserves":    func(spec *FailoverSpec) { spec.Members, spec.Reserve = []string{"a", "r"}, []string{"a", "r"} },
		"loose target":     func(spec *FailoverSpec) { spec.Targets = []FailoverTarget{{URL: "https://probe.test/204"}} },
		"plain target": func(spec *FailoverSpec) {
			spec.Targets = []FailoverTarget{{URL: "http://probe.test/204", ExpectedStatus: 204}}
		},
		"no transfer": func(spec *FailoverSpec) { spec.Transfers = nil },
		"status not 204": func(spec *FailoverSpec) {
			spec.Targets = []FailoverTarget{{URL: "https://probe.test/", ExpectedStatus: 200}}
		},
		"status on loose":   func(spec *FailoverSpec) { spec.Reserve = nil; spec.Targets[0].ExpectedStatus = 0 },
		"plain transfer":    func(spec *FailoverSpec) { spec.Transfers = []FailoverTarget{{URL: "http://probe.test/big"}} },
		"expected transfer": func(spec *FailoverSpec) { spec.Transfers[0].ExpectedStatus = 204 },
	} {
		t.Run(name, func(t *testing.T) {
			spec := reserveSpec()
			change(&spec)
			err := startFailover(spec, reserveTimings())
			StopFailover()
			if want := name == "status on loose"; (err == nil) != want {
				t.Fatalf("start: %v", err)
			}
		})
	}
}

// missingSpec is the policy with servers whose names had no address at the start.
func missingSpec(missing ...string) FailoverSpec {
	spec := reserveSpec()
	spec.Missing = missing
	return spec
}

func (c *reserveCore) startMissing(timings failoverTimings, missing ...string) FailoverStatus {
	c.t.Helper()
	if err := startFailover(missingSpec(missing...), timings); err != nil {
		c.t.Fatal(err)
	}
	return waitFailover(c.t, "the first verdict", func(status FailoverStatus) bool { return !status.Pending })
}

func memberStates(status FailoverStatus) map[string]string {
	states := map[string]string{}
	for _, member := range status.Members {
		states[member.Tag] = member.State
	}
	return states
}

// A first server whose name had no address leaves the policy whole: the next ordinary server takes
// the traffic, the reserve is not asked, and the first one is told apart as missing.
func TestReserveStartsWithoutTheFirstServersAddress(t *testing.T) {
	c := newReserveCore(t, "a")
	status := c.startMissing(reserveTimings(), "a")
	if status.Active != "b" || status.Exhausted || memberStates(status)["a"] != "missing" {
		t.Fatalf("after the start: %+v", status)
	}
	if !status.Members[2].Reserve || !status.Members[3].Reserve {
		t.Fatalf("the policy is off: %+v", status.Members)
	}
	if !FailoverStartWorks() {
		t.Fatal("the start does not work on the next ordinary server")
	}
	if c.r.accepted.Load() != 0 || c.s.accepted.Load() != 0 {
		t.Fatalf("the reserve was asked: r %d, s %d", c.r.accepted.Load(), c.s.accepted.Load())
	}
	if answer := c.fetch("site.test", "/", 5*time.Second); answer != "b" {
		t.Fatalf("through the core: %q", answer)
	}
}

// With no ordinary server's name resolved, the reserve takes the traffic once it qualified; the
// core keeps asking for the missing names and, once the host restores one, goes back to it after
// the checks of the way back, without a restart and with the reserve's flows kept.
func TestReserveRunsWhileNoOrdinaryServerHasAnAddress(t *testing.T) {
	c := newReserveCore(t, "a", "b")
	timings := reserveTimings()
	status := c.startMissing(timings, "a", "b")
	if status.Active != "r" || status.Exhausted {
		t.Fatalf("after the start: %+v", status)
	}
	if !FailoverStartWorks() {
		t.Fatal("the start does not work on a qualified reserve")
	}
	asked := waitFailover(t, "a lookup of the missing names", func(status FailoverStatus) bool { return status.Resolve >= 2 })
	held := c.hold("site.test")
	if held.server != "r" {
		t.Fatalf("held through %q", held.server)
	}
	if err := c.restore("a"); err != nil {
		t.Fatal(err)
	}
	status = waitFailover(t, "the way back", func(status FailoverStatus) bool { return status.Active == "a" })
	if memberStates(status)["a"] == "missing" || memberStates(status)["b"] != "missing" || status.Switches != asked.Switches+1 {
		t.Fatalf("back on the first server: %+v", status)
	}
	if answer := c.fetch("site.test", "/", 5*time.Second); answer != "a" {
		t.Fatalf("after the way back: %q", answer)
	}
	if !held.echoes() {
		t.Fatal("the way back ended a flow of the reserve")
	}
}

// A restored server that does not answer leaves a healthy reserve alone.
func TestReserveKeepsAHealthyReserveForARestoredServerThatFails(t *testing.T) {
	c := newReserveCore(t, "a", "b")
	c.startMissing(reserveTimings(), "a", "b")
	c.quiet("a")
	if err := c.restore("a"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for c.a.accepted.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond)
	if status, _ := ReadFailover(); status.Active != "r" || status.Exhausted || memberStates(status)["a"] == "missing" {
		t.Fatalf("after the restored server failed: %+v", status)
	}
}

// The missing names are asked for again on the 30/60/180 s steps and at once on a network change.
func TestReserveAsksForTheMissingNamesOnANetworkChange(t *testing.T) {
	c := newReserveCore(t, "a")
	timings := reserveTimings()
	timings.returns = []time.Duration{time.Hour}
	status := c.startMissing(timings, "a")
	time.Sleep(100 * time.Millisecond)
	if now, _ := ReadFailover(); now.Resolve != status.Resolve {
		t.Fatalf("asked before its time: %+v", now)
	}
	internet.SocketPathChanged()
	waitFailover(t, "after the network change", func(now FailoverStatus) bool { return now.Resolve > status.Resolve })
	// Nothing is asked for once every name has an address.
	if err := c.restore("a"); err != nil {
		t.Fatal(err)
	}
	waitFailover(t, "after the restore", func(now FailoverStatus) bool { return memberStates(now)["a"] != "missing" })
	before, _ := ReadFailover()
	internet.SocketPathChanged()
	time.Sleep(200 * time.Millisecond)
	if now, _ := ReadFailover(); now.Resolve != before.Resolve {
		t.Fatalf("asked with nothing missing: %+v", now)
	}
}

// Only a missing server's outbound is restored, and only while the selector runs.
func TestReserveRestoreIsChecked(t *testing.T) {
	c := newReserveCore(t, "a")
	c.startMissing(reserveTimings(), "a")
	if err := c.restore("b"); err == nil {
		t.Fatal("a server that has its address was restored")
	}
	now, _ := ReadFailover()
	token := now.RestoreToken
	if err := RestoreFailover(token, []json.RawMessage{json.RawMessage(`{"tag":"x","protocol":"freedom"}`)}); err == nil {
		t.Fatal("an unknown outbound was restored")
	}
	if err := RestoreFailover(token, []json.RawMessage{json.RawMessage(`{"tag":"a","protocol":"nonsense"}`)}); err == nil {
		t.Fatal("an outbound that does not build was restored")
	}
	if status, _ := ReadFailover(); memberStates(status)["a"] != "missing" {
		t.Fatalf("a refused restore changed the server: %+v", status)
	}
	StopFailover()
	if err := c.restore("a"); err == nil {
		t.Fatal("a restore without a selector")
	}
}

// Missing servers belong to a whole policy: not without one, not every ordinary and reserve one,
// and only servers the policy names.
func TestReserveMissingSpecIsChecked(t *testing.T) {
	newReserveCore(t, "r", "s")
	for name, change := range map[string]func(*FailoverSpec){
		"no policy":    func(spec *FailoverSpec) { spec.Reserve = nil; spec.Missing = []string{"a"} },
		"all missing":  func(spec *FailoverSpec) { spec.Missing = []string{"a", "b", "r", "s"} },
		"unknown":      func(spec *FailoverSpec) { spec.Missing = []string{"x"} },
		"repeated":     func(spec *FailoverSpec) { spec.Missing = []string{"a", "a"} },
		"all reserves": func(spec *FailoverSpec) { spec.Missing = []string{"r", "s"} },
	} {
		t.Run(name, func(t *testing.T) {
			spec := reserveSpec()
			change(&spec)
			err := startFailover(spec, reserveTimings())
			StopFailover()
			if want := name == "all reserves"; (err == nil) != want {
				t.Fatalf("start: %v", err)
			}
		})
	}
}

// A start whose verdict does not come within the host's budget is no working start: the host
// reports a failed connection rather than a connected one.
func TestReservePendingStartDoesNotWork(t *testing.T) {
	c := newReserveCore(t)
	c.quiet("a")
	timings := reserveTimings()
	timings.probe = 3 * time.Second
	previous := failoverVerdictBudget
	failoverVerdictBudget = 200 * time.Millisecond
	t.Cleanup(func() { failoverVerdictBudget = previous })
	if err := startFailover(reserveSpec(), timings); err != nil {
		t.Fatal(err)
	}
	if FailoverStartWorks() {
		t.Fatal("a pending start works")
	}
}

// A desktop tunnel restores through a reload: the configuration it started with, with the missing
// server's outbound open. An outbound opened that is no missing server's needs a restart.
func TestReserveReloadRestoresAMissingServer(t *testing.T) {
	c := newReserveCore(t, "a", "s")
	// s is no server of this policy.
	spec := missingSpec("a")
	spec.Members, spec.Reserve = []string{"a", "b", "r"}, []string{"r"}
	if err := startFailover(spec, reserveTimings()); err != nil {
		t.Fatal(err)
	}
	waitFailover(t, "the first verdict", func(status FailoverStatus) bool { return !status.Pending })
	reopen := func(tag string) string { return c.reconfigured(func(map[string]any) {}, tag) }
	if err := ReloadRouting(reopen("s")); !errors.Is(err, ErrRestartNeeded) {
		t.Fatalf("an outbound that no missing server has was opened: %v", err)
	}
	now, _ := ReadFailover()
	if err := ReloadRoutingRestoring(reopen("a"), now.RestoreToken); err != nil {
		t.Fatal(err)
	}
	status := waitFailover(t, "after the reload", func(status FailoverStatus) bool { return memberStates(status)["a"] != "missing" })
	if status.Active != "b" {
		t.Fatalf("the reload moved the traffic: %+v", status)
	}
	// What runs now is what the next reload compares with.
	if err := ReloadRouting(reopen("a")); err != nil {
		t.Fatal(err)
	}
}

// Cancelling the context during a reserve policy's pending qualification returns false promptly
// instead of blocking for the full verdict budget.
func TestFailoverStartWorksContextCancelsPendingQualificationPromptly(t *testing.T) {
	c := newReserveCore(t)
	c.quiet("a", "b", "r", "s")
	timings := reserveTimings()
	timings.probe = 5 * time.Second
	if err := startFailover(reserveSpec(), timings); err != nil {
		t.Fatal(err)
	}
	defer StopFailover()
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(40*time.Millisecond, cancel)
	began := time.Now()
	if FailoverStartWorksContext(ctx) {
		t.Fatal("cancelled pending qualification reported success")
	}
	if took := time.Since(began); took > time.Second {
		t.Fatalf("cancelled pending qualification waited %v", took)
	}
}

// Returning from a reserve to a recovered ordinary server wakes failed DNS lookups and clears
// cached in-flight DNS queries, matching ordinary failover without reaping existing reserve flows.
func TestReserveReturnNotifiesFailedDNSLookup(t *testing.T) {
	c := newReserveCore(t)
	c.quiet("a", "b")
	timings := reserveTimings()
	timings.returns = []time.Duration{40 * time.Millisecond}
	timings.confirm = 40 * time.Millisecond
	timings.lookupWait, timings.lookupHold = time.Second, 10*time.Second
	status := c.start(timings)
	if status.Active != "r" {
		t.Fatalf("did not start on reserve: %+v", status)
	}
	queries := &lostQueries{ids: map[uint16]bool{}}
	names := appdns.NewClassicNameServer(xnet.UDPDestination(xnet.ParseAddress("192.0.2.53"), 53), queries, true, false, 0, nil)
	defer names.Close()
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), core.XrayKey(1), coreServer))
	defer cancel()
	lookup := func() { go names.QueryIP(ctx, "return.test", featuredns.IPOption{IPv4Enable: true}) }
	lookup()
	queries.wait(t, 1, "the lookup before returning from reserve")
	asked := time.Now()
	retried := make(chan bool, 1)
	go func() { retried <- proxydns.RetryFailedLookup(asked) }()
	// Let a enters return checks and bring traffic back from reserve r to ordinary server a.
	c.a.silent.Store(false)
	waitFailover(t, "return from reserve", func(s FailoverStatus) bool { return s.Active == "a" && s.Switches >= 1 })
	select {
	case ok := <-retried:
		if !ok {
			t.Fatal("a failed lookup started before returning from reserve was not retried")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RetryFailedLookup timed out waiting for return from reserve")
	}
	lookup()
	queries.wait(t, 2, "the lookup made again after returning from reserve")
}

// reconfigured is the configuration the core started with, with the outbounds of servers tags
// open and then change made to it.
func (c *reserveCore) reconfigured(change func(map[string]any), tags ...string) string {
	c.t.Helper()
	var config map[string]any
	if err := json.Unmarshal([]byte(c.raw), &config); err != nil {
		c.t.Fatal(err)
	}
	for i, item := range config["outbounds"].([]any) {
		if tag := item.(map[string]any)["tag"].(string); slices.Contains(tags, tag) {
			config["outbounds"].([]any)[i] = c.outbound(tag)
		}
	}
	change(config)
	raw, err := json.Marshal(config)
	if err != nil {
		c.t.Fatal(err)
	}
	return string(raw)
}
