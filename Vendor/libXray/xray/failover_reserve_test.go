package xray

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"slices"
	"testing"
	"time"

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
// provider's reserve servers r and s, each answering the probe's HTTPS 204 page.
type reserveCore struct {
	*failoverCore
	r, s    *failoverServer
	servers map[string]*failoverServer
}

func newReserveCore(t *testing.T) *reserveCore {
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
		return map[string]any{"tag": tag, "protocol": "freedom", "settings": map[string]any{"redirect": server.address}}
	}
	raw, err := json.Marshal(map[string]any{
		"log":    map[string]any{"loglevel": "none"},
		"policy": map[string]any{"levels": map[string]any{"0": map[string]any{"downlinkOnly": 0}}},
		"inbounds": []any{map[string]any{"tag": "in", "listen": "127.0.0.1", "port": c.port, "protocol": "socks",
			"settings": map[string]any{"auth": "noauth"}}},
		"outbounds": []any{outbound("a", c.a), outbound("b", c.b), outbound("r", c.r), outbound("s", c.s), outbound("direct", c.side)},
		"routing": map[string]any{"domainStrategy": "AsIs",
			"rules":     []any{map[string]any{"type": "field", "network": "tcp,udp", "balancerTag": "elarni-failover"}},
			"balancers": []any{map[string]any{"tag": "elarni-failover", "selector": []string{"elarni-exact:a"}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := RunXrayFromJSON(string(raw)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = StopXray() })
	return c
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
