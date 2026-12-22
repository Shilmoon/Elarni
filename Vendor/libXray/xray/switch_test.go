package xray

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	featuredns "github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/pipe"
)

func runningFakeDNS(t *testing.T) featuredns.FakeDNSEngineRev0 {
	t.Helper()
	engine, ok := runningCore().(*core.Instance).GetFeature((*featuredns.FakeDNSEngine)(nil)).(featuredns.FakeDNSEngineRev0)
	if !ok {
		t.Fatal("the running core has no FakeDNS")
	}
	return engine
}

// A switch the running core cannot take changes nothing: the apps go on through the running core.
func TestSwitchRefusesWhatItCannotTake(t *testing.T) {
	const config = `{"routing":{"rules":[]},"outbounds":[{"tag":"direct","protocol":"freedom"}]}`
	t.Cleanup(func() { _ = StopXray() })
	notStarted := func() { t.Error("started was called for a refused switch") }
	if err := SwitchXrayFromJSON(config, notStarted); !errors.Is(err, ErrRestartNeeded) {
		t.Fatal("a switch without a running core: ", err)
	}
	if err := RunXrayFromJSON(config); err != nil {
		t.Fatal(err)
	}
	running := runningCore()
	for name, next := range map[string]string{
		"another per-app gate": `{"routing":{"rules":[{"ruleTag":"elarni-per-app-other","outboundTag":"direct","network":"tcp,udp"}]},` +
			`"outbounds":[{"tag":"direct","protocol":"freedom"}]}`,
		"a configuration that does not load": `{"outbounds":[{"protocol":"nonesuch"}]}`,
	} {
		if err := SwitchXrayFromJSON(next, notStarted); !errors.Is(err, ErrRestartNeeded) {
			t.Fatal(name, ": ", err)
		}
		if runningCore() != running || !GetXrayState() {
			t.Fatal(name, ": the running core was stopped")
		}
	}
}

// The apps keep the FakeDNS addresses the old core gave them: a pool of the new core with the range and size of
// one of the old core takes over its table, which both then share; a pool of another size starts empty. started
// runs once the new core runs, without the core's lock, which the selector it starts takes.
func TestSwitchKeepsTheFakeDNSAddresses(t *testing.T) {
	config := func(size int) string {
		return fmt.Sprintf(`{"fakedns":[{"ipPool":"198.18.0.0/16","poolSize":1000},{"ipPool":"198.19.0.0/16","poolSize":%d},`+
			`{"ipPool":"fc00::/64","poolSize":1000}],"outbounds":[{"tag":"direct","protocol":"freedom"}]}`, size)
	}
	t.Cleanup(func() { _ = StopXray() })
	if err := RunXrayFromJSON(config(1000)); err != nil {
		t.Fatal(err)
	}
	old := runningFakeDNS(t)
	given := old.GetFakeIPForDomain("kept.test")
	if len(given) != 3 {
		t.Fatal("the old core gave ", given)
	}
	started := 0
	if err := SwitchXrayFromJSON(config(1000), func() {
		started++
		if !coreServerMu.TryLock() {
			t.Error("started runs with the core's lock held")
			return
		}
		coreServerMu.Unlock()
	}); err != nil || started != 1 {
		t.Fatal("switch: ", err, ", started ", started, " times")
	}
	next := runningFakeDNS(t)
	for _, address := range given {
		if name := next.GetDomainFromFakeDNS(address); name != "kept.test" {
			t.Errorf("the new core takes %v for %q", address, name)
		}
	}
	if again := next.GetFakeIPForDomain("kept.test"); !slices.EqualFunc(again, given, func(a, b xnet.Address) bool { return a.String() == b.String() }) {
		t.Errorf("the new core gives %v for the name the old one gave %v", again, given)
	}
	if fresh := next.GetFakeIPForDomain("fresh.test"); old.GetDomainFromFakeDNS(fresh[0]) != "fresh.test" {
		t.Error("the two cores do not share their table")
	}

	if err := SwitchXrayFromJSON(config(2000), nil); err != nil {
		t.Fatal(err)
	}
	resized := runningFakeDNS(t)
	if resized.GetDomainFromFakeDNS(given[0]) != "kept.test" || resized.GetDomainFromFakeDNS(given[1]) != "" {
		t.Error("a pool of another size took over a table, or one of the same size did not")
	}
}

// The new core knows the names of the QUIC connections the old one routed: their next packets have a short header
// and no name, and a rule for the name still takes them.
func TestSwitchKeepsTheQUICNames(t *testing.T) {
	const config = `{"routing":{"rules":[{"ruleTag":"by-name","domain":["full:video.test"],"protocol":["quic"],"outboundTag":"proxy"}]},` +
		`"outbounds":[{"tag":"direct","protocol":"blackhole"},{"tag":"proxy","protocol":"blackhole"}]}`
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_, _ = quic.DialAddr(ctx, server.LocalAddr().String(), &tls.Config{ServerName: "video.test", NextProtos: []string{"h3"}, CurvePreferences: []tls.CurveID{tls.X25519}}, nil)
	}()
	initial := make([]byte, 2048)
	_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _, err := server.ReadFrom(initial)
	if err != nil {
		t.Fatal(err)
	}
	// routed sends payload as the first packet of a UDP flow of one pair of sockets, and tells the outbound it went to
	routed := func(payload []byte) string {
		d := runningCore().(*core.Instance).GetFeature(routing.DispatcherType()).(*dispatcher.DefaultDispatcher)
		_, before, _ := d.RecentConnections(0)
		flow := context.WithValue(ctx, core.XrayKey(1), runningCore())
		flow = session.ContextWithInbound(flow, &session.Inbound{Tag: "tun", Source: xnet.UDPDestination(xnet.ParseAddress("172.19.0.1"), 50000)})
		flow = session.ContextWithOutbounds(flow, []*session.Outbound{{}})
		flow = session.ContextWithContent(flow, &session.Content{SniffingRequest: session.SniffingRequest{
			Enabled: true, RouteOnly: true, OverrideDestinationForProtocol: []string{"quic"},
		}})
		reader, writer := pipe.New(pipe.WithoutSizeLimit())
		if err := writer.WriteMultiBuffer(buf.MergeBytes(nil, payload)); err != nil {
			t.Fatal(err)
		}
		_, downlink := pipe.New(pipe.WithoutSizeLimit())
		// a blackhole keeps a UDP flow for a while, so the decision is read while the flow lasts
		go d.DispatchLink(flow, xnet.UDPDestination(xnet.ParseAddress("203.0.113.10"), 443), &transport.Link{Reader: reader, Writer: downlink})
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			if _, _, entries := d.RecentConnections(before); len(entries) > 0 {
				return entries[0].Outbound
			}
		}
		t.Fatal("the core routed nothing")
		return ""
	}
	t.Cleanup(func() { _ = StopXray() })
	if err := RunXrayFromJSON(config); err != nil {
		t.Fatal(err)
	}
	if got := routed(initial[:n]); got != "proxy" {
		t.Fatal("the Initial went to ", got)
	}
	if err := SwitchXrayFromJSON(config, nil); err != nil {
		t.Fatal(err)
	}
	if got := routed(append([]byte{0x40}, make([]byte, 23)...)); got != "proxy" {
		t.Fatal("a short header went to ", got, " after the switch")
	}
}

// A switch whose new core does not start ends the tunnel as StopXray does: no core runs, the core that did not
// start does not answer the system dialer's lookups, and the next start works.
func TestAFailedSwitchLeavesNoCore(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	const hosts = `"dns":{"hosts":{"forget.test":"192.0.2.7"}},"outbounds":[{"tag":"direct","protocol":"freedom"}]`
	config := `{` + hosts + `}`
	t.Cleanup(func() { _ = StopXray() })
	if err := RunXrayFromJSON(config); err != nil {
		t.Fatal(err)
	}
	failing := fmt.Sprintf(`{"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"socks"}],%s}`, taken.Addr().(*net.TCPAddr).Port, hosts)
	err = SwitchXrayFromJSON(failing, func() { t.Error("started was called for a core that did not start") })
	if err == nil || errors.Is(err, ErrRestartNeeded) {
		t.Fatal("a switch to a core that cannot listen: ", err)
	}
	if runningCore() != (*core.Instance)(nil) || GetXrayState() {
		t.Fatal("a core runs after a failed switch")
	}
	if ips, err := internet.LookupForIPContext(context.Background(), "forget.test", internet.DomainStrategy_USE_IP, nil); err == nil {
		t.Fatal("the core that did not start still resolves for the system dialer: ", ips)
	}
	if err := RunXrayFromJSON(config); err != nil {
		t.Fatal("no start after the failed switch: ", err)
	}
}
