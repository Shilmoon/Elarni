package xray

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"testing"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	featuredns "github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/transport/internet"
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
