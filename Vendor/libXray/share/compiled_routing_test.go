package share

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	dnsapp "github.com/xtls/xray-core/app/dns"
	appRouter "github.com/xtls/xray-core/app/router"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/platform/filesystem"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/routing"
	routingsession "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/infra/conf"
	"golang.org/x/net/dns/dnsmessage"
)

// Configs written by native/elarni-domain/src/router_fixtures.rs. Their dns.hosts
// answer every lookup the router makes, so these tests never leave this host.
// Embedded because check-android runs the test binary on a device, away from testdata/.
//
//go:embed testdata/compiled_routing.json
var compiledRoutingJSON []byte

func compiledRoutingFixture(t *testing.T, name string) map[string]any {
	t.Helper()
	var fixtures map[string]map[string]any
	if err := json.Unmarshal(compiledRoutingJSON, &fixtures); err != nil {
		t.Fatal(err)
	}
	config := fixtures[name]
	if config == nil {
		t.Fatalf("missing fixture %s", name)
	}
	// Routes are picked and dispatched without opening the app listeners.
	config["inbounds"] = []any{}
	return config
}

func pickCompiledRoute(t *testing.T, router routing.Router, inbound string, target xnet.Address) string {
	t.Helper()
	route, err := router.PickRoute(&routingsession.Context{
		Inbound:  &session.Inbound{Tag: inbound},
		Outbound: &session.Outbound{Target: xnet.TCPDestination(target, 443)},
		Content:  &session.Content{},
	})
	if err != nil {
		t.Fatalf("%s %s: %v", inbound, target, err)
	}
	return route.GetOutboundTag()
}

func TestCompiledRoutingMatchesIPRulesForHostnames(t *testing.T) {
	instance, stop := startTrafficCore(t, compiledRoutingFixture(t, "outbound"))
	defer stop()
	router := instance.GetFeature(routing.RouterType()).(routing.Router)
	for _, fixture := range []struct {
		target xnet.Address
		want   string
	}{
		{xnet.DomainAddress("blocked.test"), "elarni-block"},
		{xnet.ParseAddress("198.51.100.20"), "elarni-direct"},
		{xnet.DomainAddress("direct-range.test"), "elarni-direct"},
		// "Resolve if no rule matches": the name's own rule decides, though an IP rule ahead of it
		// holds the address it resolves to.
		{xnet.DomainAddress("named-in-range.test"), "elarni-proxy"},
		{xnet.DomainAddress("outside.test"), "elarni-proxy"},
		{xnet.ParseAddress("203.0.113.10"), "elarni-proxy"},
	} {
		if got := pickCompiledRoute(t, router, "elarni-socks", fixture.target); got != fixture.want {
			t.Errorf("%s: got %s, want %s", fixture.target, got, fixture.want)
		}
	}
}

// Xray's JSON reader skips keys it does not know, so a config that loads proves nothing
// about the compiler's DNS keys; the built DNS app must carry them.
func TestCompiledDNSKeysReachTheDNSApp(t *testing.T) {
	raw, err := json.Marshal(compiledRoutingFixture(t, "outbound")["dns"])
	if err != nil {
		t.Fatal(err)
	}
	var config conf.DNSConfig
	if err := json.Unmarshal(raw, &config); err != nil {
		t.Fatal(err)
	}
	built, err := config.Build()
	if err != nil {
		t.Fatal(err)
	}
	if !built.ServeStale || built.ServeExpiredTTL != 3600 || built.QueryStrategy != dnsapp.QueryStrategy_USE_IP4 {
		t.Errorf("serveStale %v, serveExpiredTTL %d, queryStrategy %v", built.ServeStale, built.ServeExpiredTTL, built.QueryStrategy)
	}
	// Only the remote resolver gives up early.
	if len(built.NameServer) != 2 || built.NameServer[0].TimeoutMs != 2000 || built.NameServer[1].TimeoutMs != 0 {
		t.Errorf("name servers %v", built.NameServer)
	}
}

// FakeDNS answers every name except those whose address is the point: Windows compares the answer
// for dns.msftncsi.com and reports "No internet", and a LAN name with a fake address goes to the server.
func TestCompiledFakeDNSLeavesListedNamesToTheResolver(t *testing.T) {
	resolver, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()
	go func() {
		packet := make([]byte, 2048)
		for {
			n, peer, err := resolver.ReadFrom(packet)
			if err != nil {
				return
			}
			var query dnsmessage.Message
			if query.Unpack(packet[:n]) != nil || len(query.Questions) != 1 {
				continue
			}
			question := query.Questions[0]
			reply := dnsmessage.Message{Header: dnsmessage.Header{ID: query.ID, Response: true, RecursionAvailable: true}, Questions: query.Questions}
			if question.Name.String() == "dns.msftncsi.com." && question.Type == dnsmessage.TypeA {
				reply.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: question.Name, Type: question.Type, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: [4]byte{131, 107, 255, 255}},
				}}
			} else {
				reply.RCode = dnsmessage.RCodeNameError
			}
			if out, err := reply.Pack(); err == nil {
				resolver.WriteTo(out, peer)
			}
		}
	}()
	port := resolver.LocalAddr().(*net.UDPAddr).Port

	config := compiledRoutingFixture(t, "fake-dns")
	// The copy of the resolver that serves the listed names is the test's; the plain one stays
	// unreachable, so an answer can only come from FakeDNS or from the listed-names server.
	servers := config["dns"].(map[string]any)["servers"].([]any)
	listed := servers[len(servers)-1].(map[string]any)
	if listed["finalQuery"] != true || listed["address"] != servers[1] {
		t.Fatalf("the last server is not the resolver's copy for listed names: %v", listed)
	}
	listed["address"], listed["port"] = "127.0.0.1", port
	routing := config["routing"].(map[string]any)
	routing["rules"] = append([]any{map[string]any{"type": "field", "ip": []any{"127.0.0.1"}, "port": port, "outboundTag": "elarni-direct"}}, routing["rules"].([]any)...)

	instance, stop := startTrafficCore(t, config)
	defer stop()
	client := instance.GetFeature(dns.ClientType()).(dns.Client)
	option := dns.IPOption{IPv4Enable: true, FakeEnable: true}
	_, pool, _ := net.ParseCIDR("198.18.0.0/15")

	if ips, _, err := client.LookupIP("site.test", option); err != nil || len(ips) != 1 || !pool.Contains(ips[0]) {
		t.Errorf("site.test: %v, %v; want a FakeDNS address", ips, err)
	}
	if ips, _, err := client.LookupIP("dns.msftncsi.com", option); err != nil || len(ips) != 1 || !ips[0].Equal(net.IPv4(131, 107, 255, 255)) {
		t.Errorf("dns.msftncsi.com: %v, %v; want the resolver's 131.107.255.255", ips, err)
	}
	// A name the resolver does not know is not found; FakeDNS must not answer for it.
	for _, name := range []string{"printer.lan", "nas", "router.home.arpa"} {
		if ips, _, err := client.LookupIP(name, option); err == nil {
			t.Errorf("%s: %v, want no answer", name, ips)
		}
	}
}

func TestCompiledProviderReentryMatchesIPRulesForHostnames(t *testing.T) {
	instance, stop := startTrafficCore(t, compiledRoutingFixture(t, "profile"))
	defer stop()
	router := instance.GetFeature(routing.RouterType()).(routing.Router)
	for _, fixture := range []struct {
		inbound string
		target  xnet.Address
		want    string
	}{
		{"elarni-socks", xnet.DomainAddress("blocked.test"), "elarni-block"},
		{"elarni-socks", xnet.DomainAddress("loopback-range.test"), "elarni-proxy"},
		{"elarni-provider", xnet.DomainAddress("loopback-range.test"), "direct"},
		{"elarni-provider", xnet.DomainAddress("named-loopback.test"), "proxy"},
		{"elarni-provider", xnet.ParseAddress("192.0.2.10"), "proxy"},
	} {
		if got := pickCompiledRoute(t, router, fixture.inbound, fixture.target); got != fixture.want {
			t.Errorf("%s %s: got %s, want %s", fixture.inbound, fixture.target, got, fixture.want)
		}
	}
	// App proxy traffic passes the real loopback into the provider policy, whose
	// IP rule sends the hostname direct to the echo listener; the provider's
	// fallback node refuses connections.
	for _, network := range []string{"tcp", "udp"} {
		trafficRoundTripFromInbound(t, instance, network, "127.0.0.1", "elarni-socks", "loopback-range.test")
	}
}

// Xray refuses two routing rules with one tag, so per-app routing with several targets, each
// with a rule of its own, must still start; so must a provider's rule that came with one of their names.
func TestCompiledPerAppRoutingWithSeveralTargetsStarts(t *testing.T) {
	config := compiledRoutingFixture(t, "per-app")
	listed := 0
	for _, rule := range config["routing"].(map[string]any)["rules"].([]any) {
		if tag, _ := rule.(map[string]any)["ruleTag"].(string); strings.HasPrefix(tag, "elarni-per-app-listed") {
			listed++
		}
	}
	// /opt/listed, /opt/blocked, /opt/direct, the unidentified owner "-1" (the target of
	// /opt/listed again, after the other two), and the children rule.
	if listed != 5 {
		t.Fatalf("%d per-app rules, want 5: three targets in four rules and a children rule", listed)
	}
	_, stop := startTrafficCore(t, config)
	stop()
}

// Android names no owner for a socket of an app it keeps out of the VPN, which can still bind to the
// tunnel's interface: such a flow must reach nothing by the compiled rules, while every flow whose
// owner is known, and the resolver's own connections to a Private DNS provider, go their way.
func TestCompiledAndroidPerAppRulesBlockFlowsWithoutAnOwner(t *testing.T) {
	const listed, other, unknown = 10123, 10200, -1
	owned := func(uid int, destination xnet.Destination) *session.Inbound {
		return &session.Inbound{Tag: "elarni-tun", Source: xnet.Destination{Network: destination.Network, Address: xnet.ParseAddress("198.51.100.253"), Port: 40000},
			Owner: xnet.NewSocketOwner(func() (int, string, string, error) { return uid, strconv.Itoa(uid), "", nil })}
	}
	peer, resolver := xnet.ParseAddress("203.0.113.10"), xnet.ParseAddress("198.51.100.254")
	for name, wants := range map[string][]struct {
		uid         int
		destination xnet.Destination
		want        string
	}{
		"android-bypass": {
			{unknown, xnet.TCPDestination(peer, 443), "elarni-block"},
			{unknown, xnet.UDPDestination(peer, 3478), "elarni-block"},
			{unknown, xnet.UDPDestination(resolver, 53), "elarni-block"},
			{unknown, xnet.TCPDestination(peer, 853), "elarni-block"},
			{other, xnet.UDPDestination(resolver, 53), "elarni-apps-0"},
			{other, xnet.TCPDestination(peer, 443), "elarni-apps-0"},
			{other, xnet.TCPDestination(peer, 853), "elarni-apps-0"},
			{listed, xnet.TCPDestination(peer, 443), "elarni-direct"},
		},
		"android-only-listed": {
			{unknown, xnet.TCPDestination(peer, 443), "elarni-block"},
			{unknown, xnet.UDPDestination(peer, 3478), "elarni-block"},
			{unknown, xnet.UDPDestination(peer, 853), "elarni-block"},
			{unknown, xnet.UDPDestination(resolver, 53), "elarni-private-dns-name-0"},
			{unknown, xnet.TCPDestination(resolver, 53), "elarni-private-dns-name-0"},
			{unknown, xnet.TCPDestination(peer, 853), "elarni-private-dns-0"},
			{listed, xnet.UDPDestination(resolver, 53), "elarni-apps-0"},
			{listed, xnet.TCPDestination(peer, 443), "elarni-apps-0"},
			{listed, xnet.TCPDestination(peer, 853), "elarni-apps-0"},
			{other, xnet.TCPDestination(peer, 443), "elarni-direct"},
		},
	} {
		instance, stop := startTrafficCore(t, compiledRoutingFixture(t, name))
		router := instance.GetFeature(routing.RouterType()).(routing.Router)
		for _, c := range wants {
			route, err := router.PickRoute(&routingsession.Context{Inbound: owned(c.uid, c.destination),
				Outbound: &session.Outbound{Target: c.destination}, Content: &session.Content{}})
			if err != nil {
				t.Fatalf("%s: %d to %s: %v", name, c.uid, c.destination, err)
			}
			if got := route.GetOutboundTag(); got != c.want {
				t.Errorf("%s: %d to %s went to %s, want %s", name, c.uid, c.destination, got, c.want)
			}
		}
		stop()
	}

	// The connection to the provider goes to its name by the tunnel's own rules, whatever address
	// the socket asked for: here a rule takes that name, and the server refuses everything else.
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		if conn, err := echo.Accept(); err == nil {
			io.Copy(conn, conn)
			conn.Close()
		}
	}()
	config := compiledRoutingFixture(t, "android-only-listed")
	config["outbounds"] = append(config["outbounds"].([]any), map[string]any{"tag": "provider", "protocol": "freedom",
		"settings": map[string]any{"redirect": echo.Addr().String()}})
	rules := config["routing"].(map[string]any)
	rules["rules"] = append([]any{map[string]any{"type": "field", "inboundTag": []any{"elarni-apps-0"},
		"domain": []any{"full:dot.example"}, "port": 853, "outboundTag": "provider"}}, rules["rules"].([]any)...)
	// The provider's name has a resolver of its own, which answers the first question of any message.
	names, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer names.Close()
	go func() {
		packet := make([]byte, 2048)
		for {
			n, peer, err := names.ReadFrom(packet)
			if err != nil {
				return
			}
			var message dnsmessage.Message
			if message.Unpack(packet[:n]) != nil {
				continue
			}
			message.Response, message.Additionals = true, nil
			message.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: message.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 60},
				Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 77}}}}
			if reply, err := message.Pack(); err == nil {
				names.WriteTo(reply, peer)
			}
		}
	}()
	port := names.LocalAddr().(*net.UDPAddr).Port
	servers := config["dns"].(map[string]any)
	servers["servers"] = append(servers["servers"].([]any), map[string]any{"address": "127.0.0.1", "port": port, "domains": []any{"full:dot.example"}})
	rules["rules"] = append([]any{map[string]any{"type": "field", "ip": []any{"127.0.0.1"}, "port": port, "outboundTag": "elarni-direct"}}, rules["rules"].([]any)...)
	instance, stop := startTrafficCore(t, config)
	defer stop()

	// Of the tunnel's DNS such a socket learns the provider's address, while a listed app asks for any.
	// A name after a space is a second question, which must not reach a resolver behind the first.
	for _, c := range []struct {
		uid    int
		name   string
		qType  dnsmessage.Type
		rCode  dnsmessage.RCode
		answer string
	}{
		{unknown, "dot.example.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, "192.0.2.77"},
		{unknown, "dot.example. direct-range.test.", dnsmessage.TypeA, dnsmessage.RCodeFormatError, ""},
		{unknown, "direct-range.test.", dnsmessage.TypeA, dnsmessage.RCodeRefused, ""},
		{unknown, "sub.dot.example.", dnsmessage.TypeA, dnsmessage.RCodeRefused, ""},
		{unknown, "dot.example.", dnsmessage.TypeTXT, dnsmessage.RCodeRefused, ""},
		{listed, "direct-range.test.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, "198.51.100.7"},
	} {
		target := xnet.UDPDestination(resolver, 53)
		conn, err := core.Dial(session.ContextWithInbound(context.Background(), owned(c.uid, target)), instance, target)
		if err != nil {
			t.Fatal(err)
		}
		query := dnsmessage.Message{Header: dnsmessage.Header{ID: 7, RecursionDesired: true}}
		for _, name := range strings.Fields(c.name) {
			query.Questions = append(query.Questions, dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: c.qType, Class: dnsmessage.ClassINET})
		}
		packet, err := query.Pack()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write(packet); err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		buffer := make([]byte, 2048)
		n, err := conn.Read(buffer)
		conn.Close()
		var reply dnsmessage.Message
		if err != nil || reply.Unpack(buffer[:n]) != nil {
			t.Fatalf("%d got no reply for %s: %v", c.uid, c.name, err)
		}
		answer := ""
		for _, resource := range reply.Answers {
			if a, ok := resource.Body.(*dnsmessage.AResource); ok {
				answer = net.IP(a.A[:]).String()
			}
		}
		if reply.RCode != c.rCode || answer != c.answer {
			t.Errorf("%d got %v %q for %s %v, want %v %q", c.uid, reply.RCode, answer, c.name, c.qType, c.rCode, c.answer)
		}
	}
	target := xnet.TCPDestination(peer, 853)
	conn, err := core.Dial(session.ContextWithInbound(context.Background(), owned(unknown, target)), instance, target)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	payload := []byte("client hello")
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	received := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, received); err != nil || !bytes.Equal(received, payload) {
		t.Fatalf("the provider got nothing: %q %v", received, err)
	}
}

// Per-app routing sends a listed app's TUN traffic through a loopback back into
// the profile's rules (compiler.rs apply_per_app_routing). A provider rule that
// matches the sniffed protocol must still match on that second pass.
func TestPerAppReentryKeepsSniffedProtocol(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			conn, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(conn, conn); conn.Close() }()
		}
	}()
	port := trafficPort(t)
	var config map[string]any
	if err := json.Unmarshal([]byte(fmt.Sprintf(`{
		"inbounds": [{"tag": "elarni-tun", "listen": "127.0.0.1", "port": %d, "protocol": "dokodemo-door",
			"settings": {"address": "127.0.0.1", "port": %d, "network": "tcp"},
			"sniffing": {"enabled": true, "destOverride": ["http", "tls", "quic"], "routeOnly": true}}],
		"outbounds": [{"tag": "direct", "protocol": "freedom"}, {"tag": "block", "protocol": "blackhole"},
			{"tag": "elarni-apps-0", "protocol": "loopback", "settings": {"inboundTag": "elarni-apps-0"}}],
		"routing": {"rules": [
			{"type": "field", "inboundTag": ["elarni-tun"], "network": "tcp,udp", "outboundTag": "elarni-apps-0"},
			{"type": "field", "inboundTag": ["elarni-apps-0"], "protocol": ["http"], "outboundTag": "block"},
			{"type": "field", "inboundTag": ["elarni-apps-0"], "network": "tcp,udp", "outboundTag": "direct"}]}
	}`, port, echo.Addr().(*net.TCPAddr).Port)), &config); err != nil {
		t.Fatal(err)
	}
	_, stop := startTrafficCore(t, config)
	defer stop()
	// Traffic that no rule blocks still re-enters and reaches the echo server.
	control, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	payload := []byte("ping\n")
	control.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := control.Write(payload); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(control, make([]byte, len(payload))); err != nil {
		t.Fatalf("re-entered traffic did not reach the echo server: %v", err)
	}
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	request := []byte("GET / HTTP/1.1\r\nHost: app.test\r\n\r\n")
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(request); err != nil {
		t.Fatal(err)
	}
	if n, err := io.ReadFull(conn, make([]byte, len(request))); err == nil {
		t.Fatalf("the http rule did not block re-entered traffic; %d bytes echoed", n)
	}
}

// In proxy mode with automatic IP preference the direct outbound dials names
// AsIs. The fixture's pinned name exists only in its DnsHosts, and the proxy
// fallback refuses connections, so only a direct dial to the pin echoes.
func TestCompiledDirectRouteDialsDnsHostsPin(t *testing.T) {
	instance, stop := startTrafficCore(t, compiledRoutingFixture(t, "automatic-ip"))
	defer stop()
	for _, network := range []string{"tcp", "udp"} {
		trafficRoundTripFromInbound(t, instance, network, "127.0.0.1", "elarni-socks", "pinned-direct.test")
	}
}

// The TUN's own subnets (Android Platform.kt, desktop TunGateway4/6, the Mac and iPhone
// TunnelSettingsFactory.swift) hold only its DNS resolver and addresses. A Private DNS
// probe to it on 853 or a subnet broadcast there must end at once instead of leaving by
// a profile rule for 198.51.100.0/24, the fixtures' direct range, while DNS on 53 and
// the rest of that range keep their routes.
func TestCompiledTunBlocksItsOwnSubnets(t *testing.T) {
	var fixtures map[string]json.RawMessage
	if err := json.Unmarshal(compiledRoutingJSON, &fixtures); err != nil {
		t.Fatal(err)
	}
	desktop, err := WindowsTunnelConfig(fixtures["tun"], "Elarni", nil)
	if err != nil {
		t.Fatal(err)
	}
	var desktopConfig map[string]any
	if err := json.Unmarshal(desktop, &desktopConfig); err != nil {
		t.Fatal(err)
	}
	desktopConfig["inbounds"] = []any{}
	tcp := func(address string, port uint32) xnet.Destination {
		return xnet.TCPDestination(xnet.ParseAddress(address), xnet.Port(port))
	}
	udp := func(address string, port uint32) xnet.Destination {
		return xnet.UDPDestination(xnet.ParseAddress(address), xnet.Port(port))
	}
	for _, fixture := range []struct {
		name          string
		config        map[string]any
		dns           xnet.Destination
		dnsOutbound   string
		rangeOutbound string
		otherOutbound string
	}{
		{"tun", compiledRoutingFixture(t, "tun"), udp("198.51.100.254", 53), "elarni-dns", "elarni-direct", "elarni-proxy"},
		{"tun-per-app", compiledRoutingFixture(t, "tun-per-app"), udp("198.51.100.254", 53), "elarni-apps-0", "elarni-direct", "elarni-direct"},
		{"tun-profile", compiledRoutingFixture(t, "tun-profile"), udp("198.51.100.254", 53), "elarni-dns", "direct", "proxy"},
		{"desktop", desktopConfig, udp(TunDNS4, 53), "elarni-windows-dns", "elarni-direct", "elarni-proxy"},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			instance, stop := startTrafficCore(t, fixture.config)
			defer stop()
			router := instance.GetFeature(routing.RouterType()).(routing.Router)
			for _, route := range []struct {
				inbound string
				target  xnet.Destination
				want    string
			}{
				{"elarni-tun", tcp("198.51.100.254", 853), "elarni-block"},
				{"elarni-tun", tcp(TunDNS4, 853), "elarni-block"},
				{"elarni-tun", udp("198.51.100.255", 137), "elarni-block"},
				{"elarni-tun", udp("198.51.100.255", 57621), "elarni-block"},
				{"elarni-tun", tcp("fdfe:dcba:9876::2", 853), "elarni-block"},
				{"elarni-tun", tcp(TunDNS6, 853), "elarni-block"},
				{"elarni-tun", tcp("192.0.2.1", 853), "elarni-block"},
				{"elarni-tun", udp("192.0.2.3", 137), "elarni-block"},
				{"elarni-tun", tcp("2001:db8::1", 853), "elarni-block"},
				{"elarni-tun", fixture.dns, fixture.dnsOutbound},
				{"elarni-tun", tcp("198.51.100.20", 443), fixture.rangeOutbound},
				{"elarni-tun", tcp("fdfe:dcba:9876::10", 443), fixture.otherOutbound},
			} {
				picked, err := router.PickRoute(&routingsession.Context{
					Inbound:  &session.Inbound{Tag: route.inbound},
					Outbound: &session.Outbound{Target: route.target},
					Content:  &session.Content{},
				})
				if err != nil {
					t.Fatalf("%s: %v", route.target, err)
				}
				if got := picked.GetOutboundTag(); got != route.want {
					t.Errorf("%s: got %s, want %s", route.target, got, route.want)
				}
			}
		})
	}
}

// N2-36: on the iPhone, and on the Mac by default, tun2proxy carries the tunnel's packets into
// the SOCKS inbound, so a Private DNS probe to the tunnel's own 192.0.2.1 or a broadcast to
// 192.0.2.3 arrives there and must end at once too, while DNS on 53 and the addresses next to
// the subnet keep their routes. With the TUN backend the SOCKS inbound serves local apps only.
func TestCompiledNativeBackendBlocksTheAppleTunnelSubnets(t *testing.T) {
	tcp := func(address string, port uint32) xnet.Destination {
		return xnet.TCPDestination(xnet.ParseAddress(address), xnet.Port(port))
	}
	udp := func(address string, port uint32) xnet.Destination {
		return xnet.UDPDestination(xnet.ParseAddress(address), xnet.Port(port))
	}
	for _, fixture := range []struct {
		name   string
		blocks bool
	}{{"outbound", true}, {"profile", true}, {"automatic-ip", true}, {"tun", false}} {
		t.Run(fixture.name, func(t *testing.T) {
			instance, stop := startTrafficCore(t, compiledRoutingFixture(t, fixture.name))
			defer stop()
			router := instance.GetFeature(routing.RouterType()).(routing.Router)
			pick := func(target xnet.Destination) string {
				picked, err := router.PickRoute(&routingsession.Context{
					Inbound:  &session.Inbound{Tag: "elarni-socks"},
					Outbound: &session.Outbound{Target: target},
					Content:  &session.Content{},
				})
				if err != nil {
					t.Fatalf("%s: %v", target, err)
				}
				return picked.GetOutboundTag()
			}
			for _, target := range []xnet.Destination{
				tcp("192.0.2.1", 853), udp("192.0.2.3", 137), tcp("192.0.2.2", 443),
				tcp("2001:db8::1", 853), udp("2001:db8::3", 5353),
			} {
				if got := pick(target); (got == "elarni-block") != fixture.blocks {
					t.Errorf("%s: got %s, blocked %t", target, got, fixture.blocks)
				}
			}
			for _, target := range []xnet.Destination{udp("192.0.2.1", 53), tcp("2001:db8::1", 53)} {
				if got := pick(target); got != "elarni-dns" {
					t.Errorf("%s: got %s, want elarni-dns", target, got)
				}
			}
			for _, target := range []xnet.Destination{tcp("192.0.2.4", 443), tcp("2001:db8::4", 443)} {
				if got := pick(target); got == "elarni-block" {
					t.Errorf("%s, outside the tunnel's subnets, is blocked", target)
				}
			}
		})
	}
}

// A blocked connection to the TUN's resolver on 853 closes at once, so Android's Private
// DNS check falls back to plain DNS instead of waiting out its 16 s timeout.
func TestCompiledTunClosesPrivateDNSProbeAtOnce(t *testing.T) {
	config := compiledRoutingFixture(t, "tun")
	port := trafficPort(t)
	config["inbounds"] = []any{map[string]any{"tag": "elarni-tun", "listen": "127.0.0.1", "port": port,
		"protocol": "dokodemo-door", "settings": map[string]any{"address": "198.51.100.254", "port": 853, "network": "tcp"}}}
	_, stop := startTrafficCore(t, config)
	defer stop()
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	conn.Write([]byte("\x16\x03\x01\x00\x05hello"))
	start := time.Now()
	if n, err := conn.Read(make([]byte, 64)); err == nil || isTimeout(err) {
		t.Fatalf("probe got %d bytes, err %v after %s; want the connection closed", n, err, time.Since(start))
	}
}

func isTimeout(err error) bool {
	timeout, ok := err.(net.Error)
	return ok && timeout.Timeout()
}

// PR 21 (Round 2 Finding 6): Exercises ACTUAL Rust-compiled output (inherited IPv4-only fakedns +
// queryStrategy UseIP + 2-member select policy group) through a real Xray core instance and live
// policy group selection switch, verifying the compiled dual-stack v4/v6 FakeDNS pool stays shared.
func TestCompiledPolicyInheritedDualStackFakeDNSSwitch(t *testing.T) {
	var all map[string]map[string]any
	if err := json.Unmarshal(compiledRoutingJSON, &all); err != nil {
		t.Fatal(err)
	}
	bundle := all["policy-fakedns-inherited-dual-stack"]
	if bundle == nil {
		t.Fatal("missing policy-fakedns-inherited-dual-stack fixture")
	}
	cfg := bundle["config"].(map[string]any)
	cfg["inbounds"] = []any{}
	manifestRaw, err := json.Marshal(bundle["manifest"])
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Revision uint64 `json:"revision"`
		BlockTag string `json:"blockTag"`
		Groups   []struct {
			BalancerTag string `json:"balancer"`
			Members     []struct {
				Tag string `json:"tag"`
			} `json:"members"`
		} `json:"groups"`
	}
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		t.Fatal(err)
	}
	if len(manifest.Groups) != 1 || len(manifest.Groups[0].Members) != 2 {
		t.Fatalf("unexpected compiled policy manifest: %+v", manifest)
	}
	group := manifest.Groups[0]
	memberA := group.Members[0].Tag
	memberB := group.Members[1].Tag

	instance, stop := startTrafficCore(t, cfg)
	defer stop()

	r := instance.GetFeature(routing.RouterType()).(*appRouter.Router)
	if _, err := r.InstallPolicyGroups(appRouter.PolicyConfig{
		Revision: manifest.Revision,
		BlockTag: manifest.BlockTag,
		Groups: []appRouter.PolicyGroupConfig{{
			Balancer: group.BalancerTag,
			Member:   memberA,
			Members:  []string{memberA, memberB},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	dnsClient := instance.GetFeature(dns.ClientType()).(dns.ContextClient)
	fakeEngine := instance.GetFeature((*dns.FakeDNSEngine)(nil)).(dns.FakeDNSEngine)

	pickAndLookup := func(wantMember string) (net.IP, net.IP, uint64) {
		t.Helper()
		snap := r.Snapshot()
		route, err := r.PickRoute(&routingsession.Context{
			Inbound:  &session.Inbound{Tag: "elarni-tun"},
			Outbound: &session.Outbound{Target: xnet.TCPDestination(xnet.DomainAddress("app.policy.test"), 443)},
			Content:  &session.Content{},
			Pinned:   snap,
		})
		if err != nil || route.GetOutboundTag() != wantMember {
			t.Fatalf("PickRoute(%s) = (%v, %v), want %s", wantMember, route, err, wantMember)
		}
		gen, ok := snap.GroupGeneration(group.BalancerTag)
		if !ok {
			t.Fatalf("missing generation for %s", group.BalancerTag)
		}
		ctx := routing.ContextWithPinned(context.Background(), snap)
		ctx = routing.ContextWithDNSContext(ctx, routing.DNSContextKey{
			Owner:           routing.FlowOwnerKey{Role: routing.FlowOwnerPolicyGroup, PolicyGroup: group.BalancerTag},
			Member:          wantMember,
			OwnerGeneration: gen,
		})
		ips4, _, err := dnsClient.LookupIPContext(ctx, "app.policy.test", dns.IPOption{IPv4Enable: true, IPv6Enable: false, FakeEnable: true})
		if err != nil || len(ips4) != 1 || ips4[0].To4() == nil {
			t.Fatalf("compiled FakeDNS v4 lookup under %s = (%v, %v)", wantMember, ips4, err)
		}
		ips6, _, err := dnsClient.LookupIPContext(ctx, "app.policy.test", dns.IPOption{IPv4Enable: false, IPv6Enable: true, FakeEnable: true})
		if err != nil || len(ips6) != 1 || ips6[0].To4() != nil {
			t.Fatalf("compiled FakeDNS v6 lookup under %s = (%v, %v)", wantMember, ips6, err)
		}
		return ips4[0], ips6[0], gen
	}

	v4A, v6A, genA := pickAndLookup(memberA)
	if _, err := r.UpdatePolicySelections([]appRouter.PolicySelectionUpdate{{Balancer: group.BalancerTag, Member: memberB}}); err != nil {
		t.Fatal(err)
	}
	v4B, v6B, genB := pickAndLookup(memberB)
	if genB <= genA {
		t.Fatalf("group generation did not advance: %d -> %d", genA, genB)
	}
	if !v4A.Equal(v4B) || !v6A.Equal(v6B) {
		t.Fatalf("compiled dual-stack FakeDNS pool diverged across switch: v4 %v->%v, v6 %v->%v", v4A, v4B, v6A, v6B)
	}
	if fakeEngine.GetDomainFromFakeDNS(xnet.IPAddress(v4A)) != "app.policy.test" ||
		fakeEngine.GetDomainFromFakeDNS(xnet.IPAddress(v6A)) != "app.policy.test" {
		t.Fatalf("compiled reverse FakeDNS failed for v4=%v v6=%v", v4A, v6A)
	}
}

// PR 21 (Round 2 Finding 1): Exercises ACTUAL Rust-compiled inherited-provider configs through
// Xray's real Router.PickRoute for per-server custom DNS tag, domain-matched skipFallback:true
// resolver, array-valued network:["tcp"] provider rule ahead of MATCH,DIRECT, the resolver that
// other queries than A and AAAA are sent on to, and a first resolver with skipFallback:true.
func TestCompiledPolicyInheritedDNSPinVariants(t *testing.T) {
	var all map[string]map[string]any
	if err := json.Unmarshal(compiledRoutingJSON, &all); err != nil {
		t.Fatal(err)
	}
	variants := all["policy-dns-pin-variants"]
	if variants == nil {
		t.Fatal("missing policy-dns-pin-variants fixture")
	}
	cases := []struct {
		name       string
		inboundTag string
		resolverIP string
		port       xnet.Port
	}{
		{"custom-tag", "dns-sec", "192.0.2.54", 53},
		{"skip-fallback-domain", "dns-main", "192.0.2.55", 53},
		{"network-array-tcp", "dns-main", "192.0.2.53", 53},
		{"network-array-comma", "dns-main", "192.0.2.53", 53},
		{"domains-plural-restrict", "dns-main", "192.0.2.53", 53},
		{"direct-comma-ip", "dns-main", "192.0.2.53", 53},
		{"direct-local-os", "dns-main", "192.0.2.53", 53},
		{"protected-empty-local-os", "dns-main", "192.0.2.53", 53},
		{"forward-port", "dns-sec", "192.0.2.53", 5353},
		{"forward-port", "dns-main", "192.0.2.53", 5353},
		{"skip-fallback-first", "dns-main", "192.0.2.53", 53},
	}
	for _, tc := range cases {
		t.Run(tc.name+"/"+tc.inboundTag, func(t *testing.T) {
			cfg := variants[tc.name].(map[string]any)
			cfg["inbounds"] = []any{}
			instance, stop := startTrafficCore(t, cfg)
			defer stop()
			r := instance.GetFeature(routing.RouterType()).(routing.Router)
			route, err := r.PickRoute(&routingsession.Context{
				Inbound:  &session.Inbound{Tag: tc.inboundTag},
				Outbound: &session.Outbound{Target: xnet.UDPDestination(xnet.ParseAddress(tc.resolverIP), tc.port)},
				Content:  &session.Content{},
			})
			if err != nil {
				t.Fatalf("PickRoute(%s -> %s:%d/udp): %v", tc.inboundTag, tc.resolverIP, tc.port, err)
			}
			if got := route.GetOutboundTag(); got != "proxy" {
				t.Fatalf("%s: UDP resolver route = %q, want %q (must never escape to direct)", tc.name, got, "proxy")
			}
		})
	}
}

// PR 22: Compares Rust routingCheck policy decisions directly against real Xray Router.PickRoute
// across geosite, CIDR, IDN/punycode, overlapping equal text with different targets, two groups
// sharing one active member (plus live switch isolation), missing lists, alternate matches,
// IPOnDemand uncertainty, unavailable/blocked groups, and fixed server vs provider Default Proxy.
func TestCompiledPolicyExplainParityAgainstXrayRouter(t *testing.T) {
	var all map[string]json.RawMessage
	if err := json.Unmarshal(compiledRoutingJSON, &all); err != nil {
		t.Fatal(err)
	}
	rawBundle := all["policy-explain-parity"]
	if len(rawBundle) == 0 {
		t.Fatal("missing policy-explain-parity fixture")
	}
	var bundle struct {
		GeositeBase64 string `json:"geositeBase64"`
		GeoipBase64   string `json:"geoipBase64"`
		Main          struct {
			Config   map[string]any `json:"config"`
			Manifest struct {
				Revision uint64 `json:"revision"`
				BlockTag string `json:"blockTag"`
				Groups   []struct {
					Balancer string `json:"balancer"`
					Members  []struct {
						Tag string `json:"tag"`
					} `json:"members"`
				} `json:"groups"`
			} `json:"manifest"`
			MediaBalancer   string `json:"mediaBalancer"`
			WorkBalancer    string `json:"workBalancer"`
			BlockedBalancer string `json:"blockedBalancer"`
			MediaMemberATag string `json:"mediaMemberATag"`
			SharedMemberTag string `json:"sharedMemberTag"`
			Cases           []struct {
				Name             string `json:"name"`
				XrayTarget       string `json:"xrayTarget"`
				IsIP             bool   `json:"isIp"`
				WantTag          string `json:"wantTag"`
				RuleID           string `json:"ruleId"`
				Blocked          bool   `json:"blocked"`
				AlsoMatchCount   int    `json:"alsoMatchCount"`
				FirstAlsoKind    string `json:"firstAlsoKind"`
				GroupID          string `json:"groupId"`
				DefaultProxyKind string `json:"defaultProxyKind"`
			} `json:"cases"`
		} `json:"main"`
		MissingGeoConfig map[string]any `json:"missingGeoConfig"`
		OnDemand         struct {
			Config        map[string]any `json:"config"`
			FixedTag      string         `json:"fixedTag"`
			RustNote      string         `json:"rustNote"`
			RustUncertain bool           `json:"rustUncertain"`
		} `json:"onDemand"`
	}
	if err := json.Unmarshal(rawBundle, &bundle); err != nil {
		t.Fatal(err)
	}

	geositeBytes, err := base64.StdEncoding.DecodeString(bundle.GeositeBase64)
	if err != nil {
		t.Fatal(err)
	}
	geoipBytes, err := base64.StdEncoding.DecodeString(bundle.GeoipBase64)
	if err != nil {
		t.Fatal(err)
	}

	prevReader := filesystem.NewAssetReader
	filesystem.NewAssetReader = func(name string) (io.ReadCloser, error) {
		switch name {
		case "geosite.dat":
			return filesystem.MemoryAsset{Reader: bytes.NewReader(geositeBytes)}, nil
		case "geoip.dat":
			return filesystem.MemoryAsset{Reader: bytes.NewReader(geoipBytes)}, nil
		default:
			return nil, os.ErrNotExist
		}
	}
	filesystem.AssetGeneration.Add(1)
	t.Cleanup(func() {
		filesystem.NewAssetReader = prevReader
		filesystem.AssetGeneration.Add(1)
	})

	// 1. Main compiled policy graph parity.
	cfg := bundle.Main.Config
	cfg["inbounds"] = []any{}
	instance, stop := startTrafficCore(t, cfg)
	defer stop()

	r := instance.GetFeature(routing.RouterType()).(*appRouter.Router)
	var groupConfigs []appRouter.PolicyGroupConfig
	for _, g := range bundle.Main.Manifest.Groups {
		members := make([]string, len(g.Members))
		for i, m := range g.Members {
			members[i] = m.Tag
		}
		initial := ""
		switch g.Balancer {
		case bundle.Main.MediaBalancer, bundle.Main.WorkBalancer:
			initial = bundle.Main.SharedMemberTag
		case bundle.Main.BlockedBalancer:
			initial = "" // blocked / no available servers -> fail closed to BlockTag
		}
		groupConfigs = append(groupConfigs, appRouter.PolicyGroupConfig{
			Balancer: g.Balancer,
			Member:   initial,
			Members:  members,
		})
	}
	if _, err := r.InstallPolicyGroups(appRouter.PolicyConfig{
		Revision: bundle.Main.Manifest.Revision,
		BlockTag: bundle.Main.Manifest.BlockTag,
		Groups:   groupConfigs,
	}); err != nil {
		t.Fatal(err)
	}

	pick := func(inbound string, target string, isIP bool) string {
		t.Helper()
		var addr xnet.Address
		if isIP {
			addr = xnet.ParseAddress(target)
		} else {
			addr = xnet.DomainAddress(target)
		}
		route, err := r.PickRoute(&routingsession.Context{
			Inbound:  &session.Inbound{Tag: inbound},
			Outbound: &session.Outbound{Target: xnet.TCPDestination(addr, 443)},
			Content:  &session.Content{},
			Pinned:   r.Snapshot(),
		})
		if err != nil {
			t.Fatalf("PickRoute(%s, %s): %v", inbound, target, err)
		}
		return route.GetOutboundTag()
	}

	for _, tc := range bundle.Main.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			got := pick("elarni-tun", tc.XrayTarget, tc.IsIP)
			if got != tc.WantTag {
				t.Fatalf("%s (%s): Xray picked %q, Rust routingCheck wanted %q (ruleId=%q blocked=%v groupId=%q)",
					tc.Name, tc.XrayTarget, got, tc.WantTag, tc.RuleID, tc.Blocked, tc.GroupID)
			}
		})
	}
	// Verify Default Proxy provider routing re-entry distinguishes provider profile from fixed node.
	if got := pick("elarni-provider", "provider-only.test", false); got != "direct" {
		t.Fatalf("provider-only.test on elarni-provider = %q, want direct", got)
	}
	if got := pick("elarni-provider", "default-proxy.test", false); got != "proxy" {
		t.Fatalf("default-proxy.test on elarni-provider = %q, want proxy", got)
	}

	// Verify live group switch on g-media updates youtube.com while leaving g-work on SharedMemberTag.
	if _, err := r.UpdatePolicySelections([]appRouter.PolicySelectionUpdate{{Balancer: bundle.Main.MediaBalancer, Member: bundle.Main.MediaMemberATag}}); err != nil {
		t.Fatal(err)
	}
	if got := pick("elarni-tun", "www.youtube.com", false); got != bundle.Main.MediaMemberATag {
		t.Fatalf("after switch: www.youtube.com = %q, want %q", got, bundle.Main.MediaMemberATag)
	}
	if got := pick("elarni-tun", "work-shared.test", false); got != bundle.Main.SharedMemberTag {
		t.Fatalf("after switch: work-shared.test = %q, want %q (g-work must stay intact)", got, bundle.Main.SharedMemberTag)
	}

	// 2. Missing geosite list code fails closed in Xray just as Rust reports assets.state=missing.
	t.Run("missing-geosite-code-refused", func(t *testing.T) {
		missingCfg := bundle.MissingGeoConfig
		missingCfg["inbounds"] = []any{}
		raw, err := json.Marshal(missingCfg)
		if err != nil {
			t.Fatal(err)
		}
		var parsed conf.Config
		if err := json.Unmarshal(raw, &parsed); err != nil {
			t.Fatal(err)
		}
		built, buildErr := parsed.Build()
		if buildErr == nil {
			inst, newErr := core.New(built)
			if newErr == nil {
				inst.Close()
				t.Fatal("expected Xray to refuse geosite:nonexistent against test geosite.dat")
			}
		}
	})

	// 3. IPOnDemand uncertainty parity: earlier Direct IP rule supersedes later fixed domain rule
	// when the name resolves into 198.51.100.0/24, matching Rust note=addressFirst & uncertain=true.
	t.Run("ip-on-demand-uncertainty", func(t *testing.T) {
		if bundle.OnDemand.RustNote != "addressFirst" || !bundle.OnDemand.RustUncertain {
			t.Fatalf("unexpected Rust IPOnDemand verdict: note=%q uncertain=%v",
				bundle.OnDemand.RustNote, bundle.OnDemand.RustUncertain)
		}
		odCfg := bundle.OnDemand.Config
		odCfg["inbounds"] = []any{}
		odInst, odStop := startTrafficCore(t, odCfg)
		defer odStop()
		odRouter := odInst.GetFeature(routing.RouterType()).(routing.Router)
		if got := pickCompiledRoute(t, odRouter, "elarni-tun", xnet.DomainAddress("ondemand-hit-ip.test")); got != "elarni-direct" {
			t.Fatalf("ondemand-hit-ip.test = %q, want elarni-direct (earlier IP rule wins under IPOnDemand)", got)
		}
		if got := pickCompiledRoute(t, odRouter, "elarni-tun", xnet.DomainAddress("ondemand-miss-ip.test")); got != bundle.OnDemand.FixedTag {
			t.Fatalf("ondemand-miss-ip.test = %q, want %q", got, bundle.OnDemand.FixedTag)
		}
	})
}
