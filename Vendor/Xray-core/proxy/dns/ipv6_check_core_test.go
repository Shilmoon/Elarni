package dns_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	gonet "net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	proxyman_outbound "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
	dns_proxy "github.com/xtls/xray-core/proxy/dns"
	"golang.org/x/net/dns/dnsmessage"
)

// tlsService is a TLS server on loopback that stands for a public service
func tlsService(t *testing.T) net.Destination {
	t.Helper()
	server := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(server.Close)
	dest, err := net.ParseDestination("tcp:" + server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return dest
}

// aaaaResolver is a UDP name server on loopback that answers AAAA queries for the names in
// records with their address, and every other query without records. It returns its port.
func aaaaResolver(t *testing.T, records map[string]string) int {
	t.Helper()
	conn, err := gonet.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		b := make([]byte, 2048)
		for {
			n, from, err := conn.ReadFrom(b)
			if err != nil {
				return
			}
			var msg dnsmessage.Message
			if msg.Unpack(b[:n]) != nil || len(msg.Questions) != 1 {
				continue
			}
			q := msg.Questions[0]
			msg.Response, msg.RecursionAvailable, msg.Additionals = true, true, nil
			if address, ok := records[q.Name.String()]; ok && q.Type == dnsmessage.TypeAAAA {
				msg.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AAAAResource{AAAA: [16]byte(net.ParseIP(address).To16())},
				}}
			}
			if packed, err := msg.Pack(); err == nil {
				conn.WriteTo(packed, from)
			}
		}
	}()
	return conn.LocalAddr().(*gonet.UDPAddr).Port
}

func freePort(t *testing.T) int {
	t.Helper()
	listener, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().(*gonet.TCPAddr).Port
}

// lookup asks the core for the AAAA records of name as an app behind the inbound with this tag
func lookup(t *testing.T, instance *core.Instance, tag, name string) int {
	t.Helper()
	return lookupFrom(t, instance, &session.Inbound{Tag: tag}, name)
}

// lookupFrom asks the core for the AAAA records of name as the app behind inbound
func lookupFrom(t *testing.T, instance *core.Instance, inbound *session.Inbound, name string) int {
	t.Helper()
	tag := inbound.Tag
	ctx := session.ContextWithInbound(context.Background(), inbound)
	conn, err := core.Dial(ctx, instance, net.UDPDestination(net.ParseAddress("192.0.2.53"), 53))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	query := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 7, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET}},
	}
	packed, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(packed); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	b := make([]byte, 2048)
	n, err := conn.Read(b)
	if err != nil {
		t.Fatal("no answer to the AAAA query from ", tag, ": ", err)
	}
	var answer dnsmessage.Message
	if err := answer.Unpack(b[:n]); err != nil {
		t.Fatal(err)
	}
	if answer.RCode != dnsmessage.RCodeSuccess {
		t.Fatal("rcode ", answer.RCode)
	}
	return len(answer.Answers)
}

// Elarni: the whole path in a core built from JSON. The socks inbound "server-in" stands for a
// proxy server without IPv6: it ends its connections to the IPv6 service, and the IPv4 one
// answers. The inbound "no-ipv6" sends its traffic to that server, but a domain rule sends
// direct.example.test direct; "via-provider" gets there through a loopback whose inbound routes as
// "no-ipv6" does, as a provider profile's rules do in the compiled configs. Their apps get the
// AAAA record of a proxied name until the check has ended and an empty answer from then on, while
// the direct name and a name of the static hosts keep theirs. The inbound "with-ipv6" reaches both
// services directly and keeps the record, which also shows that the check is routed as the
// traffic of the inbound that asked, and that each inbound has its own result. The inbound
// "unasked" has no IPv6 either, but its DNS outbound was not told to check: its answers stay as
// they were.
func TestAAAAAnswersOfACoreFollowTheRouteOfEachName(t *testing.T) {
	v6, v4 := tlsService(t), tlsService(t)
	server := freePort(t)
	resolver := aaaaResolver(t, map[string]string{"dual.example.test.": "2a00:1450:4001::7", "direct.example.test.": "2a00:1450:4001::9"})

	config, err := serial.DecodeJSONConfig(strings.NewReader(fmt.Sprintf(`{
		"log": {"loglevel": "warning"},
		"dns": {"servers": [{"address": "127.0.0.1", "port": %d}], "hosts": {"pinned.example.test": ["2a00:1450:4001::8"]}},
		"inbounds": [{"tag": "server-in", "listen": "127.0.0.1", "port": %d, "protocol": "socks", "settings": {"auth": "noauth"}}],
		"routing": {"rules": [
			{"type": "field", "inboundTag": ["no-ipv6", "with-ipv6", "via-provider"], "port": 53, "outboundTag": "dns-out"},
			{"type": "field", "inboundTag": ["unasked"], "port": 53, "outboundTag": "dns-unasked"},
			{"type": "field", "inboundTag": ["server-in"], "port": %d, "outboundTag": "block"},
			{"type": "field", "inboundTag": ["server-in"], "outboundTag": "direct"},
			{"type": "field", "inboundTag": ["no-ipv6", "provider-in"], "domain": ["full:direct.example.test"], "outboundTag": "direct"},
			{"type": "field", "inboundTag": ["no-ipv6", "provider-in", "unasked"], "outboundTag": "server"},
			{"type": "field", "inboundTag": ["with-ipv6"], "outboundTag": "direct"},
			{"type": "field", "inboundTag": ["via-provider"], "outboundTag": "provider"}
		]},
		"outbounds": [
			{"tag": "direct", "protocol": "freedom"},
			{"tag": "block", "protocol": "blackhole"},
			{"tag": "server", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": %d}]}},
			{"tag": "provider", "protocol": "loopback", "settings": {"inboundTag": "provider-in"}},
			{"tag": "dns-out", "protocol": "dns", "settings": {"checkIPv6": true}},
			{"tag": "dns-unasked", "protocol": "dns"}
		]
	}`, resolver, server, v6.Port, server)))
	if err != nil {
		t.Fatal(err)
	}
	built, err := config.Build()
	if err != nil {
		t.Fatal(err)
	}
	instance, err := core.New(built)
	if err != nil {
		t.Fatal(err)
	}
	handler := instance.GetFeature(outbound.ManagerType()).(outbound.Manager).GetHandler("dns-out").(*proxyman_outbound.Handler).GetOutbound().(*dns_proxy.Handler)
	handler.SetIPv6Services(v6, v4, 2*time.Second)
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	closed := false
	t.Cleanup(func() {
		if !closed {
			instance.Close()
		}
	})

	for _, tag := range []string{"no-ipv6", "via-provider", "with-ipv6"} {
		if n := lookup(t, instance, tag, "dual.example.test."); n != 1 {
			t.Fatalf("%s: the first answer, before the check ended, has %d records, want 1", tag, n)
		}
	}
	for _, c := range []struct {
		tag, state string
		records    map[string]int
	}{
		{"no-ipv6", "not reachable", map[string]int{"dual.example.test.": 0, "direct.example.test.": 1, "pinned.example.test.": 1}},
		{"via-provider", "not reachable", map[string]int{"dual.example.test.": 0, "direct.example.test.": 1}},
		{"with-ipv6", "reachable", map[string]int{"dual.example.test.": 1}},
	} {
		for deadline := time.Now().Add(20 * time.Second); handler.IPv6State(c.tag) != c.state; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("public IPv6 for %s is %q, want %q", c.tag, handler.IPv6State(c.tag), c.state)
			}
		}
		for name, records := range c.records {
			if n := lookup(t, instance, c.tag, name); n != records {
				t.Errorf("after the check, the answer for %s to %s has %d records, want %d", name, c.tag, n, records)
			}
		}
	}
	if n := lookup(t, instance, "unasked", "dual.example.test."); n != 1 {
		t.Errorf("without checkIPv6 the answer has %d records, want 1", n)
	}

	closed = true
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}
	if !handler.IPv6CheckEnded() {
		t.Error("the IPv6 check outlives its core")
	}
}

const askerHelperEnv = "ELARNI_TEST_DNS_ASKER_HELPER"

// TestUnlistedAskerHelper is the program that unlistedAsker starts; in a test run it does nothing.
func TestUnlistedAskerHelper(t *testing.T) {
	if os.Getenv(askerHelperEnv) != "1" {
		return
	}
	conn, err := gonet.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		fmt.Println("no socket:", err)
		os.Exit(1)
	}
	fmt.Println(conn.LocalAddr())
	io.Copy(io.Discard, os.Stdin) // until the test that started it closes stdin, or ends
	os.Exit(0)
}

// unlistedAsker starts a copy of this test binary under another name, a program that no rule
// lists, which holds a UDP socket on loopback until the test ends, and returns its address.
func unlistedAsker(t *testing.T) net.Destination {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	program := filepath.Join(t.TempDir(), "unlisted-asker"+filepath.Ext(exe))
	from, err := os.Open(exe)
	if err != nil {
		t.Fatal(err)
	}
	defer from.Close()
	to, err := os.OpenFile(program, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(to, from); err != nil {
		to.Close()
		t.Fatal(err)
	}
	if err := to.Close(); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(program, "-test.run=^TestUnlistedAskerHelper$")
	cmd.Env = append(os.Environ(), askerHelperEnv+"=1")
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stdin.Close()
		cmd.Wait()
	})
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatal("the unlisted program did not start: ", err)
	}
	dest, err := net.ParseDestination("udp:" + strings.TrimSpace(line))
	if err != nil {
		t.Fatal("the unlisted program wrote ", line)
	}
	return dest
}

// Elarni: per-app routing sends a listed program by its own target and every other connection
// by a catch-all, and re-enters every DNS query into the ordinary rules through a loopback, where
// the DNS outbound checks the ordinary route. That route has no IPv6, so every AAAA answer lost its
// public address, also for the listed program, whose own target (direct here) carries IPv6. The
// listed program that asks from its own socket keeps the address; a program that is not listed,
// asking from its own socket in another process, gets an empty answer although its catch-all
// sends it direct too, as "Only listed" does with the system resolver; so does a query without
// a source. The core here is built as the compiler builds a per-app config: the TUN's port-53
// rule, the listed program's rule, the catch-all, and the loopback into the ordinary rules.
func TestAListedProgramKeepsTheIPv6ThatItsOwnTargetCarries(t *testing.T) {
	v6, v4 := tlsService(t), tlsService(t)
	server := freePort(t)
	resolver := aaaaResolver(t, map[string]string{"mixed.example.test.": "2a00:1450:4001::7"})
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	socket, err := gonet.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socket.Close() })
	listed := net.DestinationFromAddr(socket.LocalAddr())
	unlisted := unlistedAsker(t)
	// the process rules see these programs behind the two sockets, as the query's lookup finds them;
	// Windows reports a name without ".exe", and a rule's name is compared without it too
	for source, want := range map[net.Destination]string{listed: filepath.Base(exe), unlisted: "unlisted-asker" + filepath.Ext(exe)} {
		want = strings.TrimSuffix(want, ".exe")
		if _, name, _, err := net.FindProcess("udp", source.Address.String(), uint16(source.Port), "192.0.2.53", 53); err != nil || !strings.EqualFold(strings.TrimSuffix(name, ".exe"), want) {
			t.Fatalf("the socket %v belongs to %q (%v), want %q", source, name, err, want)
		}
	}

	config, err := serial.DecodeJSONConfig(strings.NewReader(fmt.Sprintf(`{
		"log": {"loglevel": "warning"},
		"dns": {"servers": [{"address": "127.0.0.1", "port": %d}]},
		"inbounds": [{"tag": "server-in", "listen": "127.0.0.1", "port": %d, "protocol": "socks", "settings": {"auth": "noauth"}}],
		"routing": {"rules": [
			{"type": "field", "inboundTag": ["tun"], "network": "tcp,udp", "port": 53, "outboundTag": "reentry"},
			{"type": "field", "inboundTag": ["tun"], "network": "tcp,udp", "process": [%q], "outboundTag": "direct"},
			{"type": "field", "inboundTag": ["tun"], "network": "tcp,udp", "outboundTag": "direct"},
			{"type": "field", "inboundTag": ["ordinary"], "port": 53, "outboundTag": "dns-out"},
			{"type": "field", "inboundTag": ["ordinary"], "outboundTag": "server"},
			{"type": "field", "inboundTag": ["server-in"], "port": %d, "outboundTag": "block"},
			{"type": "field", "inboundTag": ["server-in"], "outboundTag": "direct"}
		]},
		"outbounds": [
			{"tag": "direct", "protocol": "freedom"},
			{"tag": "block", "protocol": "blackhole"},
			{"tag": "server", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": %d}]}},
			{"tag": "reentry", "protocol": "loopback", "settings": {"inboundTag": "ordinary"}},
			{"tag": "dns-out", "protocol": "dns", "settings": {"checkIPv6": true}}
		]
	}`, resolver, server, filepath.Base(exe), v6.Port, server)))
	if err != nil {
		t.Fatal(err)
	}
	built, err := config.Build()
	if err != nil {
		t.Fatal(err)
	}
	instance, err := core.New(built)
	if err != nil {
		t.Fatal(err)
	}
	handler := instance.GetFeature(outbound.ManagerType()).(outbound.Manager).GetHandler("dns-out").(*proxyman_outbound.Handler).GetOutbound().(*dns_proxy.Handler)
	handler.SetIPv6Services(v6, v4, 2*time.Second)
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { instance.Close() })

	tun := func(source net.Destination) *session.Inbound { return &session.Inbound{Tag: "tun", Source: source} }
	if n := lookupFrom(t, instance, tun(listed), "mixed.example.test."); n != 1 {
		t.Fatalf("the first answer, before the check ended, has %d records, want 1", n)
	}
	for deadline := time.Now().Add(20 * time.Second); handler.IPv6State("ordinary") != "not reachable"; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("public IPv6 for the ordinary route is %q, want %q", handler.IPv6State("ordinary"), "not reachable")
		}
	}
	for _, c := range []struct {
		asker   string
		inbound *session.Inbound
		records int
	}{
		{"the listed program", tun(listed), 1},
		{"a program that is not listed", tun(unlisted), 0},
		{"a query without a source", &session.Inbound{Tag: "tun"}, 0},
		{"the listed program again", tun(listed), 1},
	} {
		if n := lookupFrom(t, instance, c.inbound, "mixed.example.test."); n != c.records {
			t.Errorf("after the check, the answer to %s has %d records, want %d", c.asker, n, c.records)
		}
	}
}
