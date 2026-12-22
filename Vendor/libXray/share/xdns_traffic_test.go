package share

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	xlog "github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/xdns"
	"golang.org/x/net/dns/dnsmessage"
)

// XDNS phase 0 fixtures: VLESS with verified TLS over mKCP, carried in DNS
// questions by the XDNS FinalMask. Client policy still refuses these profiles
// (client_policy.go), so the tests build the fork's configs directly. They pin
// what the unchanged transport does before any product path admits it. The
// settings follow the provider plan: TXT, EDNS 1232, TTI 200 ms, client MTU
// 1350, server MTU 800 and no extra polls.

const (
	xdnsFixtureID     = "00000000-0000-4000-8000-000000000001"
	xdnsFixtureDomain = "t.example.com"
	// The httptest leaf certifies example.com, so it verifies by name.
	xdnsFixtureName = "example.com"
)

type xdnsFixture struct {
	t           *testing.T
	certificate []string
	serverTLS   map[string]any
	domain      string
	tcpEcho     net.Addr
	udpEcho     net.Addr
	// Connections and datagrams the application echo targets received.
	tcpAccepted, udpReceived *atomic.Int32
}

func newXDNSFixture(t *testing.T) *xdnsFixture {
	t.Helper()
	// A closed mKCP connection keeps its XDNS client until its close states end, up to 8 s, so the clients
	// of the tests before still hold places in the account of the process. The tests get room for them, at
	// the default limits on questions.
	limits := xdns.DefaultLimits(false)
	limits.Clients = 64
	if err := xdns.SetLimits(limits); err != nil {
		t.Fatal(err)
	}
	serverTLS, _ := trafficTLS(t)
	certificate := serverTLS["tlsSettings"].(map[string]any)["certificates"].([]any)[0].(map[string]any)["certificate"].([]string)
	f := &xdnsFixture{t: t, certificate: certificate, serverTLS: serverTLS, domain: xdnsFixtureDomain,
		tcpAccepted: &atomic.Int32{}, udpReceived: &atomic.Int32{}}
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })
	go func() {
		for {
			peer, err := echo.Accept()
			if err != nil {
				return
			}
			f.tcpAccepted.Add(1)
			go func() { defer peer.Close(); io.Copy(peer, peer) }()
		}
	}()
	datagrams, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { datagrams.Close() })
	go func() {
		packet := make([]byte, 4096)
		for {
			n, peer, err := datagrams.ReadFrom(packet)
			if err != nil {
				return
			}
			f.udpReceived.Add(1)
			datagrams.WriteTo(packet[:n], peer)
		}
	}()
	f.tcpEcho, f.udpEcho = echo.Addr(), datagrams.LocalAddr()
	return f
}

// xdnsMask is the FinalMask of either end. Only the client names resolvers.
func (f *xdnsFixture) xdnsMask(resolvers ...string) map[string]any {
	type object = map[string]any
	settings := object{"domains": []any{object{"names": []string{f.domain}, "types": []int{16}, "edns0": 1232}}}
	if len(resolvers) > 0 {
		settings["resolvers"] = []any{object{"addrs": resolvers}}
		settings["extraPoll"] = 0
	}
	return object{"udp": []any{object{"type": "xdns", "settings": settings}}}
}

// inbound is the XDNS authority and VLESS server on a UDP port.
func (f *xdnsFixture) inbound(host string, port int, mask bool) map[string]any {
	type object = map[string]any
	stream := object{"network": "kcp", "kcpSettings": object{"mtu": 800, "tti": 200}}
	maps.Copy(stream, f.serverTLS)
	if mask {
		stream["finalmask"] = f.xdnsMask()
	}
	return object{"listen": host, "port": port, "protocol": "vless",
		"settings": object{"clients": []any{object{"id": xdnsFixtureID}}, "decryption": "none"}, "streamSettings": stream}
}

// startServer runs the inbound in this process. Its only reachable targets are
// the two echoes: a lab authority may listen on a public address, and the
// fixture credentials are public. Routing sends only the echoes' literal
// addresses to Freedom, so a name never reaches it (Freedom checks a name's
// addresses only after it connects when its own lookup fails), and Freedom
// blocks the rest again. A TCP target blocked either way closes at once; the
// blackhole drains blocked UDP until the flow ends.
func (f *xdnsFixture) startServer(host string, port int, mask bool) {
	type object = map[string]any
	echo := func(network string, addr net.Addr, key, value string) object {
		_, port, _ := net.SplitHostPort(addr.String())
		return object{"network": network, "ip": []string{"127.0.0.1/32"}, "port": port, key: value}
	}
	startTrafficCore(f.t, object{"log": object{"loglevel": "none"}, "inbounds": []any{f.inbound(host, port, mask)},
		"outbounds": []any{object{"protocol": "blackhole", "tag": "block"}, object{"protocol": "freedom", "tag": "echo", "settings": object{"finalRules": []any{
			echo("tcp", f.tcpEcho, "action", "allow"), echo("udp", f.udpEcho, "action", "allow"), object{"action": "block", "delay": 0}}}}},
		"routing": object{"rules": []any{echo("tcp", f.tcpEcho, "outboundTag", "echo"), echo("udp", f.udpEcho, "outboundTag", "echo")}}})
}

type xdnsClient struct {
	address    string
	port       int
	id         string
	serverName string
	// Resolver addresses of the XDNS mask; none dials ordinary mKCP.
	resolvers []string
}

// profile is the client outbound: verified TLS with the fixture leaf as the only root.
func (f *xdnsFixture) profile(c xdnsClient) map[string]any {
	type object = map[string]any
	stream := object{"network": "kcp", "kcpSettings": object{"mtu": 1350, "tti": 200}, "security": "tls",
		"tlsSettings": object{"serverName": c.serverName, "disableSystemRoot": true,
			"certificates": []any{object{"usage": "verify", "certificate": f.certificate}}}}
	if len(c.resolvers) > 0 {
		stream["finalmask"] = f.xdnsMask(c.resolvers...)
	}
	return object{"log": object{"loglevel": "none"}, "outbounds": []any{object{"protocol": "vless",
		"settings":       object{"vnext": []any{object{"address": c.address, "port": c.port, "users": []any{object{"id": c.id, "encryption": "none"}}}}},
		"streamSettings": stream}}}
}

// xdnsExchange sends a random payload to an echo target through the client core and
// returns what came back before the deadline.
func xdnsExchange(t *testing.T, instance *core.Instance, target xnet.Destination, size int, deadline time.Duration) ([]byte, []byte, error) {
	t.Helper()
	payload := make([]byte, size)
	rand.Read(payload)
	ctx, cancel := context.WithTimeout(context.Background(), deadline)
	defer cancel()
	conn, err := core.Dial(ctx, instance, target)
	if err != nil {
		return payload, nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(deadline))
	if _, err := conn.Write(payload); err != nil {
		return payload, nil, err
	}
	reply := make([]byte, size+1)
	if target.Network == xnet.Network_UDP {
		// One read is one datagram: two shorter replies must not pass for the echo.
		n, err := conn.Read(reply)
		if err == nil && n != size {
			err = fmt.Errorf("a %d-byte datagram came back", n)
		}
		return payload, reply[:n], err
	}
	n, err := io.ReadFull(conn, reply[:size])
	return payload, reply[:n], err
}

func requireEcho(t *testing.T, instance *core.Instance, target net.Addr, size int) {
	t.Helper()
	payload, reply, err := xdnsExchange(t, instance, xnet.DestinationFromAddr(target), size, 20*time.Second)
	if err != nil {
		t.Fatalf("%s %d bytes: %d came back: %v", target.Network(), size, len(reply), err)
	}
	if sha256.Sum256(payload) != sha256.Sum256(reply) {
		t.Fatalf("%s %d bytes: the echo differs", target.Network(), size)
	}
}

// recordUDPDials records the destination of every UDP socket the system dialer
// opens, through the hook the Android and desktop VPN runtimes use to bind them.
func recordUDPDials(t *testing.T) func() []string {
	t.Helper()
	var access sync.Mutex
	var dialed []string
	previous := internet.RequiredSocketController
	internet.RequiredSocketController = func(network, address string, _ syscall.RawConn) error {
		if strings.HasPrefix(network, "udp") {
			access.Lock()
			dialed = append(dialed, address)
			access.Unlock()
		}
		return nil
	}
	t.Cleanup(func() { internet.RequiredSocketController = previous })
	return func() []string {
		access.Lock()
		defer access.Unlock()
		return append([]string(nil), dialed...)
	}
}

// countingUDP is a loopback UDP socket that never answers. It counts the
// datagrams that count accepts.
func countingUDP(t *testing.T, count func([]byte) bool) (string, *atomic.Int32) {
	t.Helper()
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socket.Close() })
	var received atomic.Int32
	go func() {
		packet := make([]byte, 4096)
		for {
			n, _, err := socket.ReadFrom(packet)
			if err != nil {
				return
			}
			if count(packet[:n]) {
				received.Add(1)
			}
		}
	}()
	return socket.LocalAddr().String(), &received
}

func anyDatagram([]byte) bool { return true }

// xdnsQuestion reports whether packet is a DNS query with one TXT question under domain.
func xdnsQuestion(domain string) func([]byte) bool {
	suffix := "." + strings.ToLower(domain) + "."
	return func(packet []byte) bool {
		var query dnsmessage.Message
		if query.Unpack(packet) != nil || query.Header.Response || len(query.Questions) != 1 {
			return false
		}
		question := query.Questions[0]
		return question.Type == dnsmessage.TypeTXT && question.Class == dnsmessage.ClassINET &&
			strings.HasSuffix(strings.ToLower(question.Name.String()), suffix)
	}
}

// TestXDNSCarriesVerifiedTraffic is the functional baseline: application TCP and
// UDP cross VLESS, verified TLS, mKCP and XDNS to a direct authority intact. The
// VLESS address is logical: no socket is opened toward it and it receives nothing.
func TestXDNSCarriesVerifiedTraffic(t *testing.T) {
	for _, family := range []string{"127.0.0.1", "::1"} {
		t.Run(family, func(t *testing.T) {
			f := newXDNSFixture(t)
			authority := trafficPort(t, family)
			f.startServer(family, authority, true)
			nominal, nominalReceived := countingUDP(t, anyDatagram)
			host, rawPort, _ := net.SplitHostPort(nominal)
			nominalPort, _ := strconv.Atoi(rawPort)
			resolver := net.JoinHostPort(family, strconv.Itoa(authority))
			dialed := recordUDPDials(t)

			client, _ := startTrafficCore(t, f.profile(xdnsClient{address: host, port: nominalPort, id: xdnsFixtureID,
				serverName: xdnsFixtureName, resolvers: []string{"udp://" + resolver}}))
			requireEcho(t, client, f.tcpEcho, 8192)
			requireEcho(t, client, f.udpEcho, 768)

			if n := nominalReceived.Load(); n != 0 {
				t.Errorf("the logical VLESS address received %d datagrams", n)
			}
			inventory := dialed()
			resolverDials, nominalDials := 0, 0
			for _, address := range inventory {
				switch address {
				case resolver:
					resolverDials++
				case nominal:
					nominalDials++
				}
			}
			if resolverDials == 0 || nominalDials > 0 {
				t.Errorf("UDP sockets through the socket controller: %d to the resolver, %d to the logical address: %v", resolverDials, nominalDials, inventory)
			}
			// The authority's outbound reaches the echoes only.
			other, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer other.Close()
			var otherAccepted atomic.Int32
			go func() {
				for {
					peer, err := other.Accept()
					if err != nil {
						return
					}
					otherAccepted.Add(1)
					peer.Close()
				}
			}()
			// By address and by name.
			byName := xnet.DestinationFromAddr(other.Addr())
			byName.Address = xnet.DomainAddress("localhost")
			for _, target := range []xnet.Destination{xnet.DestinationFromAddr(other.Addr()), byName} {
				if _, reply, err := xdnsExchange(t, client, target, 16, 3*time.Second); err == nil || len(reply) > 0 || otherAccepted.Load() > 0 {
					t.Errorf("%v was reached: %d bytes, %d connections (%v)", target, len(reply), otherAccepted.Load(), err)
				}
			}
		})
	}
}

// TestXDNSOrdinaryMKCPControl carries the same exchange over mKCP without the
// mask, so a failure above can be told apart from an mKCP or TLS one.
func TestXDNSOrdinaryMKCPControl(t *testing.T) {
	f := newXDNSFixture(t)
	server := trafficPort(t)
	f.startServer("127.0.0.1", server, false)
	client, _ := startTrafficCore(t, f.profile(xdnsClient{address: "127.0.0.1", port: server, id: xdnsFixtureID, serverName: xdnsFixtureName}))
	requireEcho(t, client, f.tcpEcho, 8192)
	requireEcho(t, client, f.udpEcho, 768)
}

// TestXDNSRefusesWrongIdentity: a client with the wrong server name or UUID, or
// with no authority behind its resolver, gets no application bytes, and the
// application destination is never reached.
func TestXDNSRefusesWrongIdentity(t *testing.T) {
	cases := []struct {
		name       string
		id         string
		serverName string
		silent     bool
	}{
		{"wrong TLS name", xdnsFixtureID, "wrong.example.net", false},
		{"wrong UUID", "00000000-0000-4000-8000-000000000002", xdnsFixtureName, false},
		{"absent authority", xdnsFixtureID, xdnsFixtureName, true},
	}
	for _, fixture := range cases {
		t.Run(fixture.name, func(t *testing.T) {
			f := newXDNSFixture(t)
			authority := trafficPort(t)
			f.startServer("127.0.0.1", authority, true)
			resolver := net.JoinHostPort("127.0.0.1", strconv.Itoa(authority))
			var questions *atomic.Int32
			if fixture.silent {
				resolver, questions = countingUDP(t, xdnsQuestion(f.domain))
			}
			client, _ := startTrafficCore(t, f.profile(xdnsClient{address: "127.0.0.1", port: authority, id: fixture.id,
				serverName: fixture.serverName, resolvers: []string{"udp://" + resolver}}))
			// A refused session ends early; a silent resolver runs to the deadline.
			_, reply, err := xdnsExchange(t, client, xnet.DestinationFromAddr(f.tcpEcho), 1024, 3*time.Second)
			if err == nil || len(reply) > 0 {
				t.Fatalf("%d bytes came back (%v)", len(reply), err)
			}
			if n := f.tcpAccepted.Load(); n != 0 {
				t.Errorf("the application destination accepted %d connections", n)
			}
			if questions != nil && questions.Load() == 0 {
				t.Error("the client sent no TXT question under the tunnel suffix to its resolver")
			}
		})
	}
}

func xdnsNamedCertTLS(t *testing.T, dnsName string) (map[string]any, []string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{dnsName}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certLines := strings.Split(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), "\n")
	keyLines := strings.Split(string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})), "\n")
	return map[string]any{"security": "tls", "tlsSettings": map[string]any{"certificates": []any{map[string]any{"certificate": certLines, "key": keyLines}}}}, certLines
}

// TestXDNSWrongTLSNameHidesNamesInLogs exercises a lazy mKCP TLS hostname failure on loopback with distinct
// canaries and a raw log tap: XDNS logs omit requested, certificate, logical-server, tunnel-domain and
// resolver names, while the ordinary mKCP control still logs its TLS names.
func TestXDNSWrongTLSNameHidesNamesInLogs(t *testing.T) {
	var mu sync.Mutex
	var lines []string
	xlog.SetTap(func(m xlog.Message) { mu.Lock(); lines = append(lines, m.String()); mu.Unlock() }, func() xlog.Severity { return xlog.Severity_Debug })
	t.Cleanup(func() { xlog.SetTap(nil, nil) })
	takeLogs := func() string { mu.Lock(); defer mu.Unlock(); out := strings.Join(lines, "\n"); lines = nil; return out }

	runWrongTLS := func(mask bool, certName, reqName, serverAddr string) (string, string) {
		f := newXDNSFixture(t)
		f.domain = "t.xdns-zone.invalid"
		f.serverTLS, f.certificate = xdnsNamedCertTLS(t, certName)
		port := trafficPort(t)
		f.startServer("127.0.0.1", port, mask)
		resolver := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		_ = takeLogs()
		c := xdnsClient{address: "127.0.0.1", port: port, id: xdnsFixtureID, serverName: reqName}
		if mask {
			c.address, c.port, c.resolvers = serverAddr, 443, []string{"udp://" + resolver}
		}
		client, stop := startTrafficCore(t, f.profile(c))
		_, reply, err := xdnsExchange(t, client, xnet.DestinationFromAddr(f.tcpEcho), 1024, 3*time.Second)
		stop()
		if err == nil || len(reply) > 0 || f.tcpAccepted.Load() != 0 {
			t.Fatalf("wrong TLS name (%s) succeeded: reply=%d accepted=%d err=%v", reqName, len(reply), f.tcpAccepted.Load(), err)
		}
		return takeLogs(), resolver
	}
	xdnsLogs, resolver := runWrongTLS(true, "xdns-cert.invalid", "xdns-requested.invalid", "xdns-logical.invalid")
	if !strings.Contains(xdnsLogs, "failed to process outbound traffic") {
		t.Fatalf("expected outbound failure log on XDNS wrong TLS name:\n%s", xdnsLogs)
	}
	for _, canary := range []string{"xdns-cert.invalid", "xdns-requested.invalid", "xdns-logical.invalid", "xdns-zone.invalid", resolver} {
		if strings.Contains(xdnsLogs, canary) {
			t.Fatalf("XDNS failure logs exposed canary %q:\n%s", canary, xdnsLogs)
		}
	}
	ordinaryLogs, _ := runWrongTLS(false, "ordinary-cert.invalid", "ordinary-requested.invalid", "")
	if !strings.Contains(ordinaryLogs, "ordinary-cert.invalid") || !strings.Contains(ordinaryLogs, "ordinary-requested.invalid") {
		t.Fatalf("ordinary mKCP failure logs missed TLS names:\n%s", ordinaryLogs)
	}
}

// TestXDNSThroughRecursiveResolvers runs the baseline through recursive resolvers
// that delegate the zone to this test's authority. It runs only in a lab:
//
//	ELARNI_XDNS_AUTHORITY  host:port the authority listens on (the delegation target)
//	ELARNI_XDNS_DOMAIN     the delegated tunnel suffix
//	ELARNI_XDNS_RESOLVERS  comma-separated host:port of authorized recursive resolvers
//
// docs/TESTING.md has a loopback Unbound recipe.
func TestXDNSThroughRecursiveResolvers(t *testing.T) {
	authority, domain, resolvers := os.Getenv("ELARNI_XDNS_AUTHORITY"), os.Getenv("ELARNI_XDNS_DOMAIN"), os.Getenv("ELARNI_XDNS_RESOLVERS")
	if authority == "" || domain == "" || resolvers == "" {
		t.Skip("set ELARNI_XDNS_AUTHORITY, ELARNI_XDNS_DOMAIN and ELARNI_XDNS_RESOLVERS for the recursive matrix")
	}
	host, rawPort, err := net.SplitHostPort(authority)
	if err != nil {
		t.Fatalf("ELARNI_XDNS_AUTHORITY %q: %v", authority, err)
	}
	port, err := strconv.Atoi(rawPort)
	if err != nil {
		t.Fatalf("ELARNI_XDNS_AUTHORITY %q: %v", authority, err)
	}
	f := newXDNSFixture(t)
	f.domain = domain
	f.startServer(host, port, true)
	for _, resolver := range strings.Split(resolvers, ",") {
		resolver = strings.TrimSpace(resolver)
		t.Run(resolver, func(t *testing.T) {
			// The logical VLESS address is a reserved documentation address: nothing may be sent to it.
			client, _ := startTrafficCore(t, f.profile(xdnsClient{address: "192.0.2.10", port: 53, id: xdnsFixtureID,
				serverName: xdnsFixtureName, resolvers: []string{"udp://" + resolver}}))
			requireEcho(t, client, f.tcpEcho, 8192)
			requireEcho(t, client, f.udpEcho, 768)
		})
	}
}

// TestXDNSClientReachesUpstreamServerCores checks the fork's XDNS client against
// the newest upstream server cores that scripts/check-server-cores downloads.
func TestXDNSClientReachesUpstreamServerCores(t *testing.T) {
	raw := os.Getenv("ELARNI_SERVER_CORES")
	if raw == "" {
		t.Skip("scripts/check-server-cores supplies the server cores")
	}
	var cores []serverCore
	if err := json.Unmarshal([]byte(raw), &cores); err != nil || len(cores) == 0 {
		t.Fatalf("ELARNI_SERVER_CORES %q: %v", raw, err)
	}
	for _, server := range cores {
		t.Run(server.Name, func(t *testing.T) {
			f := newXDNSFixture(t)
			port := trafficPort(t)
			startServerCore(t, server, f.inbound("127.0.0.1", port, true))
			resolver := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
			client, _ := startTrafficCore(t, f.profile(xdnsClient{address: "127.0.0.1", port: port, id: xdnsFixtureID,
				serverName: xdnsFixtureName, resolvers: []string{"udp://" + resolver}}))
			requireEcho(t, client, f.tcpEcho, 8192)
			requireEcho(t, client, f.udpEcho, 768)
		})
	}
}

// The production import policy still refuses both carriers of the same profile.
func TestXDNSProfilesStayRefused(t *testing.T) {
	f := newXDNSFixture(t)
	profile := f.profile(xdnsClient{address: "192.0.2.10", port: 53, id: xdnsFixtureID, serverName: "vpn.example.com",
		resolvers: []string{"udp://192.0.2.53:53"}})
	delete(profile, "log")
	raw, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	mask, err := json.Marshal(f.xdnsMask("udp://192.0.2.53:53"))
	if err != nil {
		t.Fatal(err)
	}
	link := fmt.Sprintf("vless://%s@192.0.2.10:53?encryption=none&security=tls&sni=vpn.example.com&type=kcp&mtu=1350&tti=200&fm=%s#DNS",
		xdnsFixtureID, url.QueryEscape(string(mask)))
	for name, input := range map[string]string{"JSON": string(raw), "link": link} {
		imported, err := ImportClientProfiles(input)
		if err == nil && len(imported.Profiles) > 0 {
			t.Errorf("%s: imported %d XDNS profiles", name, len(imported.Profiles))
		}
	}
}
