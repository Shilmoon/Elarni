package share

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestWindowsElevationOwnsLocalResources(t *testing.T) {
	fixture := func() map[string]any {
		return map[string]any{
			"log": map[string]any{"access": "untrusted-output"},
			"inbounds": []any{map[string]any{"protocol": "tun", "settings": map[string]any{"name": "untrusted", "gateway": []string{"1.2.3.4/8"}}},
				map[string]any{"protocol": "socks", "listen": "127.0.0.1", "port": float64(10890)}},
			"outbounds": []any{map[string]any{"protocol": "vless", "tag": "proxy", "settings": map[string]any{}}},
		}
	}
	encode := func(value any) []byte {
		result, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	config, err := WindowsTunnelConfig(encode(fixture()), "elarni-fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	var result map[string]any
	if json.Unmarshal(config, &result) != nil {
		t.Fatal("bad config")
	}
	tun := result["inbounds"].([]any)[0].(map[string]any)["settings"].(map[string]any)
	owned, err := WindowsRoutes(nil)
	if err != nil {
		t.Fatal(err)
	}
	routes := []string{}
	for _, route := range tun["autoSystemRoutingTable"].([]any) {
		routes = append(routes, route.(string))
	}
	want := []string{}
	for _, route := range owned {
		want = append(want, route.String())
	}
	if tun["name"] != "elarni-fixture" || !slices.Equal(routes, want) ||
		result["log"].(map[string]any)["access"] != nil {
		t.Fatal("caller controlled elevated resources")
	}
	// At 1500 the TUN path cost about 50% more core CPU per Mbps, which caps throughput on a busy 2-vCPU machine.
	if tun["mtu"] != float64(9000) {
		t.Fatalf("Windows TUN MTU %v, want 9000", tun["mtu"])
	}
	// CGNAT is Tailscale's (its firewall drops 100.64/10 from other interfaces) and private
	// ranges are LANs and Docker networks; documentation ranges appear on no real network.
	for _, value := range append(tun["gateway"].([]any), tun["dns"].([]any)...) {
		address := strings.Split(value.(string), "/")[0]
		ip := net.ParseIP(address)
		_, cgnat, _ := net.ParseCIDR("100.64.0.0/10")
		_, testNet, _ := net.ParseCIDR("198.51.100.0/24")
		if ip == nil || cgnat.Contains(ip) || (ip.To4() != nil && (ip.IsPrivate() || !testNet.Contains(ip))) {
			t.Fatalf("TUN address %s can collide with a real network", address)
		}
	}
	for _, override := range []string{"tls", "fakedns"} {
		t.Run("preserve "+override+" sniffing", func(t *testing.T) {
			input := fixture()
			sniffing := map[string]any{"enabled": true, "destOverride": []any{override}, "routeOnly": override != "fakedns"}
			input["inbounds"].([]any)[0].(map[string]any)["sniffing"] = sniffing
			owned, err := WindowsTunnelConfig(encode(input), "elarni-fixture", nil)
			var output map[string]any
			if err != nil || json.Unmarshal(owned, &output) != nil {
				t.Fatal("invalid owned config", err)
			}
			if !reflect.DeepEqual(output["inbounds"].([]any)[0].(map[string]any)["sniffing"], sniffing) {
				t.Fatal("TUN lost domain routing/FakeDNS sniffing")
			}
		})
	}
	authenticated := fixture()
	socks := authenticated["inbounds"].([]any)[1].(map[string]any)
	socks["listen"] = "0.0.0.0"
	socks["settings"] = map[string]any{"auth": "password", "accounts": []any{map[string]any{"user": "fixture", "pass": "fixture-secret"}}}
	secured, err := WindowsTunnelConfig(encode(authenticated), "elarni-fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	var securedConfig map[string]any
	if json.Unmarshal(secured, &securedConfig) != nil {
		t.Fatal("bad authenticated config")
	}
	listener := securedConfig["inbounds"].([]any)[1].(map[string]any)
	if listener["listen"] != "0.0.0.0" || listener["settings"].(map[string]any)["auth"] != "password" {
		t.Fatal("elevation discarded listener authentication")
	}
	for name, mutate := range map[string]func(map[string]any){
		"file logging": func(c map[string]any) {
			c["outbounds"].([]any)[0].(map[string]any)["streamSettings"] = map[string]any{"realitySettings": map[string]any{"masterKeyLog": "private-path"}}
		},
		"certificate file": func(c map[string]any) {
			c["outbounds"].([]any)[0].(map[string]any)["streamSettings"] = map[string]any{"tlsSettings": map[string]any{"certificates": []any{map[string]any{"certificateFile": "private-path"}}}}
		},
		"system hosts":             func(c map[string]any) { c["dns"] = map[string]any{"useSystemHosts": true} },
		"case-folded system hosts": func(c map[string]any) { c["dns"] = map[string]any{"UseSystemHosts": true} },
		"case-folded interface": func(c map[string]any) {
			c["outbounds"].([]any)[0].(map[string]any)["streamSettings"] = map[string]any{"sockopt": map[string]any{"Interface": "eth0"}}
		},
		// Raw setsockopt from a root/elevated helper can bind any device (SO_BINDTODEVICE).
		"custom socket options": func(c map[string]any) {
			c["outbounds"].([]any)[0].(map[string]any)["streamSettings"] = map[string]any{"sockopt": map[string]any{"CustomSockopt": []any{
				map[string]any{"system": "linux", "type": "str", "level": "1", "opt": "25", "value": "eth0"}}}}
		},
		// encoding/json also folds U+017F (long s) to s and U+212A (Kelvin) to k.
		"unicode-folded custom socket options": func(c map[string]any) {
			c["outbounds"].([]any)[0].(map[string]any)["streamSettings"] = map[string]any{"sockopt": map[string]any{"cuſtomSockopt": []any{
				map[string]any{"system": "windows", "type": "int", "level": "65535", "opt": "4", "value": "1"}}}}
		},
		"unicode-folded system hosts": func(c map[string]any) { c["dns"] = map[string]any{"uſeSystemHosts": true} },
		// Sorted after "rules" on re-encoding, it would replace the owned DNS rule.
		"unicode-folded rule list": func(c map[string]any) {
			c["routing"] = map[string]any{"ruleſ": []any{map[string]any{"outboundTag": "proxy"}}}
		},
		"case-folded duplicate key": func(c map[string]any) {
			c["dns"] = map[string]any{"servers": []any{"1.1.1.1"}, "Servers": []any{"localhost"}}
		},
		"routing webhook to a socket": func(c map[string]any) {
			c["routing"] = map[string]any{"rules": []any{map[string]any{"outboundTag": "direct", "webhook": map[string]any{"url": "/var/run/docker.sock:/v1.43/volumes/prune"}}}}
		},
		"routing webhook to a URL": func(c map[string]any) {
			c["routing"] = map[string]any{"rules": []any{map[string]any{"outboundTag": "direct", "Webhook": map[string]any{"url": "http://192.168.1.1/x"}}}}
		},
		"unix transport": func(c map[string]any) {
			c["outbounds"].([]any)[0].(map[string]any)["streamSettings"] = map[string]any{"network": "unix"}
		},
		"external geodata": func(c map[string]any) {
			c["routing"] = map[string]any{"rules": []any{map[string]any{"domain": []string{"ext:private.dat:any"}}}}
		},
		"geodata downloader":    func(c map[string]any) { c["geodata"] = map[string]any{"assets": []any{}} },
		"non-loopback listener": func(c map[string]any) { c["inbounds"].([]any)[1].(map[string]any)["listen"] = "0.0.0.0" },
		"inbound server":        func(c map[string]any) { c["inbounds"].([]any)[1].(map[string]any)["protocol"] = "vless" },
		"dns script":            func(c map[string]any) { c["dns"] = map[string]any{"script": "probe.lua"} },
		"case-folded routing script": func(c map[string]any) {
			c["routing"] = map[string]any{"Script": "probe.lua"}
		},
		"unicode-folded finalmask script": func(c map[string]any) {
			c["outbounds"].([]any)[0].(map[string]any)["streamSettings"] = map[string]any{
				"finalmask": map[string]any{"udp": []any{map[string]any{"type": "noise", "settings": map[string]any{"ſcript": "probe.lua"}}}}}
		},
		"top-level reverse": func(c map[string]any) { c["reverse"] = map[string]any{"bridges": []any{}} },
		"vless settings reverse": func(c map[string]any) {
			c["outbounds"].([]any)[0].(map[string]any)["settings"] = map[string]any{"reverse": map[string]any{"tag": "rev"}}
		},
		"case-folded vless reverse": func(c map[string]any) {
			c["outbounds"].([]any)[0].(map[string]any)["settings"] = map[string]any{"Reverse": map[string]any{"tag": "rev"}}
		},
		"vless vnext user reverse": func(c map[string]any) {
			c["outbounds"].([]any)[0].(map[string]any)["settings"] = map[string]any{
				"vnext": []any{map[string]any{"address": "127.0.0.1", "port": float64(443), "users": []any{map[string]any{"id": "00000000-0000-4000-8000-000000000001", "reverse": map[string]any{"tag": "rev"}}}}}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := fixture()
			mutate(c)
			if _, err := WindowsTunnelConfig(encode(c), "elarni-fixture", nil); err == nil {
				t.Fatal("privileged request accepted")
			}
		})
	}
	t.Run("folded kernel TUN override", func(t *testing.T) {
		c := fixture()
		c["outbounds"] = []any{map[string]any{"protocol": "wireguard", "tag": "proxy", "settings": map[string]any{"nokerneltun": false}}}
		owned, err := WindowsTunnelConfig(encode(c), "elarni-fixture", nil)
		var output map[string]any
		if err != nil || json.Unmarshal(owned, &output) != nil {
			t.Fatal("invalid owned config", err)
		}
		settings := output["outbounds"].([]any)[0].(map[string]any)["settings"]
		if !reflect.DeepEqual(settings, map[string]any{"noKernelTun": true}) {
			t.Fatalf("kernel TUN not forced off: %v", settings)
		}
	})
}

// Xray reads a named geodata file for each ext prefix, negated IP rules and DNS host keys
// included; the elevated core may only use the bundled files.
func TestWindowsElevationRefusesEveryExternalGeodataForm(t *testing.T) {
	config := func(dns, routing map[string]any) []byte {
		result, err := json.Marshal(map[string]any{
			"inbounds": []any{map[string]any{"protocol": "tun", "settings": map[string]any{}},
				map[string]any{"protocol": "socks", "listen": "127.0.0.1", "port": float64(10890)}},
			"outbounds": []any{map[string]any{"protocol": "freedom", "tag": "direct"}},
			"dns":       dns, "routing": routing,
		})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	rule := func(field, value string) map[string]any {
		return map[string]any{"rules": []any{map[string]any{field: []any{value}, "outboundTag": "direct"}}}
	}
	for name, input := range map[string][]byte{
		"ext-site":       config(nil, rule("domain", "ext-site:private.dat:any")),
		"ext-domain":     config(nil, rule("domain", "ext-domain:private.dat:any")),
		"negated ext":    config(nil, rule("ip", "!ext:private.dat:any")),
		"negated ip":     config(nil, rule("ip", "!!ext-ip:private.dat:any")),
		"hosts key":      config(map[string]any{"hosts": map[string]any{"ext:private.dat:any": "192.0.2.1"}}, nil),
		"hosts ext-site": config(map[string]any{"hosts": map[string]any{"ext-site:private.dat:any": "192.0.2.1"}}, nil),
	} {
		if _, err := WindowsTunnelConfig(input, "elarni-fixture", nil); err == nil {
			t.Errorf("%s: external geodata accepted", name)
		}
	}
	for name, input := range map[string][]byte{
		"bundled site":    config(nil, rule("domain", "ext-site:geosite.dat:cn")),
		"bundled negated": config(nil, rule("ip", "!ext-ip:geoip.dat:cn")),
		// Xray reads ext: in an IP rule from the named geoip file; geoip: is its short form.
		"bundled ext ip":      config(nil, rule("ip", "ext:geoip.dat:cn")),
		"bundled ext negated": config(nil, rule("ip", "!ext:geoip.dat:cn")),
		"bundled hosts":       config(map[string]any{"hosts": map[string]any{"ext:geosite.dat:cn": "192.0.2.1"}}, nil),
	} {
		if _, err := WindowsTunnelConfig(input, "elarni-fixture", nil); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Xray's DNS answers only A and AAAA itself. SRV, MX, TXT and other lookups made
// through the TUN must still reach a resolver instead of getting an empty answer.
func TestWindowsTunnelDNSForwardsOtherQueryTypes(t *testing.T) {
	upstream, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	var mu sync.Mutex
	asked := map[dnsmessage.Type]int{}
	go func() {
		packet := make([]byte, 2048)
		for {
			n, peer, err := upstream.ReadFrom(packet)
			if err != nil {
				return
			}
			var query dnsmessage.Message
			if query.Unpack(packet[:n]) != nil || len(query.Questions) != 1 {
				continue
			}
			question := query.Questions[0]
			mu.Lock()
			asked[question.Type]++
			mu.Unlock()
			header := dnsmessage.ResourceHeader{Name: question.Name, Type: question.Type, Class: dnsmessage.ClassINET, TTL: 60}
			reply := dnsmessage.Message{Header: dnsmessage.Header{ID: query.ID, Response: true, RecursionAvailable: true}, Questions: query.Questions}
			switch question.Type {
			case dnsmessage.TypeA:
				reply.Answers = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 7}}}}
			case dnsmessage.TypeTXT:
				reply.Answers = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.TXTResource{TXT: []string{"upstream"}}}}
			case dnsmessage.TypeSRV:
				reply.Answers = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.SRVResource{Port: 5222, Target: dnsmessage.MustNewName("xmpp.example.")}}}
			case dnsmessage.TypeMX:
				reply.Answers = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.MXResource{Pref: 10, MX: dnsmessage.MustNewName("mail.example.")}}}
			}
			if out, err := reply.Pack(); err == nil {
				upstream.WriteTo(out, peer)
			}
		}
	}()
	socksPort, tunPort := trafficPort(t), trafficPort(t)
	input, err := json.Marshal(map[string]any{
		"dns": map[string]any{"tag": "elarni-dns-client", "servers": []any{
			"fakedns", map[string]any{"address": "127.0.0.1", "port": upstream.LocalAddr().(*net.UDPAddr).Port}}},
		"inbounds":  []any{map[string]any{"protocol": "tun"}, map[string]any{"protocol": "socks", "listen": "127.0.0.1", "port": socksPort}},
		"outbounds": []any{map[string]any{"protocol": "freedom", "tag": "direct"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	owned, err := WindowsTunnelConfig(input, "elarni-fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	var profile map[string]any
	if err := json.Unmarshal(owned, &profile); err != nil {
		t.Fatal(err)
	}
	// Creating the adapter needs elevation; a listener with its tag receives what
	// Windows sends to the adapter's DNS address.
	profile["inbounds"].([]any)[0] = map[string]any{"tag": "elarni-tun", "protocol": "dokodemo-door", "listen": "127.0.0.1", "port": tunPort,
		"settings": map[string]any{"address": TunDNS4, "port": 53, "network": "udp"}}
	delete(profile, "fakeDns")
	profile["dns"].(map[string]any)["servers"] = profile["dns"].(map[string]any)["servers"].([]any)[1:]
	_, stop := startTrafficCore(t, profile)
	defer stop()
	conn, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(tunPort)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	lookup := func(qType dnsmessage.Type) dnsmessage.Message {
		t.Helper()
		query := dnsmessage.Message{Header: dnsmessage.Header{ID: uint16(qType), RecursionDesired: true},
			Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("_xmpp._tcp.example."), Type: qType, Class: dnsmessage.ClassINET}}}
		packet, err := query.Pack()
		if err != nil {
			t.Fatal(err)
		}
		for range 3 {
			conn.Write(packet)
			conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			reply := make([]byte, 2048)
			n, err := conn.Read(reply)
			if err != nil {
				continue
			}
			var answer dnsmessage.Message
			if answer.Unpack(reply[:n]) == nil && answer.ID == query.ID {
				return answer
			}
		}
		t.Fatalf("no answer to the %v query", qType)
		return dnsmessage.Message{}
	}
	for _, qType := range []dnsmessage.Type{dnsmessage.TypeTXT, dnsmessage.TypeSRV, dnsmessage.TypeMX, dnsmessage.TypeA} {
		if answer := lookup(qType); answer.RCode != dnsmessage.RCodeSuccess || len(answer.Answers) != 1 {
			t.Errorf("%v: rcode %v with %d answers, want the resolver's answer", qType, answer.RCode, len(answer.Answers))
		}
	}
	// HTTPS records would hand browsers addresses that bypass FakeDNS and A/AAAA policy.
	if answer := lookup(dnsmessage.Type(65)); len(answer.Answers) != 0 {
		t.Errorf("HTTPS record answered with %d records, want none", len(answer.Answers))
	}
	mu.Lock()
	defer mu.Unlock()
	if asked[dnsmessage.Type(65)] != 0 {
		t.Error("HTTPS record query reached the resolver")
	}
}

// Windows retries a truncated answer over TCP; forwarding that retry over UDP
// truncates it again, so large answers never resolve.
func TestWindowsTunnelDNSKeepsTCPQueriesOnTCP(t *testing.T) {
	// A system-chosen UDP port can have its TCP twin taken; trafficPort finds one free for both.
	port := trafficPort(t)
	udp, err := net.ListenPacket("udp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	tcp, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	reply := func(packet []byte, truncated bool) []byte {
		var query dnsmessage.Message
		if query.Unpack(packet) != nil || len(query.Questions) != 1 {
			return nil
		}
		answer := dnsmessage.Message{Header: dnsmessage.Header{ID: query.ID, Response: true, Truncated: truncated}, Questions: query.Questions}
		for i := 0; !truncated && i < 20; i++ {
			answer.Answers = append(answer.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: query.Questions[0].Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 60},
				Body: &dnsmessage.TXTResource{TXT: []string{strings.Repeat("x", 200)}}})
		}
		out, _ := answer.Pack()
		return out
	}
	go func() {
		packet := make([]byte, 65535)
		for {
			n, peer, err := udp.ReadFrom(packet)
			if err != nil {
				return
			}
			udp.WriteTo(reply(packet[:n], true), peer)
		}
	}()
	go func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				var size uint16
				if binary.Read(conn, binary.BigEndian, &size) != nil {
					return
				}
				packet := make([]byte, size)
				if _, err := io.ReadFull(conn, packet); err != nil {
					return
				}
				out := reply(packet, false)
				binary.Write(conn, binary.BigEndian, uint16(len(out)))
				conn.Write(out)
			}()
		}
	}()
	socksPort, tunPort := trafficPort(t), trafficPort(t)
	input, err := json.Marshal(map[string]any{
		"dns":       map[string]any{"tag": "elarni-dns-client", "servers": []any{map[string]any{"address": "127.0.0.1", "port": port}}},
		"inbounds":  []any{map[string]any{"protocol": "tun"}, map[string]any{"protocol": "socks", "listen": "127.0.0.1", "port": socksPort}},
		"outbounds": []any{map[string]any{"protocol": "freedom", "tag": "direct"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	owned, err := WindowsTunnelConfig(input, "elarni-fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	var profile map[string]any
	if err := json.Unmarshal(owned, &profile); err != nil {
		t.Fatal(err)
	}
	profile["inbounds"].([]any)[0] = map[string]any{"tag": "elarni-tun", "protocol": "dokodemo-door", "listen": "127.0.0.1", "port": tunPort,
		"settings": map[string]any{"address": TunDNS4, "port": 53, "network": "tcp,udp"}}
	_, stop := startTrafficCore(t, profile)
	defer stop()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(tunPort)), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(8 * time.Second))
	query, err := (&dnsmessage.Message{Header: dnsmessage.Header{ID: 7, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("big.example."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET}}}).Pack()
	if err != nil {
		t.Fatal(err)
	}
	binary.Write(conn, binary.BigEndian, uint16(len(query)))
	conn.Write(query)
	var size uint16
	if err := binary.Read(conn, binary.BigEndian, &size); err != nil {
		t.Fatal("no TCP DNS reply:", err)
	}
	packet := make([]byte, size)
	if _, err := io.ReadFull(conn, packet); err != nil {
		t.Fatal(err)
	}
	var answer dnsmessage.Message
	if err := answer.Unpack(packet); err != nil {
		t.Fatal(err)
	}
	if answer.Truncated || len(answer.Answers) != 20 {
		t.Errorf("TCP query answered with TC=%v and %d records, want the full answer", answer.Truncated, len(answer.Answers))
	}
}

// recordingResolver is a loopback DNS server, on one port for UDP and TCP, that answers each
// question with answer and records every question it is asked.
type recordingResolver struct {
	port   int
	answer func(dnsmessage.Question) (dnsmessage.RCode, []dnsmessage.Resource)
	mu     sync.Mutex
	asked  []resolverQuestion
}

type resolverQuestion struct {
	network string
	name    string
	qType   dnsmessage.Type
}

func startRecordingResolver(t *testing.T, answer func(dnsmessage.Question) (dnsmessage.RCode, []dnsmessage.Resource)) *recordingResolver {
	t.Helper()
	r := &recordingResolver{port: trafficPort(t), answer: answer}
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(r.port))
	udp, err := net.ListenPacket("udp4", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udp.Close() })
	tcp, err := net.Listen("tcp4", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tcp.Close() })
	go func() {
		packet := make([]byte, 2048)
		for {
			n, peer, err := udp.ReadFrom(packet)
			if err != nil {
				return
			}
			if out := r.reply("udp", packet[:n]); out != nil {
				udp.WriteTo(out, peer)
			}
		}
	}()
	go func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				for {
					var size uint16
					if binary.Read(conn, binary.BigEndian, &size) != nil {
						return
					}
					packet := make([]byte, size)
					if _, err := io.ReadFull(conn, packet); err != nil {
						return
					}
					out := r.reply("tcp", packet)
					if out == nil {
						return
					}
					conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
				}
			}()
		}
	}()
	return r
}

func (r *recordingResolver) reply(network string, packet []byte) []byte {
	var query dnsmessage.Message
	if query.Unpack(packet) != nil || len(query.Questions) != 1 {
		return nil
	}
	question := query.Questions[0]
	r.mu.Lock()
	r.asked = append(r.asked, resolverQuestion{network, question.Name.String(), question.Type})
	r.mu.Unlock()
	rCode, answers := r.answer(question)
	out, err := (&dnsmessage.Message{Header: dnsmessage.Header{ID: query.ID, Response: true, RCode: rCode},
		Questions: query.Questions, Answers: answers}).Pack()
	if err != nil {
		return nil
	}
	return out
}

// times counts the questions for name of type qType asked over network, or over either when network is "".
func (r *recordingResolver) times(network, name string, qType dnsmessage.Type) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	count := 0
	for _, q := range r.asked {
		if (network == "" || q.network == network) && q.name == name && q.qType == qType {
			count++
		}
	}
	return count
}

// exchangeOverUDP sends each query from conn, a UDP socket to the core, and returns the answers by
// ID; a query still unanswered after 2 s is sent again, at most three times in all.
func exchangeOverUDP(t *testing.T, conn net.Conn, queries ...dnsmessage.Message) map[uint16]dnsmessage.Message {
	t.Helper()
	answers := map[uint16]dnsmessage.Message{}
	for range 3 {
		for _, query := range queries {
			if _, answered := answers[query.ID]; answered {
				continue
			}
			packet, err := query.Pack()
			if err != nil {
				t.Fatal(err)
			}
			conn.Write(packet)
		}
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		for len(answers) < len(queries) {
			reply := make([]byte, 2048)
			n, err := conn.Read(reply)
			if err != nil {
				break
			}
			var answer dnsmessage.Message
			if answer.Unpack(reply[:n]) == nil {
				answers[answer.ID] = answer
			}
		}
		if len(answers) == len(queries) {
			break
		}
	}
	return answers
}

// A resolver that the profile gives some domains (a voice server's own zone, a company's) is the
// one that knows their SRV, TXT and other records; the default resolver may not know them at all.
// Xray answers A and AAAA through its DNS, which honours those domains, and forwarded the rest to
// the default resolver, so a TeamSpeak SRV lookup for the server's own zone failed.
func TestWindowsTunnelDNSForwardsANameToItsOwnResolver(t *testing.T) {
	const service, unrelated = "_ts3._udp.voice.test.", "_ts3._udp.other.test."
	scoped := startRecordingResolver(t, func(q dnsmessage.Question) (dnsmessage.RCode, []dnsmessage.Resource) {
		if !strings.HasSuffix(q.Name.String(), ".voice.test.") {
			return dnsmessage.RCodeRefused, nil
		}
		header := dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: dnsmessage.ClassINET, TTL: 60}
		switch q.Type {
		case dnsmessage.TypeA:
			return dnsmessage.RCodeSuccess, []dnsmessage.Resource{{Header: header, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 70}}}}
		case dnsmessage.TypeSRV:
			return dnsmessage.RCodeSuccess, []dnsmessage.Resource{{Header: header,
				Body: &dnsmessage.SRVResource{Port: 9987, Target: dnsmessage.MustNewName("media.voice.test.")}}}
		}
		return dnsmessage.RCodeSuccess, nil
	})
	fallback := startRecordingResolver(t, func(dnsmessage.Question) (dnsmessage.RCode, []dnsmessage.Resource) {
		return dnsmessage.RCodeNameError, nil
	})
	socksPort, tunPort := trafficPort(t), trafficPort(t)
	input, err := json.Marshal(map[string]any{
		"dns": map[string]any{"tag": "elarni-dns-client", "servers": []any{
			map[string]any{"address": "127.0.0.1", "port": scoped.port, "domains": []string{"domain:voice.test"}, "skipFallback": true},
			map[string]any{"address": "127.0.0.1", "port": fallback.port}}},
		"inbounds":  []any{map[string]any{"protocol": "tun"}, map[string]any{"protocol": "socks", "listen": "127.0.0.1", "port": socksPort}},
		"outbounds": []any{map[string]any{"protocol": "freedom", "tag": "direct"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	owned, err := WindowsTunnelConfig(input, "elarni-fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	var profile map[string]any
	if err := json.Unmarshal(owned, &profile); err != nil {
		t.Fatal(err)
	}
	profile["inbounds"].([]any)[0] = map[string]any{"tag": "elarni-tun", "protocol": "dokodemo-door", "listen": "127.0.0.1", "port": tunPort,
		"settings": map[string]any{"address": TunDNS4, "port": 53, "network": "tcp,udp"}}
	_, stop := startTrafficCore(t, profile)
	defer stop()

	query := func(id uint16, name string, qType dnsmessage.Type) dnsmessage.Message {
		return dnsmessage.Message{Header: dnsmessage.Header{ID: id, RecursionDesired: true},
			Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: qType, Class: dnsmessage.ClassINET}}}
	}
	// lookup asks the core from a UDP socket of its own, as a stub resolver does.
	lookup := func(id uint16, name string, qType dnsmessage.Type) (dnsmessage.Message, bool) {
		t.Helper()
		conn, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(tunPort)))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		answer, ok := exchangeOverUDP(t, conn, query(id, name, qType))[id]
		return answer, ok
	}
	isScopedSRV := func(answer dnsmessage.Message) bool {
		if answer.RCode != dnsmessage.RCodeSuccess || len(answer.Answers) != 1 {
			return false
		}
		record, ok := answer.Answers[0].Body.(*dnsmessage.SRVResource)
		return ok && record.Port == 9987 && record.Target.String() == "media.voice.test."
	}

	if answer, ok := lookup(1, service, dnsmessage.TypeSRV); !ok || !isScopedSRV(answer) {
		t.Errorf("SRV %s: answered %t with rcode %v and %d records, want the scoped resolver's record", service, ok, answer.RCode, len(answer.Answers))
	}
	if answer, ok := lookup(2, unrelated, dnsmessage.TypeSRV); !ok || answer.RCode != dnsmessage.RCodeNameError {
		t.Errorf("SRV %s: answered %t with rcode %v, want the fallback resolver's NXDOMAIN", unrelated, ok, answer.RCode)
	}
	if fallback.times("", unrelated, dnsmessage.TypeSRV) == 0 || scoped.times("", unrelated, dnsmessage.TypeSRV) != 0 {
		t.Errorf("SRV %s asked the fallback resolver %d times and the scoped one %d times, want only the fallback",
			unrelated, fallback.times("", unrelated, dnsmessage.TypeSRV), scoped.times("", unrelated, dnsmessage.TypeSRV))
	}
	answer, ok := lookup(3, "media.voice.test.", dnsmessage.TypeA)
	var address [4]byte
	if ok && len(answer.Answers) == 1 {
		if record, isA := answer.Answers[0].Body.(*dnsmessage.AResource); isA {
			address = record.A
		}
	}
	if address != [4]byte{192, 0, 2, 70} {
		t.Errorf("A media.voice.test.: answered %t with rcode %v and %d records, want 192.0.2.70", ok, answer.RCode, len(answer.Answers))
	}

	// One socket is one flow through the core: its queries for both resolvers share it.
	conn, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(tunPort)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	answers := exchangeOverUDP(t, conn, query(11, service, dnsmessage.TypeSRV), query(12, unrelated, dnsmessage.TypeSRV), query(13, service, dnsmessage.TypeSRV))
	for _, id := range []uint16{11, 13} {
		if answer, ok := answers[id]; !ok || !isScopedSRV(answer) {
			t.Errorf("one socket, query %d for SRV %s: answered %t with rcode %v and %d records, want the scoped resolver's record",
				id, service, ok, answer.RCode, len(answer.Answers))
		}
	}
	if answer, ok := answers[12]; !ok || answer.RCode != dnsmessage.RCodeNameError {
		t.Errorf("one socket, query 12 for SRV %s: answered %t with rcode %v, want the fallback resolver's NXDOMAIN", unrelated, ok, answer.RCode)
	}

	// A TCP query, such as Windows' retry of a truncated answer, reaches the scoped resolver over TCP.
	tcp, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(tunPort)), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	tcp.SetDeadline(time.Now().Add(8 * time.Second))
	packet, err := (&dnsmessage.Message{Header: dnsmessage.Header{ID: 21, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(service), Type: dnsmessage.TypeSRV, Class: dnsmessage.ClassINET}}}).Pack()
	if err != nil {
		t.Fatal(err)
	}
	tcp.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(packet))), packet...))
	var size uint16
	if err := binary.Read(tcp, binary.BigEndian, &size); err != nil {
		t.Errorf("SRV %s over TCP: no reply: %v", service, err)
	} else {
		reply := make([]byte, size)
		var answer dnsmessage.Message
		if _, err := io.ReadFull(tcp, reply); err != nil || answer.Unpack(reply) != nil {
			t.Errorf("SRV %s over TCP: the reply of %d bytes does not arrive whole or parse", service, size)
		} else if answer.ID != 21 || !isScopedSRV(answer) {
			t.Errorf("SRV %s over TCP: id %d rcode %v with %d records, want the scoped resolver's record", service, answer.ID, answer.RCode, len(answer.Answers))
		}
	}
	if scoped.times("tcp", service, dnsmessage.TypeSRV) == 0 {
		t.Errorf("SRV %s over TCP never reached the scoped resolver over TCP", service)
	}

	if n := fallback.times("", service, dnsmessage.TypeSRV); n != 0 {
		t.Errorf("SRV %s asked the fallback resolver %d times, want never", service, n)
	}
}

// A resolver that skips fallback serves only its own domains (often a domestic one, outside
// the proxy), so other names' SRV, TXT and the rest must not go to it; the Rust compiler's
// forward target agrees.
func TestWindowsTunnelDNSForwardSkipsDomainOnlyResolvers(t *testing.T) {
	address, port, _ := dnsForwardTarget([]any{
		map[string]any{"address": "77.88.8.8", "domains": []any{"domain:ru"}, "skipFallback": true},
		"https://1.1.1.1/dns-query",
	})
	if address != "1.1.1.1" || port != 53 {
		t.Fatalf("forward target %s:%d, want 1.1.1.1:53", address, port)
	}
}

// #140: the TUN's DNS on Windows and Linux is answered by elarni-windows-dns, not by the
// compiled elarni-dns, so it checks IPv6 exactly when the compiled one does (the IP type
// Automatic).
func TestWindowsTunnelDNSChecksIPv6LikeTheCompiledDNS(t *testing.T) {
	var fixtures map[string]json.RawMessage
	if err := json.Unmarshal(compiledRoutingJSON, &fixtures); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		fixture string
		check   bool
	}{{"tun-profile", true}, {"tun", false}, {"tun-per-app", false}} {
		compiledCheck := false
		for _, item := range compiledRoutingFixture(t, test.fixture)["outbounds"].([]any) {
			if outbound := item.(map[string]any); outbound["tag"] == "elarni-dns" {
				compiledCheck = outbound["settings"].(map[string]any)["checkIPv6"] == true
			}
		}
		if compiledCheck != test.check {
			t.Fatalf("%s: the fixture's elarni-dns checks IPv6 %t, want %t", test.fixture, compiledCheck, test.check)
		}
		config, err := WindowsTunnelConfig(fixtures[test.fixture], "Elarni", nil)
		if err != nil {
			t.Fatal(err)
		}
		var result struct {
			Outbounds []struct {
				Tag      string
				Settings map[string]any
			}
		}
		if err := json.Unmarshal(config, &result); err != nil {
			t.Fatal(err)
		}
		last := result.Outbounds[len(result.Outbounds)-1]
		if last.Tag != "elarni-windows-dns" {
			t.Fatalf("%s: last outbound %s", test.fixture, last.Tag)
		}
		if got := last.Settings["checkIPv6"] == true; got != test.check {
			t.Errorf("%s: elarni-windows-dns checks IPv6 %t, want %t (settings %v)", test.fixture, got, test.check, last.Settings)
		}
	}
}

// A tunnel with rule sets for its backup servers (xray/rule_sets.go) keeps them through the
// elevation boundary, and each gets what the boundary adds to the tunnel's own sections: under
// every rule set the TUN's DNS goes to elarni-windows-dns, with the settings that outbound has
// in the tunnel a server of that rule set starts by itself.
func TestWindowsTunnelCarriesTheRuleSetsOfItsBackups(t *testing.T) {
	var fixtures struct {
		RuleSets struct {
			Combined json.RawMessage `json:"combined"`
			Failover struct {
				Members []struct{ Tag, Set string } `json:"members"`
			} `json:"failover"`
			Alone []json.RawMessage `json:"alone"`
		} `json:"rule-sets"`
	}
	if err := json.Unmarshal(compiledRoutingJSON, &fixtures); err != nil {
		t.Fatal(err)
	}
	fixture := fixtures.RuleSets
	convert := func(raw []byte) map[string]any {
		t.Helper()
		converted, err := WindowsTunnelConfig(raw, "Elarni", nil)
		if err != nil {
			t.Fatal(err)
		}
		var config map[string]any
		if err := json.Unmarshal(converted, &config); err != nil {
			t.Fatal(err)
		}
		return config
	}
	sets := func(config map[string]any) []any {
		return config["elarniRuleSets"].(map[string]any)["sets"].([]any)
	}
	rules := func(routing any) []any { return routing.(map[string]any)["rules"].([]any) }
	// The settings of the outbound that answers the TUN's DNS: the last one.
	tunDNS := func(config map[string]any) any {
		outbounds := config["outbounds"].([]any)
		last := outbounds[len(outbounds)-1].(map[string]any)
		if last["tag"] != "elarni-windows-dns" {
			t.Fatalf("last outbound %v", last["tag"])
		}
		return last["settings"]
	}
	var given map[string]any
	if err := json.Unmarshal(fixture.Combined, &given); err != nil {
		t.Fatal(err)
	}
	// The server a restored tunnel starts on passes through as it is.
	start := map[string]any{"balancer": "elarni-failover", "member": fixture.Failover.Members[2].Tag, "set": fixture.Failover.Members[2].Set}
	given["elarniRuleSets"].(map[string]any)["start"] = start
	raw, err := json.Marshal(given)
	if err != nil {
		t.Fatal(err)
	}
	converted := convert(raw)
	if !reflect.DeepEqual(converted["elarniRuleSets"].(map[string]any)["start"], start) {
		t.Errorf("start %v, want %v", converted["elarniRuleSets"].(map[string]any)["start"], start)
	}
	own := rules(converted["routing"])[0]
	if own.(map[string]any)["outboundTag"] != "elarni-windows-dns" {
		t.Fatalf("the tunnel's first rule %v", own)
	}
	before, after := sets(given), sets(converted)
	if len(after) != len(before) || len(after) < 2 {
		t.Fatalf("%d rule sets of %d", len(after), len(before))
	}
	differ := false
	for index := range after {
		was, set := before[index].(map[string]any), after[index].(map[string]any)
		name := set["name"].(string)
		if !reflect.DeepEqual(rules(set["routing"])[0], own) || !reflect.DeepEqual(rules(set["routing"])[1:], rules(was["routing"])) {
			t.Errorf("%s: its rules are not its own behind the rule for the TUN's DNS", name)
		}
		for _, key := range []string{"name", "members", "dns"} {
			if !reflect.DeepEqual(set[key], was[key]) {
				t.Errorf("%s: %s changed to %v", name, key, set[key])
			}
		}
		member := slices.IndexFunc(fixture.Failover.Members, func(member struct{ Tag, Set string }) bool { return member.Set == name })
		if member < 0 {
			t.Fatalf("no server has the rule set %s", name)
		}
		its := set["dnsOutbounds"].(map[string]any)
		want := tunDNS(convert(fixture.Alone[member]))
		if !reflect.DeepEqual(its["elarni-windows-dns"], want) {
			t.Errorf("%s: the TUN's DNS is answered with %v, in its own tunnel with %v", name, its["elarni-windows-dns"], want)
		}
		differ = differ || !reflect.DeepEqual(want, tunDNS(converted))
		for tag, settings := range was["dnsOutbounds"].(map[string]any) {
			if !reflect.DeepEqual(its[tag], settings) {
				t.Errorf("%s: the settings of %s changed to %v", name, tag, its[tag])
			}
		}
	}
	if !differ {
		t.Error("every rule set answers the TUN's DNS as the tunnel's own rules do: the fixture tells nothing")
	}
}

// What the boundary does to the tunnel's own sections it does to a rule set's, and what it
// refuses there it refuses in a rule set.
func TestWindowsTunnelOwnsTheRuleSetsItCarries(t *testing.T) {
	dnsOut := func(checkIPv6 bool) map[string]any {
		settings := map[string]any{"address": "192.0.2.53"}
		if checkIPv6 {
			settings["checkIPv6"] = true
		}
		return settings
	}
	fixture := func(change func(config, set map[string]any)) []byte {
		set := map[string]any{"name": "other", "members": []any{"backup"},
			"routing": map[string]any{"rules": []any{map[string]any{"type": "field", "network": "tcp,udp", "outboundTag": "backup"}}},
			"dns":     map[string]any{"tag": "dns-in", "servers": []any{"192.0.2.63"}}}
		config := map[string]any{
			"inbounds": []any{map[string]any{"protocol": "tun"}, map[string]any{"protocol": "socks", "listen": "127.0.0.1", "port": float64(10890)}},
			"outbounds": []any{map[string]any{"protocol": "vless", "tag": "proxy", "settings": map[string]any{}},
				map[string]any{"protocol": "vless", "tag": "backup", "settings": map[string]any{}},
				map[string]any{"protocol": "dns", "tag": "dns-out", "settings": dnsOut(false)}},
			"dns":            map[string]any{"tag": "dns-in", "servers": []any{"192.0.2.53"}},
			"routing":        map[string]any{"rules": []any{map[string]any{"type": "field", "network": "tcp,udp", "outboundTag": "proxy"}}},
			"elarniRuleSets": map[string]any{"sets": []any{set}},
		}
		if change != nil {
			change(config, set)
		}
		raw, err := json.Marshal(config)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	settings := func(raw []byte) (own, set map[string]any) {
		t.Helper()
		converted, err := WindowsTunnelConfig(raw, "elarni-fixture", nil)
		if err != nil {
			t.Fatal(err)
		}
		var config struct {
			Outbounds []struct {
				Tag      string
				Settings map[string]any
			}
			Sets struct {
				Sets []struct {
					DNSOutbounds map[string]map[string]any `json:"dnsOutbounds"`
				}
			} `json:"elarniRuleSets"`
		}
		if err := json.Unmarshal(converted, &config); err != nil {
			t.Fatal(err)
		}
		return config.Outbounds[len(config.Outbounds)-1].Settings, config.Sets.Sets[0].DNSOutbounds["elarni-windows-dns"]
	}
	own, set := settings(fixture(nil))
	if own["address"] != "192.0.2.53" || set["address"] != "192.0.2.63" || own["checkIPv6"] != nil || set["checkIPv6"] != nil {
		t.Fatalf("the tunnel answers the TUN's DNS with %v, its rule set with %v", own, set)
	}
	// The TUN's DNS checks IPv6 where the compiled DNS outbound does, under each rule set by
	// the settings that rule set gives it.
	own, set = settings(fixture(func(_, set map[string]any) {
		set["dnsOutbounds"] = map[string]any{"dns-out": dnsOut(true)}
	}))
	if own["checkIPv6"] != nil || set["checkIPv6"] != true {
		t.Errorf("the rule set alone checks IPv6: the tunnel %v, the rule set %v", own, set)
	}
	own, set = settings(fixture(func(config, set map[string]any) {
		config["outbounds"].([]any)[2].(map[string]any)["settings"] = dnsOut(true)
		set["dnsOutbounds"] = map[string]any{"dns-out": dnsOut(false)}
	}))
	if own["checkIPv6"] != true || set["checkIPv6"] != nil {
		t.Errorf("the tunnel alone checks IPv6: the tunnel %v, the rule set %v", own, set)
	}
	// A rule set that keeps the tunnel's settings of the outbound checks as the tunnel does.
	own, set = settings(fixture(func(config, _ map[string]any) {
		config["outbounds"].([]any)[2].(map[string]any)["settings"] = dnsOut(true)
	}))
	if own["checkIPv6"] != true || set["checkIPv6"] != true {
		t.Errorf("both check IPv6: the tunnel %v, the rule set %v", own, set)
	}

	for name, change := range map[string]func(config, set map[string]any){
		"the section is a list":     func(config, _ map[string]any) { config["elarniRuleSets"] = []any{} },
		"the rule sets are no list": func(config, _ map[string]any) { config["elarniRuleSets"] = map[string]any{"sets": map[string]any{}} },
		"a rule set is no object":   func(config, _ map[string]any) { config["elarniRuleSets"] = map[string]any{"sets": []any{"other"}} },
		"no routing":                func(_, set map[string]any) { delete(set, "routing") },
		"routing is no object":      func(_, set map[string]any) { set["routing"] = []any{} },
		"the rules are no list":     func(_, set map[string]any) { set["routing"] = map[string]any{"rules": "all"} },
		"the DNS is no object":      func(_, set map[string]any) { set["dns"] = "192.0.2.63" },
		"no object under an untagged DNS": func(config, set map[string]any) {
			delete(config["dns"].(map[string]any), "tag")
			set["dns"] = "192.0.2.63"
		},
		"a DNS of another tag":        func(_, set map[string]any) { set["dns"].(map[string]any)["tag"] = "dns-other" },
		"a DNS without the tag":       func(_, set map[string]any) { delete(set["dns"].(map[string]any), "tag") },
		"no DNS under a tagged one":   func(_, set map[string]any) { delete(set, "dns") },
		"DNS outbounds are no object": func(_, set map[string]any) { set["dnsOutbounds"] = []any{} },
		"settings for the boundary's": func(_, set map[string]any) { set["dnsOutbounds"] = map[string]any{"elarni-windows-dns": dnsOut(false)} },
		"settings for the forwarder": func(_, set map[string]any) {
			set["dnsOutbounds"] = map[string]any{"elarni-windows-dns-forward": dnsOut(false)}
		},
		"external geodata in its rules": func(_, set map[string]any) {
			set["routing"].(map[string]any)["rules"].([]any)[0].(map[string]any)["domain"] = []any{"ext:custom.dat:tag"}
		},
		"the system's hosts in its DNS": func(_, set map[string]any) { set["dns"].(map[string]any)["useSystemHosts"] = true },
		"an unknown section beside it":  func(config, _ map[string]any) { config["elarniRuleSet"] = map[string]any{} },
	} {
		if _, err := WindowsTunnelConfig(fixture(change), "elarni-fixture", nil); err == nil || err.Error() != "invalid_vpn_config" {
			t.Errorf("%s: %v, want invalid_vpn_config", name, err)
		}
	}
}

func TestWindowsTunnelConfigPolicyAndElevationInvariants(t *testing.T) {
	validPolicyFixture := func() map[string]any {
		return map[string]any{
			"elarniPolicy": map[string]any{
				"version":  1,
				"revision": 7,
				"blockTag": "elarni-policy-block",
			},
			"inbounds": []any{
				map[string]any{"tag": "elarni-tun", "protocol": "tun", "port": 0, "settings": map[string]any{"name": "elarni-tun", "mtu": 1500}},
				map[string]any{"tag": "elarni-socks", "protocol": "socks", "listen": "127.0.0.1", "port": 10890, "settings": map[string]any{"auth": "noauth", "udp": true}},
			},
			"outbounds": []any{
				map[string]any{"tag": "elarni-proxy", "protocol": "vless", "settings": map[string]any{}},
				map[string]any{"tag": "elarni-policy-client-a", "protocol": "vless", "settings": map[string]any{}},
				map[string]any{"tag": "elarni-policy-block", "protocol": "blackhole", "settings": map[string]any{}},
				map[string]any{
					"tag":      "elarni-dns",
					"protocol": "dns",
					"settings": map[string]any{"address": "1.1.1.1", "port": 53, "network": "tcp", "checkIPv6": true},
				},
			},
			"dns": map[string]any{
				"tag":            "elarni-dns-client",
				"servers":        []any{"tcp://1.1.1.1:53"},
				"useSystemHosts": false,
			},
			"routing": map[string]any{
				"domainStrategy": "IPIfNonMatch",
				"balancers": []any{
					map[string]any{
						"tag":      "elarni-policy-group-0",
						"selector": []any{"elarni-exact:elarni-policy-block"},
					},
				},
				"rules": []any{
					map[string]any{
						"type":        "field",
						"domain":      []any{"domain:work.example"},
						"balancerTag": "elarni-policy-group-0",
						"ruleTag":     "elarni-policy-group-rule-0-domain",
					},
				},
			},
			"elarniRuleSets": map[string]any{
				"sets": []any{
					map[string]any{
						"name": "elarni-rules-1",
						"dns": map[string]any{
							"tag":            "elarni-dns-client",
							"servers":        []any{"https://9.9.9.9/dns-query"},
							"useSystemHosts": false,
						},
						"routing": map[string]any{
							"balancers": []any{
								map[string]any{
									"tag":      "elarni-policy-group-0",
									"selector": []any{"elarni-exact:elarni-policy-block"},
								},
							},
							"rules": []any{},
						},
					},
				},
			},
		}
	}
	encode := func(v map[string]any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	// Valid policy-compiled config succeeds and preserves elarniPolicy, managed balancers,
	// TCP DNS forwarding, checkIPv6, and elarniRuleSets DNS settings.
	outRaw, err := WindowsTunnelConfig(encode(validPolicyFixture()), "elarni-policy-tun", nil)
	if err != nil {
		t.Fatalf("WindowsTunnelConfig rejected valid policy config: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(outRaw, &out); err != nil {
		t.Fatal(err)
	}
	if _, ok := out["elarniPolicy"].(map[string]any); !ok {
		t.Fatalf("elarniPolicy marker lost: %v", out["elarniPolicy"])
	}
	obs := out["outbounds"].([]any)
	winDNS := obs[len(obs)-1].(map[string]any)
	if winDNS["tag"] != "elarni-windows-dns" {
		t.Fatalf("last outbound = %v, want elarni-windows-dns", winDNS["tag"])
	}
	winDNSSettings := winDNS["settings"].(map[string]any)
	if winDNSSettings["network"] != "tcp" || winDNSSettings["checkIPv6"] != true || winDNSSettings["address"] != "1.1.1.1" {
		t.Fatalf("unexpected elarni-windows-dns settings: %v", winDNSSettings)
	}

	// Forged / malformed policy markers, invalid balancers, spoofed tags, and useSystemHosts != false must be rejected.
	badCases := map[string]func(cfg map[string]any){
		"boolean elarniPolicy": func(cfg map[string]any) { cfg["elarniPolicy"] = true },
		"wrong version":        func(cfg map[string]any) { cfg["elarniPolicy"].(map[string]any)["version"] = 2 },
		"unknown marker field": func(cfg map[string]any) { cfg["elarniPolicy"].(map[string]any)["extra"] = true },
		"non-reserved blockTag": func(cfg map[string]any) {
			cfg["elarniPolicy"].(map[string]any)["blockTag"] = "block"
		},
		"blockTag not blackhole": func(cfg map[string]any) {
			cfg["outbounds"].([]any)[2].(map[string]any)["protocol"] = "freedom"
		},
		"missing blockTag outbound": func(cfg map[string]any) {
			obs := cfg["outbounds"].([]any)
			cfg["outbounds"] = append(obs[:2], obs[3:]...)
		},
		"managed balancer non-block selector": func(cfg map[string]any) {
			cfg["routing"].(map[string]any)["balancers"].([]any)[0].(map[string]any)["selector"] = []any{"elarni-exact:elarni-policy-client-a"}
		},
		"managed balancer fallbackTag": func(cfg map[string]any) {
			cfg["routing"].(map[string]any)["balancers"].([]any)[0].(map[string]any)["fallbackTag"] = "elarni-proxy"
		},
		"rule set managed balancer bad selector": func(cfg map[string]any) {
			set := cfg["elarniRuleSets"].(map[string]any)["sets"].([]any)[0].(map[string]any)
			set["routing"].(map[string]any)["balancers"].([]any)[0].(map[string]any)["selector"] = []any{"elarni-proxy"}
		},
		"reserved policy tags without elarniPolicy": func(cfg map[string]any) {
			delete(cfg, "elarniPolicy")
		},
		"useSystemHosts true": func(cfg map[string]any) {
			cfg["dns"].(map[string]any)["useSystemHosts"] = true
		},
		"useSystemHosts null": func(cfg map[string]any) {
			cfg["dns"].(map[string]any)["useSystemHosts"] = nil
		},
		"rule targets elarni-windows-dns": func(cfg map[string]any) {
			r := cfg["routing"].(map[string]any)["rules"].([]any)
			cfg["routing"].(map[string]any)["rules"] = append(r, map[string]any{"type": "field", "outboundTag": "elarni-windows-dns"})
		},
		"forbidden policyManifest": func(cfg map[string]any) {
			cfg["policyManifest"] = map[string]any{"version": 1}
		},
		// Round 1 audit (Finding 4): alternate field casing and missing revision.
		"missing elarniPolicy revision": func(cfg map[string]any) {
			delete(cfg["elarniPolicy"].(map[string]any), "revision")
		},
		"managed balancer bad selector via alternate casing": func(cfg map[string]any) {
			delete(cfg["routing"].(map[string]any), "balancers")
			cfg["routing"].(map[string]any)["Balancers"] = []any{map[string]any{
				"Tag":      "elarni-policy-group-0",
				"Selector": []any{"elarni-exact:elarni-policy-client-a"},
			}}
		},
		"rule set managed balancer bad selector via alternate casing": func(cfg map[string]any) {
			set := cfg["elarniRuleSets"].(map[string]any)["sets"].([]any)[0].(map[string]any)
			delete(set["routing"].(map[string]any), "balancers")
			set["routing"].(map[string]any)["Balancers"] = []any{map[string]any{
				"Tag":      "elarni-policy-group-0",
				"Selector": []any{"elarni-proxy"},
			}}
		},
		"rule targets elarni-windows-dns via alternate OutboundTag casing": func(cfg map[string]any) {
			r := cfg["routing"].(map[string]any)["rules"].([]any)
			cfg["routing"].(map[string]any)["rules"] = append(r, map[string]any{"type": "field", "OutboundTag": "elarni-windows-dns"})
		},
		"rule targets elarni-windows-dns-forward via alternate Rules casing": func(cfg map[string]any) {
			delete(cfg["routing"].(map[string]any), "rules")
			cfg["routing"].(map[string]any)["Rules"] = []any{map[string]any{"type": "field", "outboundTag": "elarni-windows-dns-forward"}}
		},
		// Round 2 audit (Finding 4): ordinary balancers and outbounds must never target reserved Windows DNS helpers.
		"ordinary balancer exact selector targets elarni-windows-dns-forward": func(cfg map[string]any) {
			bals := cfg["routing"].(map[string]any)["balancers"].([]any)
			cfg["routing"].(map[string]any)["balancers"] = append(bals, map[string]any{
				"Tag":      "other",
				"Selector": []any{"elarni-exact:elarni-windows-dns-forward"},
			})
			r := cfg["routing"].(map[string]any)["rules"].([]any)
			cfg["routing"].(map[string]any)["rules"] = append(r, map[string]any{"type": "field", "balancerTag": "other"})
		},
		"ordinary balancer exact selector targets elarni-windows-dns": func(cfg map[string]any) {
			bals := cfg["routing"].(map[string]any)["balancers"].([]any)
			cfg["routing"].(map[string]any)["balancers"] = append(bals, map[string]any{
				"tag":      "other",
				"selector": []any{"elarni-exact:elarni-windows-dns"},
			})
		},
		"ordinary balancer prefix selector matches elarni-windows-dns": func(cfg map[string]any) {
			bals := cfg["routing"].(map[string]any)["balancers"].([]any)
			cfg["routing"].(map[string]any)["balancers"] = append(bals, map[string]any{
				"tag":      "other",
				"selector": []any{"elarni-windows"},
			})
		},
		"ordinary balancer empty prefix selector matches elarni-windows-dns": func(cfg map[string]any) {
			bals := cfg["routing"].(map[string]any)["balancers"].([]any)
			cfg["routing"].(map[string]any)["balancers"] = append(bals, map[string]any{
				"tag":      "other",
				"selector": []any{""},
			})
		},
		"ordinary balancer string selector targets elarni-windows-dns-forward": func(cfg map[string]any) {
			bals := cfg["routing"].(map[string]any)["balancers"].([]any)
			cfg["routing"].(map[string]any)["balancers"] = append(bals, map[string]any{
				"tag":      "other",
				"selector": "elarni-exact:elarni-windows-dns-forward",
			})
		},
		"ordinary balancer comma-separated string selector targets elarni-windows-dns-forward": func(cfg map[string]any) {
			bals := cfg["routing"].(map[string]any)["balancers"].([]any)
			cfg["routing"].(map[string]any)["balancers"] = append(bals, map[string]any{
				"tag":      "other",
				"selector": "unmatched,elarni-exact:elarni-windows-dns-forward",
			})
			r := cfg["routing"].(map[string]any)["rules"].([]any)
			cfg["routing"].(map[string]any)["rules"] = append(r, map[string]any{"type": "field", "balancerTag": "other"})
		},
		"ordinary balancer comma-separated trailing empty selector matches elarni-windows-dns": func(cfg map[string]any) {
			bals := cfg["routing"].(map[string]any)["balancers"].([]any)
			cfg["routing"].(map[string]any)["balancers"] = append(bals, map[string]any{
				"tag":      "other",
				"selector": "elarni-exact:elarni-proxy,",
			})
		},
		"rule set ordinary balancer comma-separated string selector targets elarni-windows-dns-forward": func(cfg map[string]any) {
			set := cfg["elarniRuleSets"].(map[string]any)["sets"].([]any)[0].(map[string]any)
			bals := set["routing"].(map[string]any)["balancers"].([]any)
			set["routing"].(map[string]any)["balancers"] = append(bals, map[string]any{
				"tag":      "other",
				"selector": "unmatched,elarni-exact:elarni-windows-dns-forward",
			})
		},
		"ordinary balancer fallbackTag targets elarni-windows-dns-forward": func(cfg map[string]any) {
			bals := cfg["routing"].(map[string]any)["balancers"].([]any)
			cfg["routing"].(map[string]any)["balancers"] = append(bals, map[string]any{
				"tag":         "other",
				"selector":    []any{"elarni-exact:elarni-proxy"},
				"fallbackTag": "elarni-windows-dns-forward",
			})
		},
		"rule set ordinary balancer targets elarni-windows-dns-forward": func(cfg map[string]any) {
			set := cfg["elarniRuleSets"].(map[string]any)["sets"].([]any)[0].(map[string]any)
			bals := set["routing"].(map[string]any)["balancers"].([]any)
			set["routing"].(map[string]any)["balancers"] = append(bals, map[string]any{
				"tag":      "other",
				"selector": []any{"elarni-exact:elarni-windows-dns-forward"},
			})
		},
		"outbound dialerProxy targets elarni-windows-dns-forward": func(cfg map[string]any) {
			obs := cfg["outbounds"].([]any)
			obs[0].(map[string]any)["streamSettings"] = map[string]any{
				"sockopt": map[string]any{"dialerProxy": "elarni-windows-dns-forward"},
			}
		},
		"outbound proxySettings.tag targets elarni-windows-dns": func(cfg map[string]any) {
			obs := cfg["outbounds"].([]any)
			obs[0].(map[string]any)["proxySettings"] = map[string]any{
				"tag": "elarni-windows-dns",
			}
		},
	}
	for name, mutate := range badCases {
		cfg := validPolicyFixture()
		mutate(cfg)
		if _, err := WindowsTunnelConfig(encode(cfg), "elarni-policy-tun", nil); err == nil || err.Error() != "invalid_vpn_config" {
			t.Errorf("%s: got err=%v, want invalid_vpn_config", name, err)
		}
	}

	// Non-policy config (no elarniPolicy) must ALSO reject ordinary balancers targeting reserved Windows DNS tags.
	t.Run("non-policy ordinary balancer targets elarni-windows-dns-forward", func(t *testing.T) {
		nonPolicy := map[string]any{
			"inbounds": []any{
				map[string]any{"tag": "elarni-tun", "protocol": "tun", "port": 0},
				map[string]any{"tag": "elarni-socks", "protocol": "socks", "listen": "127.0.0.1", "port": 10890},
			},
			"outbounds": []any{
				map[string]any{"tag": "elarni-proxy", "protocol": "vless", "settings": map[string]any{"address": "198.51.100.1", "port": 443, "id": "00000000-0000-4000-8000-000000000001"}},
				map[string]any{"tag": "elarni-direct", "protocol": "freedom"},
			},
			"dns": map[string]any{"tag": "elarni-dns-client", "useSystemHosts": false, "servers": []any{"192.0.2.53"}},
			"routing": map[string]any{
				"balancers": []any{map[string]any{"Tag": "other", "Selector": []any{"elarni-exact:elarni-windows-dns-forward"}}},
				"rules":     []any{map[string]any{"type": "field", "balancerTag": "other"}},
			},
		}
		if _, err := WindowsTunnelConfig(encode(nonPolicy), "elarni-nonpolicy-tun", nil); err == nil || err.Error() != "invalid_vpn_config" {
			t.Fatalf("non-policy reserved-DNS balancer: got err=%v, want invalid_vpn_config", err)
		}
	})

	// Round 1 audit (Finding 3): named-DoH-only config must never invent 1.1.1.1:53 in
	// WindowsTunnelConfig (main outbound or elarniRuleSets); non-A/AAAA (TXT/HTTPS/SVCB) return empty.
	t.Run("named DoH never invents 1.1.1.1:53 and returns TXT empty", func(t *testing.T) {
		cfg := validPolicyFixture()
		cfg["dns"].(map[string]any)["servers"] = []any{"https://dns.example/dns-query"}
		set := cfg["elarniRuleSets"].(map[string]any)["sets"].([]any)[0].(map[string]any)
		set["dns"].(map[string]any)["servers"] = []any{"https://dns.example/dns-query"}
		rawNamed, err := WindowsTunnelConfig(encode(cfg), "elarni-policy-tun", nil)
		if err != nil {
			t.Fatalf("WindowsTunnelConfig rejected named-DoH policy config: %v", err)
		}
		var outNamed map[string]any
		if err := json.Unmarshal(rawNamed, &outNamed); err != nil {
			t.Fatal(err)
		}
		obsNamed := outNamed["outbounds"].([]any)
		winDNSNamed := obsNamed[len(obsNamed)-1].(map[string]any)["settings"].(map[string]any)
		if _, hasAddr := winDNSNamed["address"]; hasAddr {
			t.Fatalf("named DoH invented forwarding address: %v", winDNSNamed)
		}
		wantRules := []any{
			map[string]any{"action": "hijack", "qType": "1,28"},
			map[string]any{"action": "return"},
		}
		if !reflect.DeepEqual(winDNSNamed["rules"], wantRules) {
			t.Fatalf("named DoH elarni-windows-dns rules = %v, want %v", winDNSNamed["rules"], wantRules)
		}
		setNamed := outNamed["elarniRuleSets"].(map[string]any)["sets"].([]any)[0].(map[string]any)
		setWinDNS := setNamed["dnsOutbounds"].(map[string]any)["elarni-windows-dns"].(map[string]any)
		if _, hasAddr := setWinDNS["address"]; hasAddr || !reflect.DeepEqual(setWinDNS["rules"], wantRules) {
			t.Fatalf("named DoH ruleSet elarni-windows-dns = %v, want no address and return rules", setWinDNS)
		}

		// Start a real Xray core with the resulting elarni-windows-dns settings and verify TXT
		// returns empty NOERROR without attempting any upstream dial to 1.1.1.1:53.
		tunPort := trafficPort(t)
		socksPort := trafficPort(t)
		liveCfg := map[string]any{
			"log": map[string]any{"loglevel": "none"},
			"inbounds": []any{
				map[string]any{
					"tag":      "elarni-tun",
					"protocol": "dokodemo-door",
					"listen":   "127.0.0.1",
					"port":     tunPort,
					"settings": map[string]any{"address": TunDNS4, "port": 53, "network": "udp"},
				},
				map[string]any{"tag": "elarni-socks", "protocol": "socks", "listen": "127.0.0.1", "port": socksPort},
			},
			"outbounds": []any{
				map[string]any{"tag": "elarni-block", "protocol": "blackhole"},
				map[string]any{"tag": "elarni-windows-dns-forward", "protocol": "loopback", "settings": map[string]any{"inboundTag": "elarni-dns-client"}},
				map[string]any{
					"tag":            "elarni-windows-dns",
					"protocol":       "dns",
					"streamSettings": map[string]any{"sockopt": map[string]any{"dialerProxy": "elarni-windows-dns-forward"}},
					"settings":       winDNSNamed,
				},
			},
			"dns": map[string]any{
				"tag":            "elarni-dns-client",
				"useSystemHosts": false,
				"servers":        []any{"https://dns.example/dns-query"},
			},
			"routing": map[string]any{
				"rules": []any{
					map[string]any{"type": "field", "inboundTag": []string{"elarni-tun"}, "port": "53", "network": "tcp,udp", "outboundTag": "elarni-windows-dns"},
				},
			},
		}
		_, stop := startTrafficCore(t, liveCfg)
		defer stop()
		conn, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(tunPort)))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		q := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: 77, RecursionDesired: true},
			Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("named-doh.example."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET}},
		}
		pkt, err := q.Pack()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write(pkt); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 2048)
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("TXT over named-DoH-only WindowsTunnelConfig failed: %v", err)
		}
		var ans dnsmessage.Message
		if err := ans.Unpack(buf[:n]); err != nil {
			t.Fatal(err)
		}
		if ans.ID != 77 || ans.RCode != dnsmessage.RCodeSuccess || len(ans.Answers) != 0 {
			t.Fatalf("TXT reply = id %d rcode %v answers %d, want empty NOERROR", ans.ID, ans.RCode, len(ans.Answers))
		}
	})
}

func TestWindowsTunnelConfigPostTunDNSBudgetRecheck(t *testing.T) {
	makeCfg := func(outboundCount int, withPolicy bool, extraPad int) []byte {
		outbounds := make([]any, 0, outboundCount)
		for i := range outboundCount {
			tag := fmt.Sprintf("out-%d", i)
			if withPolicy && i == 0 {
				tag = "elarni-policy-block"
			}
			outbounds = append(outbounds, map[string]any{
				"tag":      tag,
				"protocol": "blackhole",
			})
		}
		cfg := map[string]any{
			"inbounds": []any{
				map[string]any{"protocol": "tun", "settings": map[string]any{}},
				map[string]any{"protocol": "socks", "listen": "127.0.0.1", "port": float64(10890)},
			},
			"outbounds": outbounds,
		}
		if withPolicy {
			cfg["elarniPolicy"] = map[string]any{"version": 1, "revision": 1, "blockTag": "elarni-policy-block"}
		}
		if extraPad > 0 {
			ruleTag := "out-0"
			if withPolicy {
				ruleTag = "elarni-policy-block"
			}
			cfg["routing"] = map[string]any{
				"rules": []any{
					map[string]any{"type": "field", "domain": []any{strings.Repeat("a", extraPad)}, "outboundTag": ruleTag},
				},
			}
		}
		raw, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	// 1022 caller outbounds + 2 inserted TUN DNS outbounds == MaxTunnelOutbounds (1024): allowed.
	if _, err := WindowsTunnelConfig(makeCfg(MaxTunnelOutbounds-2, true, 0), "elarni-fixture", nil); err != nil {
		t.Fatalf("1022 outbounds + 2 TUN DNS rejected: %v", err)
	}
	// 1023 caller outbounds + 2 inserted TUN DNS outbounds == 1025 > 1024: policy_budget_exceeded.
	if _, err := WindowsTunnelConfig(makeCfg(MaxTunnelOutbounds-1, true, 0), "elarni-fixture", nil); !errors.Is(err, ErrTunnelBudgetExceeded) {
		t.Fatalf("policy 1023 outbounds err = %v, want ErrTunnelBudgetExceeded", err)
	}
	// An ordinary config is held to the cap as it comes, not with the TUN's DNS in it.
	if _, err := WindowsTunnelConfig(makeCfg(MaxTunnelOutbounds, false, 0), "elarni-fixture", nil); err != nil {
		t.Fatalf("ordinary 1024 outbounds rejected: %v", err)
	}
	if _, err := WindowsTunnelConfig(makeCfg(MaxTunnelOutbounds+1, false, 0), "elarni-fixture", nil); err == nil || err.Error() != "invalid_vpn_config" {
		t.Fatalf("ordinary 1025 outbounds err = %v, want invalid_vpn_config", err)
	}
	// Serialized size under 8 MiB before TUN DNS insertion that crosses MaxTunnelConfigBytes
	// after TUN DNS helper insertion fails closed with ErrTunnelBudgetExceeded; an ordinary config may cross it.
	policyNearCap := makeCfg(2, true, MaxTunnelConfigBytes-512)
	if len(policyNearCap) > MaxTunnelConfigBytes {
		t.Fatalf("test fixture already exceeds MaxTunnelConfigBytes before TUN insertion: %d", len(policyNearCap))
	}
	if _, err := WindowsTunnelConfig(policyNearCap, "elarni-fixture", nil); !errors.Is(err, ErrTunnelBudgetExceeded) {
		t.Fatalf("policy oversized post-TUN-DNS err = %v, want ErrTunnelBudgetExceeded", err)
	}
	legacyNearCap := makeCfg(2, false, MaxTunnelConfigBytes-512)
	if len(legacyNearCap) > MaxTunnelConfigBytes {
		t.Fatalf("legacy fixture already exceeds MaxTunnelConfigBytes before TUN insertion: %d", len(legacyNearCap))
	}
	if _, err := WindowsTunnelConfig(legacyNearCap, "elarni-fixture", nil); err != nil {
		t.Fatalf("ordinary config near the cap rejected: %v", err)
	}
}

// The elevated helper is an admission boundary of its own: a tunnel request that carries the
// XDNS mask is refused there, under every spelling Xray reads, before an adapter, a route or a
// socket exists, whatever the provider grammar accepts. The same request without the mask
// starts, so the mask alone is refused. A helper built before XDNS refuses it the same way:
// this check predates the mask.
func TestWindowsElevationRefusesAnXDNSCarrier(t *testing.T) {
	// request is a case's profile as the app hands it to the helper: the tunnel's two inbounds
	// beside the profile's outbounds, routing and DNS.
	request := func(t *testing.T, raw string) map[string]any {
		t.Helper()
		var profile map[string]any
		if err := json.Unmarshal(xdnsCaseProfile(raw), &profile); err != nil {
			t.Fatal(err)
		}
		config := map[string]any{
			"inbounds": []any{map[string]any{"protocol": "tun"},
				map[string]any{"protocol": "socks", "listen": "127.0.0.1", "port": float64(10890)}},
			"outbounds": profile["outbounds"],
		}
		for _, key := range []string{"routing", "dns"} {
			if section, ok := profile[key]; ok {
				config[key] = section
			}
		}
		return config
	}
	stream := func(outbound any) map[string]any {
		return outbound.(map[string]any)["streamSettings"].(map[string]any)
	}
	// strip takes the XDNS mask out of every outbound and returns the first one's.
	strip := func(config map[string]any) (mask any) {
		for _, outbound := range config["outbounds"].([]any) {
			if settings, ok := outbound.(map[string]any)["streamSettings"].(map[string]any); ok {
				if found, ok := settings["finalmask"]; ok && mask == nil {
					mask = found
				}
				delete(settings, "finalmask")
			}
		}
		return mask
	}
	encode := func(t *testing.T, config map[string]any) []byte {
		t.Helper()
		raw, err := json.Marshal(config)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	accepted := 0
	for _, c := range xdnsCases(t) {
		if !c.Accept {
			continue
		}
		accepted++
		t.Run(c.Name, func(t *testing.T) {
			if _, err := WindowsTunnelConfig(encode(t, request(t, c.Raw)), "elarni-fixture", nil); err == nil || err.Error() != "invalid_vpn_config" {
				t.Errorf("a request the grammar accepts: %v, want invalid_vpn_config", err)
			}
			plain := request(t, c.Raw)
			if strip(plain) == nil {
				t.Fatal("the case has no XDNS mask to take out")
			}
			if _, err := WindowsTunnelConfig(encode(t, plain), "elarni-fixture", nil); err != nil {
				t.Errorf("the same request without the mask: %v", err)
			}
		})
	}
	if accepted == 0 {
		t.Fatal("the corpus has no accepted case")
	}

	var exampleA string
	for _, c := range xdnsCases(t) {
		if c.Name == "accept: example A" {
			exampleA = c.Raw
		}
	}
	if exampleA == "" {
		t.Fatal("example A is not in the corpus")
	}
	// Each form puts example A's mask back somewhere Xray reads it.
	for name, place := range map[string]func(config map[string]any, mask map[string]any){
		"a capitalized key": func(c map[string]any, mask map[string]any) { stream(c["outbounds"].([]any)[0])["FinalMask"] = mask },
		// encoding/json also folds U+017F (long s) to s.
		"a unicode-folded key": func(c map[string]any, mask map[string]any) { stream(c["outbounds"].([]any)[0])["finalmaſk"] = mask },
		"the type in upper case": func(c map[string]any, mask map[string]any) {
			mask["udp"].([]any)[0].(map[string]any)["type"] = "XDNS"
			stream(c["outbounds"].([]any)[0])["finalmask"] = mask
		},
		"a capitalized type key": func(c map[string]any, mask map[string]any) {
			entry := mask["udp"].([]any)[0].(map[string]any)
			entry["Type"] = entry["type"]
			delete(entry, "type")
			stream(c["outbounds"].([]any)[0])["finalmask"] = mask
		},
		"after another UDP mask": func(c map[string]any, mask map[string]any) {
			mask["udp"] = append([]any{map[string]any{"type": "noise", "settings": map[string]any{}}}, mask["udp"].([]any)...)
			stream(c["outbounds"].([]any)[0])["finalmask"] = mask
		},
		"on a second outbound": func(c map[string]any, mask map[string]any) {
			backup := map[string]any{"tag": "backup", "protocol": "vless", "settings": map[string]any{},
				"streamSettings": map[string]any{"network": "kcp", "finalmask": mask}}
			c["outbounds"] = append(c["outbounds"].([]any), backup)
		},
		"on the hop a dialer proxy takes": func(c map[string]any, mask map[string]any) {
			hop := map[string]any{"tag": "hop", "protocol": "vless", "settings": map[string]any{},
				"streamSettings": map[string]any{"network": "kcp", "finalmask": mask}}
			stream(c["outbounds"].([]any)[0])["sockopt"] = map[string]any{"dialerProxy": "hop"}
			c["outbounds"] = append(c["outbounds"].([]any), hop)
		},
	} {
		t.Run(name, func(t *testing.T) {
			config := request(t, exampleA)
			mask, _ := strip(config).(map[string]any)
			if mask == nil {
				t.Fatal("example A has no XDNS mask")
			}
			if _, err := WindowsTunnelConfig(encode(t, config), "elarni-fixture", nil); err != nil {
				t.Fatalf("the request without the mask: %v", err)
			}
			place(config, mask)
			if _, err := WindowsTunnelConfig(encode(t, config), "elarni-fixture", nil); err == nil || err.Error() != "invalid_vpn_config" {
				t.Errorf("%v, want invalid_vpn_config", err)
			}
		})
	}
}
