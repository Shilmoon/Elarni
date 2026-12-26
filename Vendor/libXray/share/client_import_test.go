package share

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/kcp"
)

// Xray refuses a VLESS or Trojan server without TLS, REALITY or VLESS encryption unless its
// address is private. The import said only "unsupported", which sent the user to look for
// another format; it names the reason.
func TestImportNamesAnUnencryptedPublicServer(t *testing.T) {
	const id = "00000000-0000-4000-8000-000000000001"
	for _, link := range []string{
		"vless://" + id + "@8.8.8.8:443?encryption=none&type=tcp&security=none#Plain",
		"vless://" + id + "@dns.google:443?encryption=none#Plain",
		"trojan://pw@8.8.8.8:443?security=none#Plain",
	} {
		if _, err := ImportClientProfiles(link); !errors.Is(err, ErrUnencryptedServer) || err.Error() != "unencrypted_server" {
			t.Errorf("%s: %v", link, err)
		}
	}
	// The same server as an Xray profile.
	profile := `{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"8.8.8.8","port":443,"users":[{"id":"` + id + `","encryption":"none"}]}]}}]}`
	if _, err := ImportClientProfiles(profile); !errors.Is(err, ErrUnencryptedServer) {
		t.Errorf("Xray profile: %v", err)
	}
	// The same server in a Clash file, which named only "invalid Clash client settings".
	if _, err := ImportClientProfiles("proxies:\n  - {name: Plain, type: vless, server: 8.8.8.8, port: 443, uuid: " + id + "}\n"); !errors.Is(err, ErrUnencryptedServer) {
		t.Errorf("Clash profile: %v", err)
	}
	// A private address, and a public one with TLS, import as before.
	for _, link := range []string{
		"vless://" + id + "@10.0.0.1:443?encryption=none&security=none#Lan",
		"vless://" + id + "@8.8.8.8:443?encryption=none&security=tls&sni=plain.example#Tls",
	} {
		if result, err := ImportClientProfiles(link); err != nil || len(result.Profiles) != 1 {
			t.Errorf("%s: %v", link, err)
		}
	}
	// The reason is the import's only when it is every member's: other broken lines are not servers without encryption.
	plain := "vless://" + id + "@8.8.8.8:443?encryption=none&type=tcp&security=none#Plain"
	if _, err := ImportClientProfiles(plain + "\n" + strings.Replace(plain, "8.8.8.8", "8.8.4.4", 1)); !errors.Is(err, ErrUnencryptedServer) {
		t.Errorf("two unencrypted servers: %v", err)
	}
	if _, err := ImportClientProfiles(plain + "\nvless://broken\nnot a link"); err == nil || errors.Is(err, ErrUnencryptedServer) {
		t.Errorf("an unencrypted server among broken lines: %v", err)
	}
	// After one, another member's error is the file's: a Clash file's names Clash, which macOS matches on.
	if _, err := ImportClientProfiles("proxies:\n  - {name: Plain, type: vless, server: 8.8.8.8, port: 443, uuid: " + id + "}\n  - {name: Bad, type: snell, server: 127.0.0.1, port: 1080}\n"); err == nil || errors.Is(err, ErrUnencryptedServer) || err.Error() != "unsupported Clash proxy type snell" {
		t.Errorf("an unencrypted server before a refused Clash proxy: %v", err)
	}
	// Among servers that import it is skipped like any other.
	result, err := ImportClientProfiles("trojan://pw@127.0.0.1:443#Kept\ntrojan://pw@8.8.8.8:443?security=none#Plain")
	if err != nil || len(result.Profiles) != 1 || result.SkippedCount != 1 {
		t.Fatalf("mixed feed: %+v %v", result, err)
	}
}

// One unsupported line used to cost the user every server of the subscription: a member that
// cannot be imported is now skipped and reported, and the rest import.
func TestImportSkipsMembersItCannotImport(t *testing.T) {
	const id = "00000000-0000-4000-8000-000000000001"
	feed := strings.Join([]string{
		"vless://" + id + "@127.0.0.1:443?encryption=none#Kept",
		"vless://broken#Broken%20one",
		"unknown://broken",
		"VLESS://" + id + "@127.0.0.1:0?encryption=none#" + strings.Repeat("n", 129),
		"NOT A LINK",
		"wireguard://short@127.0.0.1:51820#wg",
		"x_y://broken#a%0Ab",
		"trojan://pw@127.0.0.1:443#Second",
	}, "\n")
	for _, input := range []string{feed, base64.StdEncoding.EncodeToString([]byte(feed))} {
		result, err := ImportClientProfiles(input)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, profile := range result.Profiles {
			names = append(names, profile.Name)
		}
		if !slices.Equal(names, []string{"Kept", "Second"}) {
			t.Fatalf("imported %v", names)
		}
		want := []SkippedProfile{{Name: "Broken one", Kind: "vless"}, {Kind: "unknown"}, {Kind: "vless"}, {Kind: "link"},
			{Name: "wg", Kind: "wireguard"}, {Kind: "link"}}
		if !reflect.DeepEqual(result.Skipped, want) || result.SkippedCount != len(want) {
			t.Fatalf("skipped %+v (%d), want %+v", result.Skipped, result.SkippedCount, want)
		}
		encoded, err := json.Marshal(result)
		if err != nil || !bytes.Contains(encoded, []byte(`"skipped":[{"name":"Broken one","kind":"vless"},{"kind":"unknown"}`)) ||
			!bytes.Contains(encoded, []byte(`"skippedCount":6`)) {
			t.Fatalf("result JSON %s (%v)", encoded, err)
		}
	}
	// A feed with nothing to skip reports nothing.
	result, err := ImportClientProfiles("trojan://pw@127.0.0.1:443#One")
	if encoded, _ := json.Marshal(result); err != nil || bytes.Contains(encoded, []byte("skipped")) {
		t.Fatalf("clean feed reported skips: %s (%v)", encoded, err)
	}
}

// The report lists the first 32 skipped members and counts them all.
func TestImportReportsAtMost32SkippedMembers(t *testing.T) {
	lines := []string{"trojan://pw@127.0.0.1:443#Kept"}
	for i := range 40 {
		lines = append(lines, fmt.Sprintf("vless://broken#bad%d", i))
	}
	result, err := ImportClientProfiles(strings.Join(lines, "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Profiles) != 1 || len(result.Skipped) != 32 || result.SkippedCount != 40 || result.Skipped[31].Name != "bad31" {
		t.Fatalf("%d profiles, %d listed, %d counted", len(result.Profiles), len(result.Skipped), result.SkippedCount)
	}
}

// With nothing left to import, the first skipped member's error is the import's error, so a single
// bad link keeps the error it always had.
func TestImportWithNothingLeftKeepsTheFirstError(t *testing.T) {
	for input, want := range map[string]string{
		"vless://broken":                         "invalid or unsupported client link on line 1",
		"vless://%zz":                            "invalid client link on line 1",
		"# comment\nvless://broken\nunknown://x": "invalid or unsupported client link on line 2",
		`[null]`:                                 "profile 1 is not an object",
		`[null, {"outbounds":[{"protocol":"vless","settings":{"vnext":[null]}}]}]`: "profile 1 is not an object",
	} {
		if result, err := ImportClientProfiles(input); err == nil || err.Error() != want {
			t.Errorf("%q: %v (%+v), want %q", input, err, result, want)
		}
	}
	if _, err := ImportClientProfiles("wireguard://short@127.0.0.1:51820"); err == nil || !strings.HasPrefix(err.Error(), "invalid WireGuard or AmneziaWG link on line 1: ") {
		t.Errorf("WireGuard link: %v", err)
	}
	for _, input := range []string{"", "# only a comment", "[]"} {
		if _, err := ImportClientProfiles(input); err == nil {
			t.Errorf("%q imported", input)
		}
	}
}

func TestImportSkipsXrayArrayMembersItCannotImport(t *testing.T) {
	const valid = `{"remarks":"Kept","outbounds":[{"protocol":"vless","settings":{"address":"127.0.0.1","port":443,"id":"00000000-0000-4000-8000-000000000001","encryption":"none"}}]}`
	invalid := `{"remarks":"Broken","outbounds":[{"protocol":"vless","settings":{"vnext":[null]}}]}`
	unnamed := `{"outbounds":[{"protocol":"socks","settings":{"address":"127.0.0.1"}}]}`
	result, err := ImportClientProfiles("[" + strings.Join([]string{valid, "null", invalid, "5", unnamed, `{"name":"Named","protocol":"vless"}`}, ",") + "]")
	if err != nil {
		t.Fatal(err)
	}
	want := []SkippedProfile{{Kind: "xray"}, {Name: "Broken", Kind: "xray"}, {Kind: "xray"}, {Kind: "xray"}, {Name: "Named", Kind: "xray"}}
	if len(result.Profiles) != 1 || result.Profiles[0].Name != "Kept" || !reflect.DeepEqual(result.Skipped, want) || result.SkippedCount != 5 {
		t.Fatalf("profiles %+v, skipped %+v (%d)", result.Profiles, result.Skipped, result.SkippedCount)
	}
	// One object is one profile: it still fails as a whole.
	if _, err := ImportClientProfiles(invalid); err == nil {
		t.Fatal("invalid single profile imported")
	}
}

func TestClashImportSkipsProxiesItCannotConvert(t *testing.T) {
	const input = `proxies:
  - {name: one, type: socks5, server: 127.0.0.1, port: 1080}
  - {name: Bad, type: snell, server: 127.0.0.1, port: 1080}
  - {name: spaced, type: ss, server: edge example, port: 8388, cipher: chacha20-ietf-poly1305, password: fixture}
  - {name: weird, type: "Weird Type", server: 127.0.0.1, port: 1080}
  - {name: two, type: http, server: 127.0.0.1, port: 8080}
proxy-groups:
  - {name: PROXY, type: select, proxies: [Bad, one, OnlyBad, two], selected: Bad}
  - {name: OnlyBad, type: select, proxies: [Bad, spaced]}
  - {name: Outer, type: select, proxies: [OnlyBad, PROXY]}
rules:
  - DOMAIN-SUFFIX,example.org,DIRECT
  - MATCH,Outer
`
	result, err := ImportClientProfiles(input)
	if err != nil {
		t.Fatal(err)
	}
	want := []SkippedProfile{{Name: "Bad", Kind: "snell"}, {Name: "spaced", Kind: "ss"}, {Name: "weird", Kind: "clash"}}
	if len(result.Profiles) != 1 || !reflect.DeepEqual(result.Skipped, want) || result.SkippedCount != 3 {
		t.Fatalf("profiles %d, skipped %+v (%d)", len(result.Profiles), result.Skipped, result.SkippedCount)
	}
	var root struct {
		Outbounds []struct {
			Tag string `json:"tag"`
		} `json:"outbounds"`
		Groups []clashGroup `json:"elarniGroups"`
	}
	if err := json.Unmarshal(result.Profiles[0].Config, &root); err != nil {
		t.Fatal(err)
	}
	var tags []string
	for _, outbound := range root.Outbounds {
		tags = append(tags, outbound.Tag)
	}
	if !slices.Equal(tags, []string{"one", "two", "PROXY", "Outer", "DIRECT", "REJECT", "REJECT-DROP"}) {
		t.Fatalf("outbounds %v", tags)
	}
	// The dropped proxy leaves its groups, a group it leaves empty goes too, and the selection moves on.
	wantGroups := []clashGroup{{Name: "PROXY", Type: "select", Options: []string{"one", "two"}, Selected: "one"},
		{Name: "Outer", Type: "select", Options: []string{"PROXY"}, Selected: "PROXY"}}
	if !reflect.DeepEqual(root.Groups, wantGroups) {
		t.Fatalf("groups %+v", root.Groups)
	}
	// A rule naming what was dropped blocks what it matched, in its place among the rules around it, so
	// that a later rule cannot send that traffic directly. It counts as the IP rule it is, with its
	// no-resolve, in whether the profile resolves domains for IP rules.
	for _, test := range []struct{ target, option, strategy string }{{"Bad", "", "IPOnDemand"}, {"OnlyBad", ",no-resolve", "AsIs"}} {
		target := test.target
		rules := "IP-CIDR,10.0.0.0/8," + target + test.option + "\n  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve\n  - MATCH,Outer"
		result, err := ImportClientProfiles(strings.Replace(input, "MATCH,Outer", rules, 1))
		if err != nil {
			t.Errorf("rule to %s: %v", target, err)
			continue
		}
		if !reflect.DeepEqual(result.Skipped, want) {
			t.Errorf("rule to %s: skipped %+v", target, result.Skipped)
		}
		var routed struct {
			Routing struct {
				DomainStrategy string `json:"domainStrategy"`
				Rules          []struct {
					Tag     string   `json:"outboundTag"`
					Domain  []string `json:"domain"`
					IP      []string `json:"ip"`
					Network string   `json:"network"`
				} `json:"rules"`
			} `json:"routing"`
		}
		if err := json.Unmarshal(result.Profiles[0].Config, &routed); err != nil {
			t.Fatal(err)
		}
		rest := routed.Routing.Rules
		if len(rest) != 4 || rest[0].Tag != "DIRECT" || !slices.Equal(rest[0].Domain, []string{"domain:example.org"}) ||
			rest[1].Tag != "REJECT" || !slices.Equal(rest[1].IP, []string{"10.0.0.0/8"}) ||
			rest[2].Tag != "DIRECT" || !slices.Equal(rest[2].IP, []string{"192.168.0.0/16"}) ||
			rest[3].Tag != "Outer" || rest[3].Network != "tcp,udp" || routed.Routing.DomainStrategy != test.strategy {
			t.Errorf("rule to %s: routing %+v", target, routed.Routing)
		}
		// The rule for everything else cannot be blocked without a word: the file says why it is refused.
		if _, err := ImportClientProfiles(strings.Replace(input, "MATCH,Outer", "MATCH,"+target, 1)); err == nil || err.Error() != "Clash MATCH rule refers to a skipped proxy" {
			t.Errorf("MATCH to %s: %v", target, err)
		}
	}
	// A rule naming what the file never defined still fails it.
	if _, err := ImportClientProfiles(strings.Replace(input, "MATCH,Outer", "MATCH,Nowhere", 1)); err == nil || err.Error() != "Clash rule has a missing target" {
		t.Errorf("rule to an undefined target: %v", err)
	}
	// With no proxy left, the first one's error is the file's.
	if _, err := ImportClientProfiles("proxies:\n  - {name: Bad, type: snell, server: 127.0.0.1, port: 1080}\n  - {name: weird, type: x, server: 127.0.0.1, port: 1080}\n"); err == nil || err.Error() != "unsupported Clash proxy type snell" {
		t.Errorf("all proxies refused: %v", err)
	}
	// Structural errors still fail the file, also in a rule to a dropped proxy.
	for _, broken := range []string{input + "unknown-top-level: 1\n", strings.Replace(input, "type: select, proxies: [Bad, spaced]", "type: url-test, proxies: [Bad, spaced]", 1), input + "  - [not, a, rule\n",
		strings.Replace(input, "MATCH,Outer", "PROCESS-NAME,curl,Bad\n  - MATCH,Outer", 1)} {
		if _, err := ImportClientProfiles(broken); err == nil {
			t.Errorf("structurally broken file imported:\n%s", broken)
		}
	}
}

// Remnawave's default Mihomo template sets mode: global and writes packet-encoding: xudp on VLESS.
func TestClashGlobalModeAndPacketEncoding(t *testing.T) {
	const id = "00000000-0000-4000-8000-000000000001"
	input := `mixed-port: 7890
mode: global
proxies:
  - {name: a, type: vless, server: 127.0.0.1, port: 443, uuid: ` + id + `, packet-encoding: xudp}
  - {name: b, type: vless, server: 127.0.0.1, port: 444, uuid: ` + id + `, packet-encoding: ''}
proxy-groups:
  - {name: '→ Remnawave', type: select, proxies: [a, b]}
rules:
  - RULE-SET,unsupported,DIRECT
  - MATCH,→ Remnawave
`
	result, err := ImportClientProfiles(input)
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := json.Unmarshal(result.Profiles[0].Config, &root); err != nil {
		t.Fatal(err)
	}
	if len(result.Skipped) != 0 || len(root["outbounds"].([]any)) != 7 {
		t.Fatalf("global mode: skipped %+v, config %s", result.Skipped, result.Profiles[0].Config)
	}
	// The file's rules are left out. Everything goes to the GLOBAL group, which starts on the file's
	// first group and offers every group, every proxy and DIRECT.
	rules, _ := json.Marshal(root["routing"].(map[string]any)["rules"])
	groups, _ := json.Marshal(root["elarniGroups"])
	if string(rules) != `[{"network":"tcp,udp","outboundTag":"GLOBAL","type":"field"}]` ||
		string(groups) != `[{"name":"GLOBAL","options":["→ Remnawave","a","b","DIRECT"],"selected":"→ Remnawave","type":"select"},`+
			`{"name":"→ Remnawave","options":["a","b"],"selected":"a","type":"select"}]` {
		t.Fatalf("global mode: rules %s, groups %s", rules, groups)
	}
	// The file's own GLOBAL group is the one used, and a proxy by that name keeps it.
	for _, test := range []struct {
		replace      *strings.Replacer
		rule, groups string
	}{
		{strings.NewReplacer("name: '→ Remnawave'", "name: GLOBAL"), "GLOBAL",
			`[{"name":"GLOBAL","options":["a","b"],"selected":"a","type":"select"}]`},
		{strings.NewReplacer("{name: a,", "{name: GLOBAL,", "proxies: [a, b]", "proxies: [GLOBAL, b]"), "GLOBAL_",
			`[{"name":"GLOBAL_","options":["→ Remnawave","GLOBAL","b","DIRECT"],"selected":"→ Remnawave","type":"select"},` +
				`{"name":"→ Remnawave","options":["GLOBAL","b"],"selected":"GLOBAL","type":"select"}]`},
	} {
		result, err := ImportClientProfiles(test.replace.Replace(input))
		if err != nil {
			t.Fatalf("%s: %v", test.rule, err)
		}
		var root map[string]any
		if err := json.Unmarshal(result.Profiles[0].Config, &root); err != nil {
			t.Fatal(err)
		}
		rule := root["routing"].(map[string]any)["rules"].([]any)[0].(map[string]any)["outboundTag"]
		if groups, _ := json.Marshal(root["elarniGroups"]); string(groups) != test.groups || rule != test.rule {
			t.Errorf("rule to %v, want %s; groups %s", rule, test.rule, groups)
		}
	}
	if _, err := ImportClientProfiles(strings.Replace(input, "mode: global", "mode: direct", 1)); err == nil {
		t.Fatal("direct mode imported")
	}
	other := strings.Replace(input, "packet-encoding: ''", "packet-encoding: packetaddr", 1)
	result, err = ImportClientProfiles(other)
	if err != nil || len(result.Skipped) != 1 || result.Skipped[0] != (SkippedProfile{Name: "b", Kind: "vless"}) {
		t.Fatalf("another packet encoding: %+v, %v", result, err)
	}
	if _, err := ImportClientProfiles("proxies:\n  - {name: b, type: vless, server: 127.0.0.1, port: 444, uuid: " + id + ", packet-encoding: packetaddr}\n"); err == nil {
		t.Fatal("packetaddr imported")
	}
}

// amneziaKey writes a key as AmneziaVPN exports one: vpn:// and unpadded base64url of Qt's
// qCompress, a 4-byte big-endian length before a zlib stream.
func amneziaKey(t *testing.T, document any) string {
	t.Helper()
	text, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	var compressed bytes.Buffer
	_ = binary.Write(&compressed, binary.BigEndian, uint32(len(text)))
	writer, err := zlib.NewWriterLevel(&compressed, 8)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = writer.Write(text)
	_ = writer.Close()
	return "vpn://" + base64.RawURLEncoding.EncodeToString(compressed.Bytes())
}

func amneziaContainer(t *testing.T, container, protocol, config string) map[string]any {
	t.Helper()
	last, err := json.Marshal(map[string]any{"config": config, "hostName": "127.0.0.1", "port": 51820, "mtu": "1376"})
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"container": container, protocol: map[string]any{"last_config": string(last), "port": "51820", "transport_proto": "udp"}}
}

func TestAmneziaVPNKeysImport(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	wireguard := "[Interface]\nAddress = 10.8.1.2/32\nDNS = $PRIMARY_DNS, $SECONDARY_DNS\nPrivateKey = " + key + "\n"
	awg := wireguard + "Jc = 4\nJmin = 40\nJmax = 80\nS1 = 16\nS2 = 17\nH1 = 100-110\nH2 = 200-210\nH3 = 300-310\nH4 = 400-410\n"
	peer := "\n[Peer]\nPublicKey = " + key + "\nPresharedKey = " + key + "\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 127.0.0.1:51820\nPersistentKeepalive = 25\n"
	document := func(defaultContainer string, containers ...map[string]any) map[string]any {
		return map[string]any{"containers": containers, "defaultContainer": defaultContainer, "description": "Fixture server",
			"dns1": "1.1.1.1", "dns2": "1.0.0.1", "hostName": "127.0.0.1"}
	}
	openvpn := map[string]any{"container": "amnezia-openvpn", "openvpn": map[string]any{"last_config": `{"config":"client\ndev tun\n"}`}}
	for name, test := range map[string]struct {
		link, protocol, name string
	}{
		"AmneziaWG":          {amneziaKey(t, document("amnezia-awg", amneziaContainer(t, "amnezia-awg", "awg", awg+peer))), "amneziawg", "Fixture server"},
		"AmneziaWG 2":        {amneziaKey(t, document("amnezia-awg2", amneziaContainer(t, "amnezia-awg2", "awg", awg+peer))), "amneziawg", "Fixture server"},
		"AWG without fields": {amneziaKey(t, document("amnezia-awg", amneziaContainer(t, "amnezia-awg", "awg", wireguard+peer))) + "#Named", "amneziawg", "Named"},
		"WireGuard":          {amneziaKey(t, document("amnezia-wireguard", openvpn, amneziaContainer(t, "amnezia-wireguard", "wireguard", wireguard+peer))), "wireguard", "Fixture server"},
		"no default":         {amneziaKey(t, document("", openvpn, amneziaContainer(t, "amnezia-awg", "awg", awg+peer))), "amneziawg", "Fixture server"},
	} {
		t.Run(name, func(t *testing.T) {
			result, err := ImportClientProfiles(test.link)
			if err != nil {
				t.Fatal(err)
			}
			var root struct {
				Outbounds []struct {
					Protocol string `json:"protocol"`
					Settings struct {
						Address []string `json:"address"`
					} `json:"settings"`
				} `json:"outbounds"`
				DNS struct {
					Servers []string `json:"servers"`
				} `json:"dns"`
			}
			if err := json.Unmarshal(result.Profiles[0].Config, &root); err != nil {
				t.Fatal(err)
			}
			if root.Outbounds[0].Protocol != test.protocol || !slices.Equal(root.DNS.Servers, []string{"1.1.1.1", "1.0.0.1"}) ||
				!slices.Equal(root.Outbounds[0].Settings.Address, []string{"10.8.1.2/32"}) || result.Profiles[0].Name != test.name {
				t.Fatalf("%s: %s", result.Profiles[0].Name, result.Profiles[0].Config)
			}
		})
	}
	for name, test := range map[string]struct {
		link, error string
	}{
		"OpenVPN default":  {amneziaKey(t, document("amnezia-openvpn", openvpn, amneziaContainer(t, "amnezia-awg", "awg", awg+peer))), "WireGuard"},
		"Xray only":        {amneziaKey(t, document("amnezia-xray", map[string]any{"container": "amnezia-xray", "xray": map[string]any{"last_config": "{}"}})), "WireGuard"},
		"no client config": {amneziaKey(t, document("amnezia-awg", map[string]any{"container": "amnezia-awg", "awg": map[string]any{"port": "51820"}})), "configuration"},
		"not JSON":         {"vpn://" + base64.RawURLEncoding.EncodeToString(append([]byte{0, 0, 0, 2}, zlibBytes(t, []byte("{]"))...)), "AmneziaVPN"},
		"over 1 MiB":       {"vpn://" + base64.RawURLEncoding.EncodeToString(append([]byte{0, 16, 0, 1}, zlibBytes(t, bytes.Repeat([]byte(" "), 1<<20+1))...)), "AmneziaVPN"},
	} {
		if _, err := ImportClientProfiles(test.link); err == nil || !strings.Contains(err.Error(), test.error) {
			t.Errorf("%s: %v, want an error naming %q", name, err, test.error)
		}
	}
}

// A key of 3 KB may hold 1 MiB, so a 3 MB feed of them took 12 GB of allocations and kept one.
func TestAmneziaVPNKeysShareOneSizeLimit(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	link := func(allowedIPs int) string {
		config := "[Interface]\nAddress = 10.8.1.2/32\nPrivateKey = " + key + "\n[Peer]\nPublicKey = " + key +
			"\nEndpoint = 127.0.0.1:51820\nAllowedIPs = " + strings.TrimSuffix(strings.Repeat("10.0.0.0/8,", allowedIPs), ",") + "\n"
		return amneziaKey(t, map[string]any{"defaultContainer": "amnezia-awg",
			"containers": []any{amneziaContainer(t, "amnezia-awg", "awg", config)}}) + "\n"
	}
	large := link(90_000)
	if result, err := ImportClientProfiles(strings.Repeat(large, 15)); err != nil || len(result.Profiles) != 15 {
		t.Fatalf("15 large keys: %v", err)
	}
	// Refused ones count too.
	refused := "vpn://" + base64.RawURLEncoding.EncodeToString(append([]byte{0, 0, 0, 2}, zlibBytes(t, bytes.Repeat([]byte(" "), 1<<20))...)) + "\n"
	for name, feed := range map[string]string{"valid": strings.Repeat(large, 200), "refused": link(1) + strings.Repeat(refused, 1000)} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, err := ImportClientProfiles(feed)
		runtime.ReadMemStats(&after)
		if !errors.Is(err, errAmneziaKeysTooLarge) {
			t.Errorf("%s: %v", name, err)
		}
		if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 1<<30 {
			t.Errorf("%s: refusing %d KB allocated %d MiB", name, len(feed)>>10, allocated>>20)
		}
	}
	for name, key := range map[string]string{"ordinary": link(1), "large": link(2500)} {
		if result, err := ImportClientProfiles(strings.Repeat(key, 1024)); err != nil || len(result.Profiles) != 1024 {
			t.Fatalf("1024 %s keys: %v", name, err)
		}
	}
}

func zlibBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var compressed bytes.Buffer
	writer := zlib.NewWriter(&compressed)
	_, _ = writer.Write(data)
	_ = writer.Close()
	return compressed.Bytes()
}

// Remnawave's subscription page writes happ://add/{{SUBSCRIPTION_LINK}}.
func TestHappAddLinksUnwrapLikeIncy(t *testing.T) {
	const target = "https://sub.example.com/feed/token?key=a%2Bb"
	for input, want := range map[string]ClientInput{
		"happ://add/" + target:                  {Text: target, Kind: ClientInputSubscription},
		"happ://add/" + target + "#Happ%20name": {Text: target, Name: "Happ name", Kind: ClientInputSubscription},
		"happ://routing/onadd/fixture":          {Text: "happ://routing/onadd/fixture", Kind: ClientInputLink},
		"happ://crypt3/fixture":                 {Text: "happ://crypt3/fixture", Kind: ClientInputLink},
	} {
		got, err := NormalizeClientInput(input)
		if err != nil || got != want {
			t.Errorf("%s: %+v, %v; want %+v", input, got, err, want)
		}
	}
}

// Marzban writes "allowInsecure": 1 in the VMess JSON; v2rayN writes "insecure": "1".
func TestVMessQRAllowInsecure(t *testing.T) {
	for fields, want := range map[string]bool{
		`"allowInsecure":1`: true, `"allowInsecure":"1"`: true, `"allowInsecure":true`: true, `"allowInsecure":"true"`: true,
		`"allowInsecure":0`: false, `"allowInsecure":"0"`: false, `"allowInsecure":false`: false, `"allowInsecure":null`: false,
		`"insecure":"1","allowInsecure":0`: true, `"insecure":"0","allowInsecure":1`: true, `"insecure":"1"`: true,
	} {
		qr := `{"v":"2","ps":"m","add":"127.0.0.1","port":"443","id":"00000000-0000-4000-8000-000000000001","net":"tcp","tls":"tls","sni":"example.com",` + fields + `}`
		result, err := ImportClientProfiles("vmess://" + base64.StdEncoding.EncodeToString([]byte(qr)))
		if err != nil {
			t.Fatalf("%s: %v", fields, err)
		}
		if got := strings.Contains(string(result.Profiles[0].Config), `"allowInsecure":true`); got != want {
			t.Errorf("%s: allowInsecure %v, want %v", fields, got, want)
		}
	}
}

// wg-quick adds up repeated Address and DNS lines and wg repeated AllowedIPs; old wgcf writes one
// Address line per family. ListenPort means nothing to a client.
func TestWireGuardRepeatedListsAccumulate(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	config := "[Interface]\nPrivateKey = " + key + "\nAddress = 172.16.0.2/32\nAddress = fd01::2/128\nDNS = 1.1.1.1\nDNS = 1.0.0.1, 2606:4700:4700::1111\nListenPort = 51820\n" +
		"[Peer]\nPublicKey = " + key + "\nAllowedIPs = 0.0.0.0/0\nAllowedIPs = ::/0\nEndpoint = 127.0.0.1:2408\n"
	result, err := ImportClientProfiles(config)
	if err != nil {
		t.Fatal(err)
	}
	var root struct {
		Outbounds []struct {
			Settings struct {
				Address []string `json:"address"`
				Peers   []struct {
					AllowedIPs []string `json:"allowedIPs"`
				} `json:"peers"`
			} `json:"settings"`
		} `json:"outbounds"`
		DNS struct {
			Servers []string `json:"servers"`
		} `json:"dns"`
	}
	if err := json.Unmarshal(result.Profiles[0].Config, &root); err != nil {
		t.Fatal(err)
	}
	settings := root.Outbounds[0].Settings
	if !slices.Equal(settings.Address, []string{"172.16.0.2/32", "fd01::2/128"}) || !slices.Equal(root.DNS.Servers, []string{"1.1.1.1", "1.0.0.1", "2606:4700:4700::1111"}) ||
		len(settings.Peers) != 1 || !slices.Equal(settings.Peers[0].AllowedIPs, []string{"0.0.0.0/0", "::/0"}) {
		t.Fatalf("lists lost: %s", result.Profiles[0].Config)
	}
	for _, duplicate := range []string{"PrivateKey = " + key, "MTU = 1280\nMTU = 1280", "ListenPort = 1", "Table = off"} {
		input := strings.Replace(config, "ListenPort = 51820", "ListenPort = 51820\n"+duplicate, 1)
		if _, err := ImportClientProfiles(input); err == nil {
			t.Errorf("accepted %q", duplicate)
		}
	}
	if _, err := ImportClientProfiles(strings.Replace(config, "Endpoint", "PublicKey = "+key+"\nEndpoint", 1)); err == nil {
		t.Error("accepted a repeated peer PublicKey")
	}
}

// Hiddify writes "/" before a WireGuard link's query and repeats the private key there, beside its
// noise packets as ifp; 3x-ui and v2rayN carry the server's FinalMask as fm (probe N10-04).
func TestWireGuardLinkVariantsFromPanels(t *testing.T) {
	const key = "xZirRKTxA325fjhUvhxuztg6m%2F7tMLYe80RV0DcxqsU%3D"
	const other = "%2BcdBAlUKFi4b5U9jac58v0fK1kNFW1w%2FTILhJsV%2B1V4%3D"
	const peer = "publickey=TgNJhyP2BguxwtnHSwW0jLnqtqMMXQFgDPolsdOAjv8%3D&address=10.0.0.2/32&mtu=1380&reserved=0,0,0"
	fm := func(mask string) string { return "&fm=" + url.QueryEscape(mask) }
	for _, test := range []struct {
		link, name string
		masks      int
		err        string
	}{
		{link: "wireguard://" + key + "@example.com:51820/?" + peer + "#wg-slash", name: "wg-slash"},
		{link: "wireguard://" + key + "@example.com:51820/?" + peer + "&presharedkey=obtmjnnvEuzlJqNw%2F%2By7Hu73jATWN9Qu0u%2Fj1V5c9OE%3D&privatekey=" + key + "&ifp=0-0#wg-hiddify-keys", name: "wg-hiddify-keys"},
		{link: "wireguard://@example.com:51820?" + peer + "&privatekey=" + key + "&ifp=0", name: "WireGuard · UDP · encrypted"},
		{link: "wireguard://" + key + "@example.com:51820?" + peer + fm(`{"udp":[{"type":"mkcp-legacy","settings":{"header":"wireguard"}}]}`) + "#wg-fm", name: "wg-fm", masks: 1},
		{link: "wireguard://" + key + "@example.com:51820?" + peer + fm(`{}`) + "#DE-1?serverDescription=U3ViIHRpdGxl", name: "DE-1"},
		{link: "wireguard://" + key + "@example.com:51820?" + peer + "&privatekey=" + other, err: "conflicting WireGuard private keys"},
		{link: "wireguard://" + key + "@example.com:51820?" + peer + "&ifp=5-10", err: "WireGuard noise packets (ifp) are not supported"},
		{link: "wireguard://" + key + "@example.com:51820?" + peer + fm(`{"tcp":[{"type":"fragment"}]}`), err: "WireGuard FinalMask takes only UDP masks"},
		{link: "wireguard://" + key + "@example.com:51820?" + peer + fm(`{"quicParams":{"congestion":"bbr"}}`), err: "WireGuard FinalMask takes only UDP masks"},
		{link: "wireguard://" + key + "@example.com:51820?" + peer + fm(`{"udp":[{"type":"header-wireguard"}]}`), err: "unsupported WireGuard FinalMask"},
		{link: "wireguard://" + key + "@example.com:51820?" + peer + fm(`[]`), err: "invalid WireGuard FinalMask"},
		{link: "wireguard://" + key + "@example.com:51820/x?" + peer, err: "invalid WireGuard credentials or path"},
		{link: "wireguard://@example.com:51820?" + peer, err: "invalid WireGuard credentials or path"},
	} {
		amneziaBudget := maxAmneziaKeys
		profile, err := importWireGuardLink(test.link, &amneziaBudget)
		if test.err != "" {
			if err == nil || !strings.HasPrefix(err.Error(), test.err) {
				t.Errorf("%s: got %v, want %q", test.link, err, test.err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", test.link, err)
			continue
		}
		imported, err := ImportClientProfiles(test.link)
		if err != nil || len(imported.Profiles) != 1 || imported.Profiles[0].Name != test.name {
			t.Errorf("%s: imported %+v, %v", test.link, imported, err)
			continue
		}
		if !bytes.Equal(imported.Profiles[0].Config, profile.Config) {
			t.Errorf("%s: the import and the link differ", test.link)
		}
		var root struct {
			Outbounds []struct {
				Settings struct {
					SecretKey string `json:"secretKey"`
					MTU       int    `json:"mtu"`
				} `json:"settings"`
			} `json:"outbounds"`
		}
		if json.Unmarshal(profile.Config, &root) != nil || root.Outbounds[0].Settings.SecretKey != "xZirRKTxA325fjhUvhxuztg6m/7tMLYe80RV0DcxqsU=" || root.Outbounds[0].Settings.MTU != 1380 {
			t.Errorf("%s: imported as %s", test.link, profile.Config)
		}
		if masks := builtOutbound(t, profile.Config).stream.(*internet.StreamConfig).Udpmasks; len(masks) != test.masks {
			t.Errorf("%s: %d masks, want %d: %s", test.link, len(masks), test.masks, profile.Config)
		}
	}
	// Hiddify writes the Base64 key raw, "+" and all, in the userinfo and in privatekey: one key, not
	// two (146.6). An escaped "+" and a "+" read as the space it would be in a form stay other keys.
	const raw = "+cdBAlUKFi4b5U9jac58v0fK1kNFW1w%2FTILhJsV+1V4="
	for _, link := range []string{
		"wireguard://" + raw + "@example.com:51820/?" + peer + "&privatekey=" + raw + "#raw",
		"wireguard://" + raw + "@example.com:51820/?" + peer + "&privatekey=" + other + "#raw",
		"wireguard://" + other + "@example.com:51820/?" + peer + "&PrivateKey=" + raw + "#raw",
		"wireguard://@example.com:51820/?" + peer + "&privatekey=" + raw + "#raw",
	} {
		imported, err := ImportClientProfiles(link)
		if err != nil || importedField(t, imported.Profiles[0].Config, "settings.secretKey") != "+cdBAlUKFi4b5U9jac58v0fK1kNFW1w/TILhJsV+1V4=" {
			t.Errorf("%s: imported %+v, %v", link, imported, err)
		}
	}
	amneziaBudget := maxAmneziaKeys
	if _, err := importWireGuardLink("wireguard://"+raw+"@example.com:51820/?"+peer+"&privatekey="+key, &amneziaBudget); err == nil ||
		err.Error() != "conflicting WireGuard private keys" {
		t.Errorf("two keys: %v", err)
	}
	// The peer's keys are Base64 too, written the same way.
	const rawPublic, rawShared = "+gNJhyP2BguxwtnHSwW0jLnqtqMMXQFgDPolsdOAjv8=", "obtmjnnvEuzlJqNw/+y7Hu73jATWN9Qu0u/j1V5c9OE="
	for _, link := range []string{
		"wireguard://" + key + "@example.com:51820/?publickey=" + rawPublic + "&presharedkey=" + rawShared + "&address=10.0.0.2/32#raw",
		"wireguard://" + key + "@example.com:51820/?PublicKey=" + url.QueryEscape(rawPublic) + "&PresharedKey=" + url.QueryEscape(rawShared) + "&address=10.0.0.2/32#raw",
	} {
		imported, err := ImportClientProfiles(link)
		var root struct {
			Outbounds []struct {
				Settings struct {
					Peers []struct {
						PublicKey    string `json:"publicKey"`
						PreSharedKey string `json:"preSharedKey"`
					} `json:"peers"`
				} `json:"settings"`
			} `json:"outbounds"`
		}
		if err != nil || len(imported.Profiles) != 1 || json.Unmarshal(imported.Profiles[0].Config, &root) != nil ||
			len(root.Outbounds[0].Settings.Peers) != 1 || root.Outbounds[0].Settings.Peers[0].PublicKey != rawPublic ||
			root.Outbounds[0].Settings.Peers[0].PreSharedKey != rawShared {
			t.Errorf("%s: imported %+v, %v", link, imported, err)
		}
	}
}

// A static ECH config list is a valid RFC 9460 standard Base64 ECHConfigList; a panel that writes
// the "+" bare means it, not a space, and an escaped one stays as it is. Dynamic resolver URIs
// (e.g. name+https://...) and malformed/truncated static lists are refused.
func TestLinkECHConfigListKeepsItsPlus(t *testing.T) {
	const (
		link     = "vless://00000000-0000-4000-8000-000000000001@example.com:443?encryption=none&security=tls&sni=example.com&ech="
		validECH = "AD7+DQA6AAAgACABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fIAAEAAEAAUALZXhhbXBsZS5jb20AAA=="
	)
	escaped := strings.ReplaceAll(strings.ReplaceAll(validECH, "+", "%2B"), "=", "%3D")
	for ech, want := range map[string]string{
		validECH: validECH,
		escaped:  validECH,
	} {
		imported, err := ImportClientProfiles(link + ech + "#ech")
		if err != nil || len(imported.Profiles) != 1 || importedField(t, imported.Profiles[0].Config, "streamSettings.tlsSettings.echConfigList") != want {
			t.Errorf("ech=%s: imported %+v, %v; want %q", ech, imported, err, want)
		}
	}
	for _, bad := range []string{
		"example.com+https://dns.example/query",
		"https://127.0.0.1:8443/dns-query",
		"h2c://127.0.0.1/dns-query",
		"udp://1.1.1.1",
		"AA%3D%3D",
		"AEX+DQBB/w==",
	} {
		if imported, err := ImportClientProfiles(link + bad + "#ech"); err == nil {
			t.Errorf("ech=%s: invalid ECH unexpectedly accepted: %+v", bad, imported)
		}
	}
}

// 3x-ui writes an AmneziaWG server's IPv6 Endpoint without brackets (probe N10-05). The port follows
// the last colon only when what is before it is an IPv6 address.
func TestWireGuardUnbracketedIPv6Endpoint(t *testing.T) {
	const config = "[Interface]\nPrivateKey = xZirRKTxA325fjhUvhxuztg6m/7tMLYe80RV0DcxqsU=\nAddress = 10.0.0.2/32\n" +
		"[Peer]\nPublicKey = TgNJhyP2BguxwtnHSwW0jLnqtqMMXQFgDPolsdOAjv8=\nAllowedIPs = 0.0.0.0/0\nEndpoint = "
	for endpoint, want := range map[string]string{
		"2001:db8::1:51820":   "[2001:db8::1]:51820",
		"[2001:db8::1]:51820": "[2001:db8::1]:51820",
		"::ffff:192.0.2.1:80": "[::ffff:192.0.2.1]:80",
		"192.0.2.1:51820":     "192.0.2.1:51820",
		"example.com:51820":   "example.com:51820",
		// Each of these is no endpoint, which the core refuses.
		"2001:db8::1":   "",
		"2001:db8::1:0": "",
		// A whole address with the port left out, not a host and a port (146.5).
		"2001:db8::1:5182":     "",
		"2001:db8::1:443":      "",
		"2001:db8::1:65536":    "",
		"fe80::1%eth0:51820":   "",
		"192.0.2.1:2001:51820": "",
	} {
		result, err := ImportClientProfiles(config + endpoint)
		if want == "" {
			if err == nil {
				t.Errorf("%s imported as %s", endpoint, result.Profiles[0].Config)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", endpoint, err)
			continue
		}
		var root struct {
			Outbounds []struct {
				Settings struct {
					Peers []struct {
						Endpoint string `json:"endpoint"`
					} `json:"peers"`
				} `json:"settings"`
			} `json:"outbounds"`
		}
		if json.Unmarshal(result.Profiles[0].Config, &root) != nil || root.Outbounds[0].Settings.Peers[0].Endpoint != want {
			t.Errorf("%s imported as %s, want %s", endpoint, result.Profiles[0].Config, want)
		}
	}
}

// 3x-ui v3.11.0 appends a server's description to its name as "?serverDescription=" and Base64, which
// Happ shows apart (probe N10-09). Other text after a "?" is the name's own.
func TestLinkNamesLeaveOutTheServerDescription(t *testing.T) {
	const uuid = "11111111-2222-3333-4444-555555555555"
	const vless = "vless://" + uuid + "@example.com:443?type=ws&security=tls&sni=example.com&path=%2F#"
	description := "?serverDescription=" + base64.StdEncoding.EncodeToString([]byte("Sub title 🇩🇪"))
	vmess := "vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"v":"2","ps":"VMess`+description+
		`","add":"example.com","port":"443","id":"`+uuid+`","net":"tcp","tls":"tls","sni":"example.com"}`))
	legacy := "ss://" + base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:pw@192.0.2.1:8388")) + "#SS" + description
	// Formats with their own name sources (146.8): AmneziaVPN keys, WireGuard links and Xray JSON remarks.
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	wireguard := "[Interface]\nPrivateKey=" + key + "\nAddress=10.20.0.2/32\n[Peer]\nPublicKey=" + key + "\nEndpoint=127.0.0.1:51820\nAllowedIPs=0.0.0.0/0\n"
	amnezia := "vpn://" + base64.RawURLEncoding.EncodeToString([]byte(wireguard)) + "#AWG" + description
	wireguardLink := "wireguard://" + url.QueryEscape(key) + "@127.0.0.1:51820?publickey=" + url.QueryEscape(key) + "&address=10.20.0.2/32#WG" + description
	xray := `{"remarks":"JSON` + description + `","outbounds":[{"protocol":"trojan","settings":{"servers":[{"address":"example.com","port":443,"password":"pw"}]},` +
		`"streamSettings":{"security":"tls","tlsSettings":{"serverName":"example.com"}}}]}`
	for link, want := range map[string]string{
		vless + "DE-1?serverDescription=U3ViIHRpdGxl":       "DE-1",
		vless + "DE%201" + description:                      "DE 1",
		vless + "DE%201%3FserverDescription%3DU3ViIHRpdGxl": "DE 1",
		vless + "What?": "What?",
		vless + "Q?serverDescription=not%20base64":                             "Q?serverDescription=not base64",
		vless + "Q?serverDescription=":                                         "Q?serverDescription=",
		"trojan://secret@example.com:443?sni=example.com#Trojan" + description: "Trojan",
		vmess:         "VMess",
		legacy:        "SS",
		amnezia:       "AWG",
		wireguardLink: "WG",
		xray:          "JSON",
	} {
		imported, err := ImportClientProfiles(link)
		if err != nil || len(imported.Profiles) != 1 || imported.Profiles[0].Name != want {
			t.Errorf("%s: imported %+v, %v; want the name %q", link, imported, err, want)
		}
	}
	imported, err := ImportClientProfiles(vless + "Good\nvless://broken#Bad" + description)
	if err != nil || imported.SkippedCount != 1 || imported.Skipped[0].Name != "Bad" {
		t.Errorf("skipped %+v, %v", imported, err)
	}
}

// Links name a browser fingerprint with its version, as "chrome_120", which Xray does not know by that
// name; the browser's preset stands for it (probe N10-14). A name that is no browser stays refused.
func TestVersionedFingerprintNamesTakeTheBrowsersPreset(t *testing.T) {
	const uuid = "11111111-2222-3333-4444-555555555555"
	const reality = "&security=reality&pbk=FCNsCTRerqst97Y-_Pc32LnnBu0g_hw-LhJYlaeiEVs&sid=c2d3"
	for _, test := range []struct{ fp, want string }{
		{"chrome_120", "chrome"}, {"Firefox_148", "firefox"}, {"safari_26_3", "safari"}, {"ios_14", "ios"}, {"edge_106", "edge"},
		{"360_11_0", "360"}, {"qq_11_1", "qq"}, {"android_11_okhttp", "android"},
		{"chrome", "chrome"}, {"randomized", "randomized"}, {"hellochrome_120", "hellochrome_120"}, {"HelloFirefox_120", "HelloFirefox_120"},
		{"chrome_x", ""}, {"opera_100", ""}, {"chrome_", ""},
	} {
		for _, security := range []string{"&security=tls", reality} {
			link := "vless://" + uuid + "@example.com:443?type=tcp&sni=example.com&fp=" + test.fp + security + "#fp-versioned"
			imported, err := ImportClientProfiles(link)
			if test.want == "" {
				if err == nil {
					t.Errorf("%s imported as %s", link, imported.Profiles[0].Config)
				}
				continue
			}
			if err != nil {
				t.Errorf("%s: %v", link, err)
				continue
			}
			var profile conf.Config
			if err := json.Unmarshal(imported.Profiles[0].Config, &profile); err != nil {
				t.Fatal(err)
			}
			stream := profile.OutboundConfigs[0].StreamSetting
			got := ""
			if stream.TLSSettings != nil {
				got = stream.TLSSettings.Fingerprint
			} else if stream.REALITYSettings != nil {
				got = stream.REALITYSettings.Fingerprint
			}
			if got != test.want {
				t.Errorf("%s: fingerprint %q, want %q", link, got, test.want)
			}
		}
	}
	qr := `{"v":"2","ps":"m","add":"example.com","port":"443","id":"` + uuid + `","net":"tcp","tls":"tls","sni":"example.com","fp":"chrome_120"}`
	imported, err := ImportClientProfiles("vmess://" + base64.StdEncoding.EncodeToString([]byte(qr)))
	if err != nil || !strings.Contains(string(imported.Profiles[0].Config), `"fingerprint":"chrome"`) {
		t.Errorf("VMess QR fp: %+v, %v", imported, err)
	}
}

// Remnawave writes mKCP's mtu and tti in links (probe N10-14); the core checks their range.
func TestMKCPLinkMTUAndTTI(t *testing.T) {
	const link = "ss://YWVzLTI1Ni1nY206cHc@example.com:8388?type=kcp&headerType=wireguard&seed=fixture"
	for _, test := range []struct {
		query    string
		mtu, tti uint32
		refused  bool
	}{
		{query: "&mtu=1350&tti=20", mtu: 1350, tti: 20},
		{query: "&mtu=1200", mtu: 1200, tti: 50},
		{query: "&tti=100", mtu: 1350, tti: 100},
		{query: "", mtu: 1350, tti: 50},
		{query: "&mtu=abc", refused: true},
		{query: "&tti=-1", refused: true},
		{query: "&tti=5", refused: true},
		{query: "&mtu=20", refused: true},
	} {
		imported, err := ImportClientProfiles(link + test.query + "#kcp")
		if test.refused {
			if err == nil {
				t.Errorf("%q imported as %s", test.query, imported.Profiles[0].Config)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: %v", test.query, err)
			continue
		}
		stream := builtOutbound(t, imported.Profiles[0].Config).stream.(*internet.StreamConfig)
		settings, err := stream.TransportSettings[0].Settings.GetInstance()
		if err != nil {
			t.Fatal(err)
		}
		if config := settings.(*kcp.Config); config.GetMtu() != test.mtu || config.GetTti() != test.tti {
			t.Errorf("%q: mtu %d, tti %d", test.query, config.GetMtu(), config.GetTti())
		}
	}
}

// Marzban writes a VMess REALITY server as "tls": "reality" in the VMess JSON, with pbk, sid and spx
// (probe N10-14). Without the public key no handshake can be made.
func TestVMessQRWithREALITY(t *testing.T) {
	const fields = `"v":"2","ps":"r","add":"example.com","port":"443","id":"11111111-2222-3333-4444-555555555555","net":"tcp","tls":"reality","sni":"example.com","fp":"chrome"`
	imported, err := ImportClientProfiles("vmess://" + base64.StdEncoding.EncodeToString([]byte(
		`{`+fields+`,"pbk":"FCNsCTRerqst97Y-_Pc32LnnBu0g_hw-LhJYlaeiEVs","sid":"c2d3","spx":"/fixture"}`)))
	if err != nil {
		t.Fatal(err)
	}
	var profile conf.Config
	if err := json.Unmarshal(imported.Profiles[0].Config, &profile); err != nil {
		t.Fatal(err)
	}
	stream := profile.OutboundConfigs[0].StreamSetting
	if reality := stream.REALITYSettings; stream.Security != "reality" || stream.TLSSettings != nil || reality == nil || reality.Fingerprint != "chrome" ||
		reality.ServerName != "example.com" || reality.PublicKey != "FCNsCTRerqst97Y-_Pc32LnnBu0g_hw-LhJYlaeiEVs" || reality.ShortId != "c2d3" || reality.SpiderX != "/fixture" {
		t.Fatalf("imported as %s", imported.Profiles[0].Config)
	}
	builtOutbound(t, imported.Profiles[0].Config)
	if _, err := parseVMessQrCode(`{` + fields + `,"sid":"c2d3"}`); err == nil || err.Error() != "VMess REALITY server without a public key" {
		t.Errorf("without a public key: %v", err)
	}
}

// The legacy Shadowsocks URI encodes the whole authority: ss://base64(method:password@host:port)#name.
func TestLegacyShadowsocksLinks(t *testing.T) {
	for link, want := range map[string][4]string{
		"ss://" + base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:p@ss:w/rd@127.0.0.1:8388")) + "#Legacy%20name": {"aes-256-gcm", "p@ss:w/rd", "127.0.0.1", "Legacy name"},
		"ss://" + base64.RawURLEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:secret@legacy.example.com:443")): {"chacha20-ietf-poly1305", "secret", "legacy.example.com", ""},
		"ss://" + base64.RawStdEncoding.EncodeToString([]byte("aes-128-gcm:pw@[2001:db8::1]:8388")) + "#v6":            {"aes-128-gcm", "pw", "2001:db8::1", "v6"},
	} {
		result, err := ImportClientProfiles(link)
		if err != nil {
			t.Fatalf("%s: %v", link, err)
		}
		var root struct {
			Outbounds []struct {
				Settings map[string]any `json:"settings"`
			} `json:"outbounds"`
		}
		if err := json.Unmarshal(result.Profiles[0].Config, &root); err != nil {
			t.Fatal(err)
		}
		settings := root.Outbounds[0].Settings
		got := [4]string{fmt.Sprint(settings["method"]), fmt.Sprint(settings["password"]), fmt.Sprint(settings["address"]), result.Profiles[0].Name}
		if want[3] == "" {
			// An unnamed server is named by its protocol, transport and security (N-5).
			want[3] = "Shadowsocks · raw · none"
		}
		if got != want || settings["port"] == nil {
			t.Errorf("%s: %v, want %v", link, got, want)
		}
	}
	for _, link := range []string{
		"ss://" + base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:pw@2001:db8::1:8388")),
		"ss://" + base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:pw@127.0.0.1")),
		"ss://" + base64.StdEncoding.EncodeToString([]byte("aes-256-gcm@127.0.0.1:8388")),
		"ss://" + base64.StdEncoding.EncodeToString([]byte(":pw@127.0.0.1:8388")),
	} {
		if result, err := ImportClientProfiles(link); err == nil {
			t.Errorf("%s imported as %s", link, result.Profiles[0].Config)
		}
	}
}

// Xray writes an IPv6 address in brackets; profiles store the bare literal, as Xray JSON writes it.
func TestIPv6ServerAddressIsStoredWithoutBrackets(t *testing.T) {
	const id = "b831381d-6324-4d53-ad4f-8cda48b30811"
	qr := `{"v":"2","ps":"q","add":"2001:db8::10","port":"443","id":"` + id + `","net":"tcp"}`
	for _, link := range []string{
		"vless://" + id + "@[2001:db8::10]:443?encryption=none&security=tls&sni=v6.example.com&type=tcp#v6",
		"vmess://" + base64.StdEncoding.EncodeToString([]byte(qr)),
		"vmess://" + id + "@[2001:db8::10]:443#v6",
		"trojan://pw@[2001:db8::10]:443#v6",
		"ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:pw")) + "@[2001:db8::10]:8388#v6",
		"socks://[2001:db8::10]:1080#v6",
		"http://[2001:db8::10]:8080#v6",
		"hy2://pw@[2001:db8::10]:443?sni=v6.example.com#v6",
		"tuic://" + id + ":pw@[2001:db8::10]:443?sni=v6.example.com#v6",
		"sq://user:pw@[2001:db8::10]:443?sni=v6.example.com#v6",
		"proxies:\n  - {name: v6, type: trojan, server: '2001:db8::10', port: 443, password: pw}\n",
		"proxies:\n  - {name: v6, type: shadowquic, server: '2001:db8::10', port: 443, username: user, password: pw, sni: v6.example.com}\n",
	} {
		result, err := ImportClientProfiles(link)
		if err != nil {
			t.Fatalf("%s: %v", link, err)
		}
		if got := importedField(t, result.Profiles[0].Config, "settings.address"); got != "2001:db8::10" {
			t.Errorf("%s: address %v", link, got)
		}
		if strings.HasPrefix(link, "http://") {
			continue // Share writes no HTTP proxy links
		}
		links, err := ConvertXrayJsonToShareLinks(result.Profiles[0].Config)
		if err != nil || !strings.Contains(links, "[2001:db8::10]:") {
			t.Errorf("%s shares as %q (%v)", link, links, err)
		}
	}
}

// Mihomo's own resolver settings (fake-ip answers, bootstrap servers) describe Clash's DNS listener,
// which this app does not run; Remnawave's default template carries them.
func TestClashDNSIgnoresMihomoResolverSettings(t *testing.T) {
	input := `mode: rule
dns:
  enable: true
  use-hosts: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  default-nameserver: [1.1.1.1, 8.8.8.8]
  nameserver: [1.1.1.1, 8.8.8.8]
  fake-ip-filter: ['*.lan']
proxies:
  - {name: a, type: vless, server: 127.0.0.1, port: 443, uuid: 00000000-0000-4000-8000-000000000001}
`
	result, err := ImportClientProfiles(input)
	if err != nil || len(result.Profiles) != 1 || result.SkippedCount != 0 {
		t.Fatalf("%+v, %v", result, err)
	}
	if !strings.Contains(string(result.Profiles[0].Config), `"servers":["1.1.1.1","8.8.8.8"]`) {
		t.Fatalf("nameservers lost: %s", result.Profiles[0].Config)
	}
	if _, err := ImportClientProfiles(strings.Replace(input, "use-hosts: true", "fallback: [9.9.9.9]", 1)); err == nil {
		t.Fatal("an unknown DNS field imported")
	}
}

// A feed's text line names no server kind: only a scheme before "://" does.
func TestSkippedTextLinesAreNotNamedAsSchemes(t *testing.T) {
	result, err := ImportClientProfiles("status: 12 GB left\nssh://user@127.0.0.1:22\ntrojan://pw@127.0.0.1:443#One")
	want := []SkippedProfile{{Kind: "link"}, {Kind: "ssh"}}
	if err != nil || len(result.Profiles) != 1 || !reflect.DeepEqual(result.Skipped, want) {
		t.Fatalf("%+v, %v; want skipped %+v", result, err, want)
	}
}

// Providers write a message into the remark of a line whose server cannot be theirs: a loopback,
// unspecified, documentation or well-known resolver address, or port 0 or 1. In a public feed such
// a profile is a notice instead of a server.
func TestProviderMessageLinesAreMarkedAsNotices(t *testing.T) {
	const id = "00000000-0000-4000-8000-000000000001"
	notice := func(text string) bool {
		t.Helper()
		result, err := ImportFeedProfiles(text, "https://sub.example/feed")
		if err != nil || len(result.Profiles)+len(result.Notices) != 1 {
			t.Fatalf("%s: %+v, %v", text, result, err)
		}
		if encoded, err := json.Marshal(result); err != nil || strings.Contains(string(encoded), `"notice"`) {
			t.Errorf("%s: encoded as %s, %v", text, encoded, err)
		}
		return len(result.Notices) == 1
	}
	// A Trojan server at 1.1.1.1 with TLS that names no serverName, and the given transport.
	cdn := func(stream string) string {
		return `{"outbounds":[{"protocol":"trojan","settings":{"servers":[{"address":"1.1.1.1","port":443,"password":"pw"}]},` +
			`"streamSettings":{"security":"tls",` + stream + `}}]}`
	}
	for _, line := range []string{
		// The three lines of the report.
		"socks://127.0.0.1:1080#📊 10GB left",
		"socks://192.0.2.1:1#Device limit reached",
		"trojan://1@1.1.1.1#✖ Package Ended",
		"vless://" + id + "@0.0.0.0:443?encryption=none&security=tls&sni=a.example#Expires 2026-12-01",
		"vless://" + id + "@[::1]:443?encryption=none&security=none#Renew",
		"vless://" + id + "@[2001:db8::7]:443?encryption=none&security=tls&sni=a.example#Renew",
		"vless://" + id + "@198.51.100.9:443?encryption=none&security=tls&sni=a.example#Renew",
		"vless://" + id + "@203.0.113.9:443?encryption=none&security=tls&sni=a.example#Renew",
		"trojan://pw@server.example:1?security=tls&sni=a.example#Renew",
		// A resolver address that names no host, or only itself.
		"socks://8.8.8.8:1080#Notice",
		"trojan://pw@1.0.0.1:443?security=tls#Renew",
		"trojan://pw@8.8.4.4:443?security=tls&sni=8.8.4.4#Renew",
		"vless://" + id + "@1.1.1.1:443?encryption=none&security=tls&type=ws#Renew",
		// A message needs its text; an unnamed line is no message (and no longer "Profile 1").
		`{"remarks":"Notice","outbounds":[{"protocol":"socks","settings":{"servers":[{"address":"::ffff:127.0.0.1","port":1080}]}}]}`,
		// localhost is loopback in any case.
		"socks://localhost:1080#📊 10GB left",
		"socks://LocalHost:1080#📊 10GB left",
	} {
		if !notice(line) {
			t.Errorf("%s: not marked", line)
		}
	}
	for _, line := range []string{
		"vless://" + id + "@server.example:443?encryption=none&security=reality&type=tcp&fp=chrome" +
			"&pbk=FCNsCTRerqst97Y-_Pc32LnnBu0g_hw-LhJYlaeiEVs&sni=www.example.com&sid=0a1b#DE-1 9.52GB",
		"vless://" + id + "@10.0.0.1:443?encryption=none&security=none#Lan",
		"trojan://pw@1.1.1.2:443?security=tls&sni=a.example#Near a resolver",
		"vless://" + id + "@192.0.3.1:443?encryption=none&security=tls&sni=a.example#Past the range",
		"socks://127.0.0.1.example:1080#A name",
		"socks://localhost.example:1080#A name",
		// 1.1.1.1 and 1.0.0.1 are also Cloudflare's edge: a server behind it names its own host.
		"trojan://pw@1.0.0.1:443?security=tls&sni=a.example#Renew",
		"trojan://pw@8.8.8.8:443?security=tls&sni=a.example#Renew",
		"trojan://pw@8.8.4.4:443?security=tls&sni=a.example#Renew",
		"vless://" + id + "@1.1.1.1:443?encryption=none&security=tls&type=ws&host=cdn.example&sni=cdn.example#CDN",
		"vless://" + id + "@1.1.1.1:443?encryption=none&security=tls&type=ws&host=cdn.example#CDN",
		"vless://" + id + "@1.1.1.1:443?encryption=none&security=reality&type=tcp&fp=chrome" +
			"&pbk=FCNsCTRerqst97Y-_Pc32LnnBu0g_hw-LhJYlaeiEVs&sni=cdn.example&sid=0a1b#CDN",
		// The host header alone, without TLS.
		`{"outbounds":[{"protocol":"vmess","settings":{"vnext":[{"address":"1.1.1.1","port":80,"users":[{"id":"` + id + `"}]}]},` +
			`"streamSettings":{"network":"ws","wsSettings":{"host":"cdn.example"}}}]}`,
		cdn(`"network":"ws","wsSettings":{"headers":{"Host":"cdn.example"}}`),
		cdn(`"network":"httpupgrade","httpupgradeSettings":{"host":"cdn.example"}`),
		cdn(`"network":"xhttp","xhttpSettings":{"host":"cdn.example"}`),
		cdn(`"network":"splithttp","splithttpSettings":{"host":"cdn.example"}`),
		cdn(`"network":"grpc","grpcSettings":{"authority":"cdn.example","serviceName":"s"}`),
		cdn(`"network":"tcp","tcpSettings":{"header":{"type":"http","request":{"headers":{"Host":["cdn.example"]}}}}`),
		cdn(`"network":"raw","rawSettings":{"header":{"type":"http","request":{"headers":{"host":"cdn.example"}}}}`),
		// One real server among them makes the profile a server.
		`{"outbounds":[{"protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":1080}]}},` +
			`{"protocol":"socks","settings":{"servers":[{"address":"server.example","port":1080}]}}]}`,
		// No server at all is no notice either.
		`{"outbounds":[{"protocol":"freedom"}]}`,
	} {
		if notice(line) {
			t.Errorf("%s: marked as a notice", line)
		}
	}
}

// A feed's message lines are notices only in a feed whose own host is public: a feed from this
// device or a documentation address (a test or lab feed) lists real servers there. Host names are
// not resolved, whatever they look like; Go parses the host, so one with "_" is a name too (156.3).
func TestFeedNoticesApplyOnlyToAPublicHost(t *testing.T) {
	for _, url := range []string{
		"https://sub.example/feed", "https://SUB.example:8443/feed?token=1", "http://192.0.3.1/feed", "http://10.0.0.1:2096/feed",
		"https://[2001:db9::1]/feed", "https://127.0.0.1.example/feed", "https://localhost.example/feed",
		"https://sub_1.provider.example/feed",
	} {
		if !noticesApply(url) {
			t.Errorf("%s does not count as a public feed", url)
		}
	}
	for _, url := range []string{
		"http://127.0.0.1:8080/feed", "http://127.1.2.3/feed", "http://[::1]:8080/feed", "http://localhost/feed", "http://LocalHost:8080/feed",
		"http://0.0.0.0/feed", "http://[::]/feed", "http://192.0.2.1/feed", "http://198.51.100.7/feed", "http://203.0.113.255/feed",
		"http://[2001:db8::1]/feed", "http://[2001:DB8:ffff::1]/feed", "http://[::ffff:127.0.0.1]/feed", "http://[::ffff:192.0.2.1]/feed",
		"not a link", "", "%zz",
	} {
		if noticesApply(url) {
			t.Errorf("%s counts as a public feed", url)
		}
	}
}

// Go takes a public feed's notices out of its profiles, so every platform shows the same ones: the
// first five usable texts, trimmed, each once, in feed order (156.3, 156.6).
func TestFeedNoticesAreTheFirstFiveTextsEachOnce(t *testing.T) {
	const servers = "trojan://pw@de.example:443?security=tls&sni=de.example#DE-1\ntrojan://pw@nl.example:443?security=tls&sni=nl.example#NL-1"
	message := func(port int, name string) string {
		return fmt.Sprintf("socks://127.0.0.1:%d#%s", 1080+port, url.PathEscape(name))
	}
	mixed := strings.Join([]string{
		message(0, "📊 10GB left"), "trojan://pw@de.example:443?security=tls&sni=de.example#DE-1", message(1, "Device limit reached"),
		message(2, "📊 10GB left"), message(3, " ✖ Package Ended "), message(4, strings.Repeat("x", 257)), message(5, "bell\a"),
		// Format characters: a right-to-left override that shows "📊 10GB left" backwards, a zero-width space.
		message(9, "\u202etfel BG01 📊"), message(10, "Renew\u200b now"),
		// A joiner inside an emoji sequence is kept.
		message(11, "👨\u200d💻 Support"),
		"trojan://pw@nl.example:443?security=tls&sni=nl.example#NL-1", message(6, "Four"), message(7, "Five"), message(8, "Six"),
	}, "\n")
	names := func(result *ClientImport) []string {
		var names []string
		for _, profile := range result.Profiles {
			names = append(names, profile.Name)
		}
		return names
	}
	result, err := ImportFeedProfiles(mixed, "https://sub.example/feed")
	if err != nil || !slices.Equal(names(result), []string{"DE-1", "NL-1"}) ||
		!slices.Equal(result.Notices, []string{"📊 10GB left", "Device limit reached", "✖ Package Ended", "👨\u200d💻 Support", "Four"}) {
		t.Fatalf("public feed: %v, %+v, %v", names(result), result, err)
	}
	for _, source := range []string{"http://127.0.0.1:2096/feed", ""} {
		result, err := ImportFeedProfiles(mixed, source)
		if err != nil || len(result.Profiles) != 14 || result.Notices != nil {
			t.Errorf("%q: %v, %+v, %v", source, names(result), result, err)
		}
	}
	if result, err := ImportFeedProfiles(servers, "https://sub.example/feed"); err != nil || len(result.Profiles) != 2 || result.Notices != nil {
		t.Errorf("servers alone: %+v, %v", result, err)
	}
	// A feed of messages alone imports: no servers, and its notices.
	result, err = ImportFeedProfiles(message(0, "✖ Package Ended")+"\n"+message(1, "Device limit reached"), "https://sub.example/feed")
	if err != nil || !slices.Equal(result.Notices, []string{"✖ Package Ended", "Device limit reached"}) {
		t.Fatalf("messages alone: %+v, %v", result, err)
	}
	if encoded, err := json.Marshal(result); err != nil || !strings.Contains(string(encoded), `"profiles":[]`) ||
		!strings.Contains(string(encoded), `"notices":["✖ Package Ended","Device limit reached"]`) {
		t.Errorf("messages alone encode as %s, %v", encoded, err)
	}
}

// AmneziaVPN fills the DNS placeholders from its own settings (1.1.1.1 and 1.0.0.1 by default)
// when a key names no usable dns1 or dns2 (NativeServerConfig::getDnsPair).
func TestAmneziaVPNKeyWithoutDNSUsesAmneziaDefaults(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	config := "[Interface]\nAddress = 10.8.1.2/32\nDNS = $PRIMARY_DNS, $SECONDARY_DNS\nPrivateKey = " + key + "\n" +
		"\n[Peer]\nPublicKey = " + key + "\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 127.0.0.1:51820\n"
	for name, document := range map[string]map[string]any{
		"absent":   {"containers": []any{amneziaContainer(t, "amnezia-wireguard", "wireguard", config)}, "defaultContainer": "amnezia-wireguard"},
		"not IPv4": {"containers": []any{amneziaContainer(t, "amnezia-wireguard", "wireguard", config)}, "defaultContainer": "amnezia-wireguard", "dns1": "dns.example", "dns2": ""},
	} {
		result, err := ImportClientProfiles(amneziaKey(t, document))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var root struct {
			DNS struct {
				Servers []string `json:"servers"`
			} `json:"dns"`
		}
		if err := json.Unmarshal(result.Profiles[0].Config, &root); err != nil || !slices.Equal(root.DNS.Servers, []string{"1.1.1.1", "1.0.0.1"}) {
			t.Fatalf("%s: %s (%v)", name, result.Profiles[0].Config, err)
		}
	}
}

func TestClientProfileValidationRejectsLuaScripts(t *testing.T) {
	const id = "00000000-0000-4000-8000-000000000001"
	for name, raw := range map[string]string{
		"dns.script":             `{"dns":{"script":"probe.lua"},"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":443,"users":[{"id":"` + id + `","encryption":"none"}]}]}}]}`,
		"dns.Script":             `{"dns":{"Script":"probe.lua"},"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":443,"users":[{"id":"` + id + `","encryption":"none"}]}]}}]}`,
		"dns.unicode script":     `{"dns":{"ſcript":"probe.lua"},"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":443,"users":[{"id":"` + id + `","encryption":"none"}]}]}}]}`,
		"routing.script":         `{"routing":{"script":"probe.lua"},"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":443,"users":[{"id":"` + id + `","encryption":"none"}]}]}}]}`,
		"finalmask noise script": `{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":443,"users":[{"id":"` + id + `","encryption":"none"}]}]},"streamSettings":{"finalmask":{"udp":[{"type":"noise","settings":{"script":"probe.lua"}}]}}}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			if err := ValidateClientFileAccess([]byte(raw)); err == nil {
				t.Fatal("ValidateClientFileAccess accepted Lua script")
			}
			if _, err := ImportClientProfiles(raw); err == nil {
				t.Fatal("ImportClientProfiles accepted Lua script")
			}
		})
	}
	// Empty or null script fields carry no Lua script and remain valid.
	empty := `{"dns":{"script":""},"routing":{"script":null},"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":443,"users":[{"id":"` + id + `","encryption":"none"}]}]}}]}`
	if err := ValidateClientFileAccess([]byte(empty)); err != nil {
		t.Fatalf("empty/null script rejected: %v", err)
	}
	// wireguard://...?fm=... with a finalmask noise script must be rejected before Xray builds the mask.
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	fm := url.QueryEscape(`{"udp":[{"type":"noise","settings":{"script":"probe.lua"}}]}`)
	wgLink := "wireguard://" + url.PathEscape(key) + "@127.0.0.1:51820?address=10.20.0.2/32&publickey=" + url.QueryEscape(key) + "&fm=" + fm
	if _, err := ImportClientProfiles(wgLink); err == nil {
		t.Fatal("ImportClientProfiles accepted WireGuard link with finalmask Lua script")
	}
}

func TestClashCapabilityGatedParsingAndValidation(t *testing.T) {
	v1 := ClientImportOptions{PolicyGroupImportVersion: PolicyGroupImportV1}
	v1Consent := ClientImportOptions{PolicyGroupImportVersion: PolicyGroupImportV1, AllowBuiltinProbeSubstitution: true}
	const baseProxies = `proxies:
  - {name: one, type: socks5, server: 127.0.0.1, port: 1080}
  - {name: two, type: http, server: 127.0.0.1, port: 8080}
`
	// 1. Disabled (0) rejects url-test & fallback identically to legacy behavior; invalid option version rejected.
	for _, badVer := range []int{-1, 2, 99} {
		if _, err := ImportClientProfilesWithOptions(baseProxies, ClientImportOptions{PolicyGroupImportVersion: badVer}); !errors.Is(err, ErrUnsupportedPolicyGroupImport) {
			t.Fatalf("version %d error = %v, want ErrUnsupportedPolicyGroupImport", badVer, err)
		}
	}

	// 2. Enabled (1) parses select -> (select | fallback | url-test | DIRECT | REJECT), interval 60..3600,
	//    tolerance 0..60000, no-resolve, MATCH, and DNS into exact provider-local elarniGroups DTO.
	validYAML := baseProxies + `proxy-groups:
  - {name: AUTO, type: url-test, proxies: [one, two], interval: 300, tolerance: 50}
  - {name: AUTO_MIN, type: url-test, proxies: [one, two], interval: 60, tolerance: 0}
  - {name: AUTO_MAX, type: url-test, proxies: [one, two], interval: 3600, tolerance: 60000}
  - {name: AUTO_DEFAULT, type: url-test, proxies: [one]}
  - {name: FB, type: fallback, proxies: [two, one], interval: 120}
  - {name: FB_DEFAULT, type: fallback, proxies: [one]}
  - {name: INNER, type: select, proxies: [AUTO, DIRECT, REJECT], selected: DIRECT}
  - {name: PROXY, type: select, proxies: [INNER, FB, one, REJECT]}
rules:
  - DOMAIN-SUFFIX,example.org,AUTO
  - IP-CIDR,192.0.2.0/24,DIRECT,no-resolve
  - MATCH,PROXY
dns:
  enable: true
  nameserver: [1.1.1.1]
`
	res, err := ImportClientProfilesWithOptions(validYAML, v1)
	if err != nil {
		t.Fatalf("valid enabled Clash YAML failed: %v", err)
	}
	var parsed struct {
		Groups  []map[string]any `json:"elarniGroups"`
		Routing struct {
			DomainStrategy string `json:"domainStrategy"`
			Rules          []struct {
				Tag string `json:"outboundTag"`
			} `json:"rules"`
		} `json:"routing"`
	}
	if err := json.Unmarshal(res.Profiles[0].Config, &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.Groups) != 8 || parsed.Routing.DomainStrategy != "AsIs" || len(parsed.Routing.Rules) != 3 ||
		parsed.Routing.Rules[0].Tag != "AUTO" || parsed.Routing.Rules[2].Tag != "PROXY" {
		t.Fatalf("unexpected parsed result: %s", res.Profiles[0].Config)
	}
	if parsed.Groups[0]["type"] != "url-test" || parsed.Groups[0]["intervalSeconds"] != float64(300) ||
		parsed.Groups[0]["toleranceMs"] != float64(50) || parsed.Groups[0]["selected"] != nil {
		t.Fatalf("AUTO DTO mismatch: %+v", parsed.Groups[0])
	}
	if parsed.Groups[1]["toleranceMs"] != float64(0) || parsed.Groups[2]["toleranceMs"] != float64(60000) ||
		parsed.Groups[3]["intervalSeconds"] != nil || parsed.Groups[3]["toleranceMs"] != nil {
		t.Fatalf("url-test boundary DTO mismatch: %+v %+v %+v", parsed.Groups[1], parsed.Groups[2], parsed.Groups[3])
	}
	if parsed.Groups[4]["type"] != "fallback" || parsed.Groups[4]["intervalSeconds"] != float64(120) ||
		parsed.Groups[4]["toleranceMs"] != nil || parsed.Groups[4]["selected"] != nil ||
		parsed.Groups[5]["intervalSeconds"] != nil {
		t.Fatalf("fallback DTO mismatch: %+v %+v", parsed.Groups[4], parsed.Groups[5])
	}
	if parsed.Groups[6]["selected"] != "DIRECT" || parsed.Groups[7]["selected"] != "INNER" {
		t.Fatalf("select DTO mismatch: %+v %+v", parsed.Groups[6], parsed.Groups[7])
	}

	// 3. mode: global with automatic groups (synthetic GLOBAL and explicit automatic GLOBAL).
	globalSynth := "mode: global\n" + baseProxies + "proxy-groups:\n  - {name: AUTO, type: url-test, proxies: [one, two], interval: 300}\n"
	if gRes, err := ImportClientProfilesWithOptions(globalSynth, v1); err != nil {
		t.Fatalf("mode: global synthetic with url-test failed: %v", err)
	} else if !bytes.Contains(gRes.Profiles[0].Config, []byte(`"name":"GLOBAL"`)) ||
		!bytes.Contains(gRes.Profiles[0].Config, []byte(`"selected":"AUTO"`)) {
		t.Fatalf("synthetic GLOBAL unexpected: %s", gRes.Profiles[0].Config)
	}
	globalExplicit := "mode: global\n" + baseProxies + "proxy-groups:\n  - {name: GLOBAL, type: url-test, proxies: [one, two], interval: 300}\n"
	if _, err := ImportClientProfilesWithOptions(globalExplicit, v1); err != nil {
		t.Fatalf("mode: global explicit url-test failed: %v", err)
	}

	// 4. Custom probe URL consent (active + unselected branches, stripping, malformed URL rejection).
	unselectedURL := baseProxies + `proxy-groups:
  - {name: PROXY, type: select, proxies: [one, AUTO]}
  - {name: AUTO, type: url-test, proxies: [one, two], url: "https://www.gstatic.com/generate_204", interval: 300}
rules:
  - MATCH,PROXY
`
	if _, err := ImportClientProfilesWithOptions(unselectedURL, v1); !errors.Is(err, ErrClashCustomProbeURLRequiresConsent) {
		t.Fatalf("unselected custom url without consent = %v, want ErrClashCustomProbeURLRequiresConsent", err)
	}
	consented, err := ImportClientProfilesWithOptions(unselectedURL, v1Consent)
	if err != nil || !consented.BuiltinProbeSubstituted || bytes.Contains(consented.Profiles[0].Config, []byte("gstatic.com")) {
		t.Fatalf("consented custom url failed or leaked: %+v %v", consented, err)
	}
	for name, badURL := range map[string]string{
		"file scheme":   `url: "file:///etc/passwd"`,
		"ftp scheme":    `url: "ftp://probe.example/check"`,
		"userinfo":      `url: "https://user:pass@probe.example/204"`,
		"empty":         `url: ""`,
		"non-string":    `url: 123`,
		"url on select": `type: select, url: "https://probe.example/204"`,
	} {
		group := `{name: AUTO, type: url-test, proxies: [one], ` + badURL + `}`
		if name == "url on select" {
			group = `{name: AUTO, proxies: [one], ` + badURL + `}`
		}
		if _, err := ImportClientProfilesWithOptions(baseProxies+"proxy-groups:\n  - "+group+"\n", v1Consent); err == nil {
			t.Fatalf("bad probe url (%s) accepted even with consent", name)
		}
	}

	// 5. Partial pruning of automatic groups vs implicit DIRECT after pruning vs explicit manual DIRECT.
	const withSkipped = `proxies:
  - {name: one, type: socks5, server: 127.0.0.1, port: 1080}
  - {name: Bad, type: snell, server: 127.0.0.1, port: 1080}
  - {name: two, type: http, server: 127.0.0.1, port: 8080}
`
	partialAuto := withSkipped + "proxy-groups:\n  - {name: AUTO, type: url-test, proxies: [Bad, one, two], interval: 300}\nrules:\n  - MATCH,AUTO\n"
	if pRes, err := ImportClientProfilesWithOptions(partialAuto, v1); err != nil || pRes.SkippedCount != 1 ||
		!bytes.Contains(pRes.Profiles[0].Config, []byte(`"options":["one","two"]`)) {
		t.Fatalf("partial auto pruning failed: %+v %v", pRes, err)
	}
	explicitDirectWithSkip := withSkipped + "proxy-groups:\n  - {name: P1, type: select, proxies: [DIRECT, Bad]}\n  - {name: P2, type: select, proxies: [Bad, DIRECT], selected: DIRECT}\n"
	if _, err := ImportClientProfilesWithOptions(explicitDirectWithSkip, v1); err != nil {
		t.Fatalf("explicit manual DIRECT should survive pruning of unrelated proxy: %v", err)
	}

	// 6. Unusual addresses: valid IPv6 works in url-test; unsafe/malformed addresses are rejected/skipped.
	ipv6YAML := `proxies:
  - {name: v6raw, type: socks5, server: "2001:db8::1", port: 1080}
  - {name: v6br, type: socks5, server: "[2001:db8::2]", port: 1080}
proxy-groups:
  - {name: AUTO, type: url-test, proxies: [v6raw, v6br], interval: 300}
rules:
  - MATCH,AUTO
`
	if _, err := ImportClientProfilesWithOptions(ipv6YAML, v1); err != nil {
		t.Fatalf("valid IPv6 proxies in url-test failed: %v", err)
	}
	for name, badServer := range map[string]string{
		"unix path":    `"/tmp/proxy.sock"`,
		"unix scheme":  `"unix:/tmp/proxy.sock"`,
		"env var":      `"env:PROXY_HOST"`,
		"ipv6 zone":    `"fe80::1%eth0"`,
		"whitespace":   `"bad host"`,
		"port zero":    `"127.0.0.1", port: 0`,
		"proxy dialer": `"127.0.0.1", port: 1080, dialer-proxy: one`,
	} {
		line := `  - {name: only, type: socks5, server: ` + badServer
		if !strings.Contains(badServer, "port:") {
			line += `, port: 1080`
		}
		line += "}\n"
		if _, err := ImportClientProfilesWithOptions("proxies:\n"+line+"proxy-groups:\n  - {name: AUTO, type: url-test, proxies: [only], interval: 300}\n", v1); err == nil {
			t.Fatalf("unusual/unsafe proxy (%s) accepted", name)
		}
	}

	// 7. Exhaustive negative matrix for PR 24 invariants (bounds, cycles, unselected branches,
	//    DIRECT/REJECT in auto, nested auto, pruning to DIRECT, unimplemented directives, forged keys).
	rejected := map[string]string{
		"interval below 60":         baseProxies + "proxy-groups:\n  - {name: A, type: url-test, proxies: [one], interval: 59}\n",
		"interval above 3600":       baseProxies + "proxy-groups:\n  - {name: A, type: fallback, proxies: [one], interval: 3601}\n",
		"interval float":            baseProxies + "proxy-groups:\n  - {name: A, type: url-test, proxies: [one], interval: 300.0}\n",
		"interval string":           baseProxies + "proxy-groups:\n  - {name: A, type: url-test, proxies: [one], interval: \"300\"}\n",
		"interval hex":              baseProxies + "proxy-groups:\n  - {name: A, type: url-test, proxies: [one], interval: 0x12c}\n",
		"interval on select":        baseProxies + "proxy-groups:\n  - {name: A, type: select, proxies: [one], interval: 300}\n",
		"tolerance negative":        baseProxies + "proxy-groups:\n  - {name: A, type: url-test, proxies: [one], tolerance: -1}\n",
		"tolerance above max":       baseProxies + "proxy-groups:\n  - {name: A, type: url-test, proxies: [one], tolerance: 60001}\n",
		"tolerance float":           baseProxies + "proxy-groups:\n  - {name: A, type: url-test, proxies: [one], tolerance: 50.5}\n",
		"tolerance on fallback":     baseProxies + "proxy-groups:\n  - {name: A, type: fallback, proxies: [one], tolerance: 50}\n",
		"tolerance on select":       baseProxies + "proxy-groups:\n  - {name: A, type: select, proxies: [one], tolerance: 50}\n",
		"selected on url-test":      baseProxies + "proxy-groups:\n  - {name: A, type: url-test, proxies: [one], selected: one}\n",
		"selected on fallback":      baseProxies + "proxy-groups:\n  - {name: A, type: fallback, proxies: [one], selected: \"\"}\n",
		"DIRECT in url-test":        baseProxies + "proxy-groups:\n  - {name: A, type: url-test, proxies: [one, DIRECT], interval: 300}\n",
		"REJECT in fallback":        baseProxies + "proxy-groups:\n  - {name: A, type: fallback, proxies: [one, REJECT], interval: 300}\n",
		"REJECT-DROP in url-test":   baseProxies + "proxy-groups:\n  - {name: A, type: url-test, proxies: [one, REJECT-DROP], interval: 300}\n",
		"unselected bad auto":       baseProxies + "proxy-groups:\n  - {name: P, type: select, proxies: [one, BAD]}\n  - {name: BAD, type: url-test, proxies: [one, DIRECT]}\n",
		"nested auto in auto":       baseProxies + "proxy-groups:\n  - {name: A, type: url-test, proxies: [one]}\n  - {name: B, type: fallback, proxies: [A, two]}\n",
		"nested select in auto":     baseProxies + "proxy-groups:\n  - {name: S, type: select, proxies: [one]}\n  - {name: A, type: url-test, proxies: [S, two]}\n",
		"nested pruned grp in auto": withSkipped + "proxy-groups:\n  - {name: E, type: select, proxies: [Bad]}\n  - {name: A, type: url-test, proxies: [E, one]}\n",
		"dup option in auto":        baseProxies + "proxy-groups:\n  - {name: A, type: url-test, proxies: [one, one]}\n",
		"dangling proxy in auto":    baseProxies + "proxy-groups:\n  - {name: A, type: url-test, proxies: [one, MISSING]}\n",
		"hidden unselected cycle":   baseProxies + "proxy-groups:\n  - {name: P, type: select, proxies: [one, C1]}\n  - {name: C1, type: select, proxies: [C2]}\n  - {name: C2, type: select, proxies: [C1]}\n",
		"implicit DIRECT prune":     withSkipped + "proxy-groups:\n  - {name: P, type: select, proxies: [Bad, DIRECT]}\n",
		"implicit DIRECT fallback":  withSkipped + "proxy-groups:\n  - {name: P, type: select, proxies: [Bad, DIRECT, one], selected: Bad}\n",
		"implicit DIRECT via auto":  withSkipped + "proxy-groups:\n  - {name: A, type: url-test, proxies: [Bad]}\n  - {name: P, type: select, proxies: [A, DIRECT]}\n",
		"implicit DIRECT nested":    withSkipped + "proxy-groups:\n  - {name: D, type: select, proxies: [DIRECT]}\n  - {name: P, type: select, proxies: [Bad, D]}\n",
		"MATCH emptied auto":        withSkipped + "proxy-groups:\n  - {name: A, type: url-test, proxies: [Bad]}\nrules:\n  - MATCH,A\n",
		"reserved exact tag":        baseProxies + "proxy-groups:\n  - {name: \"elarni-exact:x\", type: url-test, proxies: [one]}\n",
		"lazy directive":            baseProxies + "proxy-groups:\n  - {name: A, type: url-test, proxies: [one], lazy: true}\n",
		"use directive":             baseProxies + "proxy-groups:\n  - {name: A, type: url-test, proxies: [one], use: [prov]}\n",
		"include-all":               baseProxies + "proxy-groups:\n  - {name: A, type: url-test, proxies: [one], include-all: true}\n",
		"include-all-proxies":       baseProxies + "proxy-groups:\n  - {name: A, type: url-test, proxies: [one], include-all-proxies: true}\n",
		"include-all-providers":     baseProxies + "proxy-groups:\n  - {name: A, type: url-test, proxies: [one], include-all-providers: true}\n",
		"filter":                    baseProxies + "proxy-groups:\n  - {name: A, type: url-test, proxies: [one], filter: \".*\"}\n",
		"exclude-filter":            baseProxies + "proxy-groups:\n  - {name: A, type: url-test, proxies: [one], exclude-filter: \"bad\"}\n",
		"exclude-type":              baseProxies + "proxy-groups:\n  - {name: A, type: url-test, proxies: [one], exclude-type: \"ss\"}\n",
		"expected-status":           baseProxies + "proxy-groups:\n  - {name: A, type: url-test, proxies: [one], expected-status: 204}\n",
		"group dialer-proxy":        baseProxies + "proxy-groups:\n  - {name: A, type: url-test, proxies: [one], dialer-proxy: two}\n",
		"load-balance strategy":     baseProxies + "proxy-groups:\n  - {name: A, type: load-balance, proxies: [one, two]}\n",
		"relay strategy":            baseProxies + "proxy-groups:\n  - {name: A, type: relay, proxies: [one, two]}\n",
		"proxy-providers":           baseProxies + "proxy-providers:\n  p: {type: http, url: https://example.invalid/p.yaml}\n",
		"rule-providers":            baseProxies + "rule-providers:\n  r: {type: http, url: https://example.invalid/r.yaml}\n",
		"top-level script":          baseProxies + "script:\n  code: \"return 'DIRECT'\"\n",
		"yaml merge key in group":   baseProxies + "proxy-groups:\n  - &g {name: A, type: url-test, proxies: [one]}\n  - {<<: *g, name: B}\n",
		"forged cap in yaml":        baseProxies + "policyGroupImportVersion: 1\n",
	}
	for name, yamlText := range rejected {
		if _, err := ImportClientProfilesWithOptions(yamlText, v1Consent); err == nil {
			t.Errorf("invalid Clash case %q unexpectedly imported", name)
		}
	}
}

func TestClashRound1FindingsGlobalPruningScalarNamesAndStaticErrors(t *testing.T) {
	v0 := ClientImportOptions{PolicyGroupImportVersion: PolicyGroupImportDisabled}
	v1 := ClientImportOptions{PolicyGroupImportVersion: PolicyGroupImportV1}

	const withSkipped = `proxies:
  - {name: one, type: socks5, server: 127.0.0.1, port: 1080}
  - {name: Bad, type: snell, server: 127.0.0.1, port: 1080}
`
	// Finding 1: mode: global pruning must never silently introduce DIRECT (explicit or implicit GLOBAL).
	globalRejected := map[string]struct {
		yaml string
		opts ClientImportOptions
	}{
		"explicit fallback GLOBAL emptied": {
			yaml: "mode: global\n" + withSkipped + `proxy-groups:
  - {name: GLOBAL, type: fallback, proxies: [Bad]}
  - {name: D, type: select, proxies: [DIRECT, one]}
`,
			opts: v1,
		},
		"explicit url-test GLOBAL emptied": {
			yaml: "mode: global\n" + withSkipped + `proxy-groups:
  - {name: GLOBAL, type: url-test, proxies: [Bad]}
  - {name: D, type: select, proxies: [DIRECT, one]}
`,
			opts: v1,
		},
		"explicit select GLOBAL emptied v0": {
			yaml: "mode: global\n" + withSkipped + `proxy-groups:
  - {name: GLOBAL, type: select, proxies: [Bad]}
  - {name: D, type: select, proxies: [DIRECT, one]}
`,
			opts: v0,
		},
		"implicit GLOBAL shifted to DIRECT via emptied fallback": {
			yaml: "mode: global\n" + withSkipped + `proxy-groups:
  - {name: A, type: fallback, proxies: [Bad]}
  - {name: D, type: select, proxies: [DIRECT, one]}
`,
			opts: v1,
		},
		"implicit GLOBAL shifted to DIRECT via emptied select v0": {
			yaml: "mode: global\n" + withSkipped + `proxy-groups:
  - {name: A, type: select, proxies: [Bad]}
  - {name: D, type: select, proxies: [DIRECT, one]}
`,
			opts: v0,
		},
		"explicit GLOBAL pruned into DIRECT": {
			yaml: "mode: global\n" + withSkipped + `proxy-groups:
  - {name: GLOBAL, type: select, proxies: [Bad, DIRECT, one]}
`,
			opts: v1,
		},
	}
	for name, tc := range globalRejected {
		if _, err := ImportClientProfilesWithOptions(tc.yaml, tc.opts); err == nil {
			t.Errorf("mode: global pruning case %q unexpectedly imported", name)
		}
	}
	// Explicit manual DIRECT on GLOBAL or already-first implicit GLOBAL group stays allowed.
	for name, tc := range map[string]struct {
		yaml string
		opts ClientImportOptions
	}{
		"explicit GLOBAL DIRECT": {
			yaml: "mode: global\n" + withSkipped + `proxy-groups:
  - {name: GLOBAL, type: select, proxies: [DIRECT, one]}
`,
			opts: v0,
		},
		"implicit GLOBAL already first DIRECT": {
			yaml: "mode: global\n" + withSkipped + `proxy-groups:
  - {name: D, type: select, proxies: [DIRECT, one]}
`,
			opts: v0,
		},
	} {
		if _, err := ImportClientProfilesWithOptions(tc.yaml, tc.opts); err != nil {
			t.Errorf("valid mode: global case %q failed: %v", name, err)
		}
	}

	// Finding 4: unquoted YAML scalar names (123, 2025-01-01, true) stay accepted in manual select
	// groups at capability 0 and 1, while automatic numeric fields remain strict integers.
	scalarSelectYAML := `proxies:
  - {name: 123, type: socks5, server: 127.0.0.1, port: 1080}
  - {name: 2025-01-02, type: socks5, server: 127.0.0.1, port: 1081}
  - {name: true, type: socks5, server: 127.0.0.1, port: 1082}
  - {name: 999, type: snell, server: 127.0.0.1, port: 1083}
proxy-groups:
  - {name: 2025-01-01, type: select, proxies: [999, 123, 2025-01-02, true], selected: 2025-01-02}
  - {name: false, type: select, proxies: [2025-01-02, true], selected: true}
  - {name: 456, type: select, proxies: [123, true], selected: null}
rules:
  - MATCH,456
`
	for _, opts := range []ClientImportOptions{v0, v1} {
		res, err := ImportClientProfilesWithOptions(scalarSelectYAML, opts)
		if err != nil {
			t.Fatalf("unquoted scalar select YAML failed (v=%d): %v", opts.PolicyGroupImportVersion, err)
		}
		var parsed struct {
			Groups []struct {
				Name     string   `json:"name"`
				Options  []string `json:"options"`
				Selected string   `json:"selected"`
			} `json:"elarniGroups"`
		}
		if err := json.Unmarshal(res.Profiles[0].Config, &parsed); err != nil {
			t.Fatal(err)
		}
		if len(parsed.Groups) != 3 ||
			parsed.Groups[0].Name != "2025-01-01" || parsed.Groups[0].Selected != "2025-01-02" ||
			!slices.Equal(parsed.Groups[0].Options, []string{"123", "2025-01-02", "true"}) ||
			parsed.Groups[1].Name != "false" || parsed.Groups[1].Selected != "true" ||
			parsed.Groups[2].Name != "456" || parsed.Groups[2].Selected != "123" {
			t.Fatalf("unexpected decoded scalar groups (v=%d): %+v", opts.PolicyGroupImportVersion, parsed.Groups)
		}
	}
	// Strict integer enforcement for automatic fields remains intact.
	for name, badField := range map[string]string{
		"bool interval":    "interval: true",
		"bool tolerance":   "tolerance: true",
		"string tolerance": `tolerance: "50"`,
	} {
		yamlText := "proxies:\n  - {name: 123, type: socks5, server: 127.0.0.1, port: 1080}\n" +
			"proxy-groups:\n  - {name: 456, type: url-test, proxies: [123], " + badField + "}\n"
		if _, err := ImportClientProfilesWithOptions(yamlText, v1); err == nil {
			t.Errorf("automatic group with %s unexpectedly accepted", name)
		}
	}

	// Finding 5: Go error strings must not echo untrusted raw group type/field/name values.
	for name, tc := range map[string]struct {
		yaml     string
		opts     ClientImportOptions
		sentinel string
	}{
		"unknown group type v0": {
			yaml:     "proxies:\n  - {name: one, type: socks5, server: 127.0.0.1, port: 1080}\nproxy-groups:\n  - {name: A, type: secret-sentinel-type-v0, proxies: [one]}\n",
			opts:     v0,
			sentinel: "secret-sentinel-type-v0",
		},
		"unknown group type v1": {
			yaml:     "proxies:\n  - {name: one, type: socks5, server: 127.0.0.1, port: 1080}\nproxy-groups:\n  - {name: A, type: secret-sentinel-type-v1, proxies: [one]}\n",
			opts:     v1,
			sentinel: "secret-sentinel-type-v1",
		},
		"unknown group field": {
			yaml:     "proxies:\n  - {name: one, type: socks5, server: 127.0.0.1, port: 1080}\nproxy-groups:\n  - {name: A, type: url-test, proxies: [one], secret-sentinel-field: 1}\n",
			opts:     v1,
			sentinel: "secret-sentinel-field",
		},
		"reserved proxy name": {
			yaml:     "proxies:\n  - {name: elarni-policy-secret-xyz, type: socks5, server: 127.0.0.1, port: 1080}\n",
			opts:     v1,
			sentinel: "elarni-policy-secret-xyz",
		},
	} {
		_, err := ImportClientProfilesWithOptions(tc.yaml, tc.opts)
		if err == nil {
			t.Fatalf("%s unexpectedly succeeded", name)
		}
		if strings.Contains(err.Error(), tc.sentinel) {
			t.Errorf("%s echoed untrusted value %q in error: %v", name, tc.sentinel, err)
		}
	}
}

// What the build does not import is told apart from a broken input, however the input is written and whatever else in it is
// refused first: the apps keep the saved subscription as it is.
func TestImportNamesDisabledPolicyGroups(t *testing.T) {
	const proxies = "proxies:\n  - {name: A, type: socks5, server: 127.0.0.1, port: 1080}\n"
	const auto = "proxy-groups:\n  - {name: Auto, type: url-test, proxies: [A], interval: 300}\n"
	const outbounds = `"outbounds":[{"tag":"a","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":1080}]}},{"tag":"Auto","protocol":"blackhole","settings":{}}]`
	const group = `[{"name":"Auto","type":"fallback","options":["a"]}]`
	disabled := map[string]string{
		"automatic group":                              proxies + auto,
		"automatic group, not a proxy":                 auto,
		"automatic group beside another refused field": proxies + "tun: {enable: true}\n" + auto,
		"quoted keys":                                  proxies + "\"proxy-groups\":\n  - \"name\": Auto\n    \"type\": \"fallback\"\n    \"proxies\": [A]\n",
		"merged from an anchor":                        proxies + "proxy-groups:\n  - &base {name: Auto, type: url-test, proxies: [A]}\n  - {<<: *base, name: Other}\n",
		"relay":                                        proxies + "proxy-groups:\n  - {name: R, type: relay, proxies: [A]}\n",
		"providers":                                    proxies + "tun: {enable: true}\nproxy-providers: {p: {type: http}}\n",
		"providers alone":                              "proxy-providers:\n  p: {type: http}\n",
		"rule providers":                               proxies + "rule-providers: {}\n",
		"forged capability":                            proxies + "policyGroupImportVersion: 1\n",
		"forged policy":                                proxies + "elarniPolicy: {}\n",
		"Clash file in JSON":                           `{"proxies":[{"name":"A","type":"socks5","server":"127.0.0.1","port":1080}],"proxy-groups":[{"name":"Auto","type":"url-test","proxies":["A"]}]}`,
		"group in Xray JSON":                           `{` + outbounds + `,"elarniGroups":` + group + `}`,
		"group with escaped name":                      `{` + outbounds + `,"\u0065larniGroups":` + group + `}`,
		"group with a folded key":                      `{` + outbounds + `,"elarniGroup\u017f":` + group + `}`,
		"group with an escaped type":                   `{` + outbounds + `,"elarniGroups":[{"name":"Auto","type":"fall\u0062ack","options":["a"]}]}`,
		"forged in Xray JSON":                          `{` + outbounds + `,"\u0070olicyGroupImportVersion":1}`,
		"group in an Xray array":                       `[{` + outbounds + `},{` + outbounds + `,"elarniGroups":` + group + `}]`,
		"compiled policy in an Xray array":             `[{` + outbounds + `},{` + outbounds + `,"elarniPolicy":{}}]`,
		"manifest in an Xray array":                    `[{` + outbounds + `},{` + outbounds + `,"policyManifest":{},"routing":{"script":"return 1"}}]`,
		"manifest alone in an Xray array":              `[{` + outbounds + `,"policyManifest":{}}]`,
		"group beside an escaped emoji":                `{"proxies":[{"name":"\ud83c\udf0d","type":"socks5","server":"127.0.0.1","port":1080}],"proxy-groups":[{"name":"Auto","type":"url-test","proxies":["\ud83c\udf0d"]}]}`,
		"providers beside an escaped emoji":            `{"proxies":[{"name":"\ud83c\udf0d","type":"socks5","server":"127.0.0.1","port":1080}],"proxy-providers":{}}`,
		"manifest beside an escaped emoji":             `{"remarks":"\ud83c\udf0d",` + outbounds + `,"policyManifest":{}}`,
		"providers beside a large number":              `{"proxy-providers":{},"note":"\ud83c\udf0d","n":1e400}`,
		"providers beside a control character":         `{"proxy-providers":{},"note":"\u007f"}`,
		"providers beside half an emoji":               `{"proxy-providers":{},"note":"\ud83c"}`,
		"providers beside a repeated key":              `{"n":null,"n":[true,{}],"proxy-providers":{}}`,
		"group with a repeated key":                    `{"proxy-groups":[{"name":"A","name":"B","type":"url-test","proxies":["X"]}]}`,
	}
	ordinary := map[string]string{
		"broken manual group":  proxies + "proxy-groups:\n  - {name: M, type: select, proxies: [Missing]}\n",
		"other refused field":  proxies + "tun: {enable: true}\n",
		"broken link":          "vless://broken",
		"broken Xray":          `{"outbounds":[{"protocol":"unknown"}]}`,
		"name in a comment":    "# policyGroupImportVersion: 1\nvless://broken",
		"broken Clash in JSON": `{"proxies":[],"name":"\ud83c\udf0d"}`,
		"group without a type": `{"proxies":[],"proxy-groups":[{"name":"M","type":null},{"name":"N","type":"select"}]}`,
		"list in JSON":         `["proxy-providers",{"proxy-providers":{}}]`,
		"group typed twice":    `{"proxy-groups":[{"name":"M","type":"url-test","type":"select"}]}`,
	}
	for want, inputs := range map[bool]map[string]string{true: disabled, false: ordinary} {
		for name, input := range inputs {
			for form, text := range map[string]string{"plain": input, "base64": base64.StdEncoding.EncodeToString([]byte(input))} {
				_, err := ImportFeedProfiles(text, "https://feed.example/sub")
				if err == nil || (err == ErrPolicyGroupImportDisabled) != want {
					t.Errorf("%s (%s): %v, disabled should be %v", name, form, err, want)
				}
			}
		}
	}
	// With the capability a refused input is a broken one.
	_, err := ImportClientProfilesWithOptions(proxies+"tun: {}\n"+auto, ClientImportOptions{PolicyGroupImportVersion: PolicyGroupImportV1})
	if err == nil || errors.Is(err, ErrPolicyGroupImportDisabled) {
		t.Errorf("enabled import: %v", err)
	}
}

// Clash reads the mode in any letter case.
func TestClashModeInAnyLetterCase(t *testing.T) {
	const file = "mode: %s\nproxies:\n  - {name: a, type: socks5, server: 127.0.0.1, port: 1080}\nrules:\n  - MATCH,a\n"
	for _, mode := range []string{"rule", "global", "Rule", "Global", "RULE"} {
		t.Run(mode, func(t *testing.T) {
			if result, err := ImportClientProfiles(fmt.Sprintf(file, mode)); err != nil || len(result.Profiles) == 0 {
				t.Fatalf("mode: %s: no server was imported: %v", mode, err)
			}
		})
	}
}

// The app recognizes a server after a refresh, and in a routing policy, by its whole JSON (elarni-domain,
// catalog.rs), unset keys included: a key that comes or goes makes it another server.
func TestImportedServersKeepTheirSettingsKeys(t *testing.T) {
	const id = "00000000-0000-4000-8000-000000000001"
	vless := `{"address":"192.0.2.1","port":443,"level":0,"email":"","id":"` + id + `","flow":"","seed":"","encryption":"none","reverse":null,"testpre":0,"testseed":null,"vnext":null}`
	vmess := `{"address":"192.0.2.1","port":443,"level":0,"email":"","id":"` + id + `","security":"auto","experiments":"","vnext":null}`
	trojan := `{"address":"192.0.2.1","port":443,"level":0,"email":"","password":"pw","flow":"","servers":null}`
	shadowsocks := `{"address":"192.0.2.1","port":443,"level":0,"email":"","method":"aes-256-gcm","password":"pw","servers":null}`
	socks := `{"address":"192.0.2.1","port":443,"level":0,"email":"","user":"u","pass":"p","servers":null}`
	http := `{"address":"192.0.2.1","port":443,"level":0,"email":"","user":"u","pass":"p","headers":null,"servers":null}`
	hysteria := `{"version":2,"address":"192.0.2.1","port":443}`
	clash := func(fields string) string {
		return "proxies:\n  - {name: fixture, server: 192.0.2.1, port: 443, " + fields + "}\n"
	}
	for _, test := range []struct{ name, source, settings string }{
		{"VLESS link", "vless://" + id + "@192.0.2.1:443?security=tls&sni=example.com", vless},
		{"VLESS in Clash", clash("type: vless, uuid: " + id + ", tls: true, servername: example.com"), vless},
		{"VMess link", "vmess://" + id + "@192.0.2.1:443?encryption=auto", vmess},
		{"VMess QR link", "vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"add":"192.0.2.1","port":443,"id":"`+id+`","scy":"auto"}`)), vmess},
		{"VMess in Clash", clash("type: vmess, alterId: 0, cipher: auto, uuid: " + id), vmess},
		{"Trojan link", "trojan://pw@192.0.2.1:443?sni=example.com", trojan},
		{"Trojan in Clash", clash("type: trojan, password: pw, sni: example.com"), trojan},
		{"Shadowsocks link", "ss://YWVzLTI1Ni1nY206cHc@192.0.2.1:443", shadowsocks},
		{"Shadowsocks in Clash", clash("type: ss, cipher: aes-256-gcm, password: pw"), shadowsocks},
		{"SOCKS link", "socks://u:p@192.0.2.1:443", socks},
		{"SOCKS in Clash", clash("type: socks5, username: u, password: p"), socks},
		{"HTTP link", "http://u:p@192.0.2.1:443", http},
		{"Hysteria2 link", "hy2://pw@192.0.2.1:443?sni=example.com", hysteria},
		{"Hysteria2 in Clash", clash("type: hysteria2, password: pw, sni: example.com"), hysteria},
	} {
		t.Run(test.name, func(t *testing.T) {
			imported, err := ImportClientProfiles(test.source)
			if err != nil {
				t.Fatal(err)
			}
			var root struct {
				Outbounds []struct{ Settings map[string]any }
			}
			var want map[string]any
			if err := errors.Join(json.Unmarshal(imported.Profiles[0].Config, &root), json.Unmarshal([]byte(test.settings), &want)); err != nil {
				t.Fatal(err)
			}
			if got := root.Outbounds[0].Settings; !reflect.DeepEqual(got, want) {
				t.Errorf("settings %v, want %v", got, want)
			}
		})
	}
}
