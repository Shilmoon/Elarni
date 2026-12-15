package share

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"image/png"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"
)

// xdnsLinkC is example C of the integration plan: the bounded VLESS share form of example A.
const xdnsLinkC = "vless://00000000-0000-4000-8000-000000000001@192.0.2.10:53?encryption=none&security=tls&sni=vpn.example.com&type=kcp&mtu=1350&tti=200&fm=%7B%22udp%22%3A%5B%7B%22type%22%3A%22xdns%22%2C%22settings%22%3A%7B%22domains%22%3A%5B%7B%22names%22%3A%5B%22t.example.com%22%5D%2C%22types%22%3A%5B16%5D%2C%22edns0%22%3A1232%7D%5D%2C%22resolvers%22%3A%5B%7B%22addrs%22%3A%5B%22udp%3A%2F%2F192.0.2.53%3A53%22%2C%22udp%3A%2F%2F%5B2001%3Adb8%3A%3A53%5D%3A53%22%5D%7D%5D%2C%22extraPoll%22%3A0%7D%7D%5D%7D#Example%20DNS"

const xdnsPlainLink = "vless://00000000-0000-4000-8000-000000000002@plain.example.com:443?encryption=none&security=tls&sni=plain.example.com#Plain"

// xdnsExampleA is the corpus case every form of the example converts to.
func xdnsExampleA(t *testing.T) string {
	t.Helper()
	for _, c := range xdnsCases(t) {
		if c.Name == "accept: example A" {
			return c.Raw
		}
	}
	t.Fatal("example A is not in the corpus")
	return ""
}

// xdnsLiteral decodes JSON with its number literals kept.
func xdnsLiteral(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	value, err := decodeStrictJSONFrom(decoder)
	if err != nil {
		t.Fatalf("%v in %s", err, raw)
	}
	return value.(map[string]any)
}

func xdnsLinkOf(t *testing.T, link string) ([]byte, string, error) {
	t.Helper()
	u, err := parseClientLink(link)
	if err != nil {
		t.Fatal(err)
	}
	return xdnsLinkProfile(u)
}

// xdnsNamed is a converted link as the profile the app keeps: with its name as remarks.
func xdnsNamed(t *testing.T, raw []byte, name string) []byte {
	t.Helper()
	profile := xdnsLiteral(t, raw)
	profile["remarks"] = name
	named, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	return named
}

func TestXDNSLinkConvertsToExampleA(t *testing.T) {
	raw, name, err := xdnsLinkOf(t, xdnsLinkC)
	if err != nil || name != "Example DNS" {
		t.Fatalf("example C: name %q, %v", name, err)
	}
	want := xdnsLiteral(t, []byte(xdnsExampleA(t)))
	delete(want, "remarks")
	got := xdnsLiteral(t, raw)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("example C converts to %s, want example A", raw)
	}
	link, err := url.Parse(xdnsLinkC)
	if err != nil {
		t.Fatal(err)
	}
	stream := got["outbounds"].([]any)[0].(map[string]any)["streamSettings"].(map[string]any)
	if !reflect.DeepEqual(stream["finalmask"], xdnsLiteral(t, []byte(link.Query().Get("fm")))) {
		t.Errorf("the profile's mask %v is not the link's", stream["finalmask"])
	}
	if err := xdnsCandidate(xdnsCase{Raw: string(raw), DocumentationAddressesArePublic: true}); err != nil {
		t.Errorf("the grammar refuses the converted link: %v", err)
	}
	var refusal *xdnsRefusal
	if err := validateXDNSCandidate(raw); !errors.As(err, &refusal) || refusal.Category != xdnsCategoryAddress {
		t.Errorf("under the production address policy: %v, want an address refusal", err)
	}
	// A link without mtu and tti names no kcpSettings.
	short, _, err := xdnsLinkOf(t, strings.Replace(xdnsLinkC, "&mtu=1350&tti=200", "", 1))
	if err != nil || strings.Contains(string(short), "kcpSettings") {
		t.Errorf("without mtu and tti: %s, %v", short, err)
	}
}

func TestXDNSLinkRoundTrip(t *testing.T) {
	first, name, err := xdnsLinkOf(t, xdnsLinkC)
	if err != nil {
		t.Fatal(err)
	}
	link, ok := xdnsShareLink(xdnsNamed(t, first, name))
	if !ok {
		t.Fatal("the converted link has no link form")
	}
	again, againName, err := xdnsLinkOf(t, link)
	if err != nil || !bytes.Equal(again, first) || againName != name {
		t.Fatalf("%s converts to %s (%q, %v), want %s", link, again, againName, err, first)
	}
	if second, ok := xdnsShareLink(xdnsNamed(t, again, againName)); !ok || second != link {
		t.Errorf("the second export is %q, want %q", second, link)
	}
	// The fields come in example C's order, and a mask's keys as the profile has them: example A
	// is shared as C itself.
	fields, _, _ := strings.Cut(xdnsLinkC, "fm=")
	if !strings.HasPrefix(link, fields) || !strings.HasSuffix(link, "#Example%20DNS") {
		t.Errorf("exported %q, want the fields of %q", link, fields)
	}
	for _, profile := range []string{xdnsExampleA(t), strings.Replace(xdnsExampleA(t), `"tag": "proxy"`, `"tag": "other"`, 1)} {
		if shared, err := ConvertXrayJsonToShareLinks([]byte(profile)); err != nil || shared != xdnsLinkC {
			t.Errorf("example A is shared as %q (%v), want example C", shared, err)
		}
	}
}

// Whatever the bounded form cannot say, or says twice, refuses the link where it is converted.
func TestXDNSLinkRefusals(t *testing.T) {
	const key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	head, _, _ := strings.Cut(xdnsLinkC, "#")
	bare, escaped, _ := strings.Cut(head, "&fm=")
	mask, err := url.QueryUnescape(escaped)
	if err != nil {
		t.Fatal(err)
	}
	fm := func(text string) string { return "&fm=" + url.QueryEscape(text) }
	swap := func(old, new string) string { return strings.Replace(head, old, new, 1) }
	cases := map[string]string{
		"fm twice":             head + "&fm=" + escaped,
		"fm malformed":         bare + "&fm=%ZZ",
		"fm repeated key":      bare + fm(strings.Replace(mask, `{"udp":`, `{"udp":[],"udp":`, 1)),
		"fm case-folded key":   bare + fm(strings.Replace(mask, `{"udp":`, `{"UDP":[],"udp":`, 1)),
		"fm array":             bare + fm("["+mask+"]"),
		"fm invalid byte":      bare + "&fm=" + strings.Replace(escaped, "t.example.com", "%FF.example.com", 1),
		"encryption aes":       swap("encryption=none", "encryption=aes"),
		"encryption empty":     swap("encryption=none", "encryption="),
		"security reality":     swap("security=tls", "security=reality"),
		"security none":        swap("security=tls", "security=none"),
		"no security":          swap("&security=tls", ""),
		"no sni":               swap("&sni=vpn.example.com", ""),
		"empty sni":            swap("sni=vpn.example.com", "sni="),
		"no type":              swap("&type=kcp", ""),
		"type ws":              swap("type=kcp", "type=ws"),
		"mtu with a plus":      swap("mtu=1350", "mtu=%2B1350"),
		"mtu with a space":     swap("mtu=1350", "mtu=+1350"),
		"mtu leading zero":     swap("mtu=1350", "mtu=01350"),
		"mtu fraction":         swap("mtu=1350", "mtu=1350.0"),
		"mtu empty":            swap("mtu=1350", "mtu="),
		"tti negative":         swap("tti=200", "tti=-200"),
		"tti hexadecimal":      swap("tti=200", "tti=0xc8"),
		"no port":              swap("192.0.2.10:53", "192.0.2.10"),
		"trojan":               "trojan://fixture@192.0.2.10:53?security=tls&sni=vpn.example.com&type=kcp&fm=" + escaped,
		"trojan, type XDNS":    "trojan://fixture@192.0.2.10:53?security=tls&sni=vpn.example.com&type=kcp" + fm(strings.Replace(mask, `"xdns"`, `"XDNS"`, 1)),
		"vmess":                "vmess://00000000-0000-4000-8000-000000000001@192.0.2.10:53?security=tls&sni=vpn.example.com&type=kcp&fm=" + escaped,
		"shadowsocks":          "ss://YWVzLTI1Ni1nY206Zml4dHVyZQ@192.0.2.10:53?type=kcp&fm=" + escaped,
		"shadowsocks plugin":   "ss://YWVzLTI1Ni1nY206Zml4dHVyZQ@192.0.2.10:53?plugin=obfs-local%3Bobfs%3Dhttp&fm=" + escaped,
		"hysteria2":            "hy2://fixture@192.0.2.10:53?sni=vpn.example.com&fm=" + escaped,
		"tuic":                 "tuic://00000000-0000-4000-8000-000000000001:fixture@192.0.2.10:53?sni=vpn.example.com&alpn=h3&congestion_control=bbr&fm=" + escaped,
		"wireguard":            "wireguard://" + url.PathEscape(key) + "@192.0.2.10:53?address=10.20.0.2/32&publickey=" + url.QueryEscape(key) + "&fm=" + escaped,
		"socks":                "socks://192.0.2.10:53?fm=" + escaped,
		"a second, plain mask": bare + fm(linkMaskSalamander) + "&fm=" + escaped,
	}
	for _, extra := range []string{"fp=chrome", "alpn=h2", "allowInsecure=0", "insecure=0", "allow_insecure=0", "headerType=none",
		"seed=fixture", "flow=xtls-rprx-vision", "host=vpn.example.com", "path=%2F", "pcs=00", "ech=AA", "Security=tls", "extra=%7B%7D"} {
		cases["extra "+extra] = head + "&" + extra
	}
	for _, again := range []string{"encryption=none", "security=tls", "sni=vpn.example.com", "type=kcp", "mtu=1350", "tti=200"} {
		cases["twice "+again] = head + "&" + again
	}
	for name, link := range cases {
		if strings.HasPrefix(link, "vless://") {
			if raw, _, err := xdnsLinkOf(t, link); err == nil {
				t.Errorf("%s: converted to %s", name, raw)
			}
		}
		want := "invalid or unsupported client link on line 1"
		if name == "wireguard" {
			want = "XDNS is only accepted on a VLESS link"
		}
		if imported, err := ImportClientProfiles(link + "#Fixture"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: imported %v, %v; want %q", name, imported, err, want)
		}
	}
	// The bounded form is an XDNS link's alone: without the mask it is an ordinary mKCP link.
	for name, link := range map[string]string{"no fm": bare, "fm empty": bare + "&fm=", "fm null": bare + "&fm=null", "a plain mask": bare + fm(linkMaskSalamander)} {
		if raw, _, err := xdnsLinkOf(t, link); err == nil {
			t.Errorf("%s: converted to %s", name, raw)
		}
		if imported, err := ImportClientProfiles(link); err != nil || len(imported.Profiles) != 1 {
			t.Errorf("%s: not imported as an ordinary link: %v", name, err)
		}
	}
}

// A legacy VMess link is Base64 of JSON no reader takes a mask from, so one that asks for XDNS
// under any reading of it is refused: beside a repeated field, in one of two "fm" members, or under
// a repeated key of the mask or of its text. Another mask stays unread.
func TestLegacyVMessLinkAskingXDNSIsRefused(t *testing.T) {
	_, escaped, _ := strings.Cut(strings.Split(xdnsLinkC, "#")[0], "&fm=")
	mask, err := url.QueryUnescape(escaped)
	if err != nil {
		t.Fatal(err)
	}
	text := func(mask string) string {
		quoted, _ := json.Marshal(mask)
		return string(quoted)
	}
	link := func(members string) string {
		return "vmess://" + base64.StdEncoding.EncodeToString([]byte(
			`{"add":"192.0.2.10","port":53,"id":"00000000-0000-4000-8000-000000000001","net":"kcp",`+members+`}`))
	}
	twice := strings.Replace(mask, `{"udp":`, `{"udp":[],"udp":`, 1)
	folded := strings.Replace(strings.TrimSuffix(mask, "}"), `{"udp":`, `{"UDP":`, 1) + `,"udp":[]}`
	typed := strings.Replace(mask, `"type":"xdns"`, `"type":"salamander","Type":"XDNS"`, 1)
	if twice == mask || !strings.HasPrefix(folded, `{"UDP":`) || typed == mask {
		t.Fatalf("example C's mask is not written as expected: %s", mask)
	}
	for name, members := range map[string]string{
		"an object":                    `"fm":` + mask,
		"its text":                     `"fm":` + text(mask),
		"under FM":                     `"FM":` + mask,
		"beside a repeated ps":         `"ps":"a","ps":"b","fm":` + mask,
		"its text beside a repeated v": `"v":"2","V":2,"fm":` + text(mask),
		"the second fm":                `"fm":` + linkMaskSalamander + `,"fm":` + mask,
		"the first fm":                 `"fm":` + mask + `,"fm":{}`,
		"fm beside FM":                 `"FM":` + text(mask) + `,"fm":null`,
		"a repeated udp":               `"fm":` + twice,
		"a folded udp":                 `"fm":` + folded,
		"a repeated type":              `"fm":` + typed,
		"a repeated udp in its text":   `"fm":` + text(twice),
		"a folded udp in its text":     `"fm":` + text(folded),
		"a repeated type in its text":  `"fm":` + text(typed),
	} {
		if imported, err := ImportClientProfiles(link(members)); err == nil || !strings.Contains(err.Error(), "invalid or unsupported client link on line 1") {
			t.Errorf("%s: imported %v, %v", name, imported, err)
		}
	}
	for name, members := range map[string]string{
		"no fm":                              `"ps":"a"`,
		"a repeated ps":                      `"ps":"a","ps":"b"`,
		"another mask":                       `"fm":` + linkMaskSalamander,
		"another mask beside a repeated ps":  `"ps":"a","ps":"b","fm":` + linkMaskSalamander,
		"another mask twice":                 `"fm":` + linkMaskSalamander + `,"FM":` + text(linkMaskOther),
		"another mask with a repeated key":   `"fm":` + strings.Replace(linkMaskSalamander, `{"udp":`, `{"udp":[],"udp":`, 1),
		"xdns that is not a UDP mask's type": `"fm":{"tcp":[{"type":"xdns"}],"udp":[{"settings":{"type":"xdns"}}],"type":"xdns"}`,
		"text that is not a mask":            `"fm":"xdns"`,
	} {
		if imported, err := ImportClientProfiles(link(members)); err != nil || len(imported.Profiles) != 1 || len(linkMaskPasswords(t, imported)) != 0 {
			t.Errorf("%s: imported %v, %v", name, imported, err)
		}
	}
}

// The link converts and the unchanged client policy then refuses it, as it refuses the profile.
func TestXDNSLinkStaysClosed(t *testing.T) {
	if imported, err := ImportClientProfiles(xdnsLinkC); err == nil || !strings.Contains(err.Error(), "unsupported client settings on line 1") {
		t.Errorf("example C: imported %v, %v", imported, err)
	}
	feed := xdnsLinkC + "\n" + xdnsPlainLink
	for name, load := range map[string]func() (*ClientImport, error){
		"import": func() (*ClientImport, error) { return ImportClientProfiles(feed) },
		"feed":   func() (*ClientImport, error) { return ImportFeedProfiles(feed, "https://provider.example.com/feed") },
	} {
		imported, err := load()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(imported.Profiles) != 1 || imported.Profiles[0].Name != "Plain" || len(imported.Notices) != 0 || imported.SkippedCount != 1 ||
			!reflect.DeepEqual(imported.Skipped, []SkippedProfile{{Name: "Example DNS", Kind: "vless"}}) {
			t.Errorf("%s: profiles %v, skipped %v (%d), notices %v", name, imported.Profiles, imported.Skipped, imported.SkippedCount, imported.Notices)
		}
	}

	direct := BackupNode{ID: "direct", Name: "Direct", Format: "xrayProfile",
		Config: map[string]any{"outbounds": []any{map[string]any{"protocol": "freedom", "tag": "proxy"}}}}
	raw, _, err := xdnsLinkOf(t, xdnsLinkC)
	if err != nil {
		t.Fatal(err)
	}
	tunnel := BackupNode{ID: "tunnel", Name: "Example DNS", Format: "xrayProfile"}
	if err := json.Unmarshal(raw, &tunnel.Config); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		nodes []BackupNode
		valid bool
	}{{[]BackupNode{direct}, true}, {[]BackupNode{direct, tunnel}, false}} {
		data, err := json.Marshal(CatalogBackup{Version: 1, Subscriptions: []BackupSubscription{{
			ID: "source", Name: "Fixture", URL: "https://provider.invalid/feed", Nodes: c.nodes}}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ValidateCatalogBackup(data); (err == nil) != c.valid {
			t.Errorf("a backup of %d nodes: %v, want valid %v", len(c.nodes), err, c.valid)
		}
	}
}

// Example C fits a QR code; the size above which a payload gets none is unchanged.
func TestXDNSLinkQR(t *testing.T) {
	encoded, err := ClientQR(xdnsLinkC)
	if err != nil {
		t.Fatal(err)
	}
	data, err := base64.StdEncoding.DecodeString(encoded["png"])
	if err != nil {
		t.Fatal(err)
	}
	picture, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	bitmap, err := gozxing.NewBinaryBitmapFromImage(picture)
	if err != nil {
		t.Fatal(err)
	}
	if decoded, err := qrcode.NewQRCodeReader().DecodeWithoutHints(bitmap); err != nil || decoded.GetText() != xdnsLinkC {
		t.Errorf("the QR code of example C reads as %v, %v", decoded, err)
	}
	if code, err := ClientQR(strings.Repeat("x", 2800)); err != nil || code["png"] == "" {
		t.Errorf("a 2800-byte payload has no QR code: %v", err)
	}
	if code, err := ClientQR(strings.Repeat("x", 2801)); err != nil || len(code) != 0 {
		t.Errorf("a 2801-byte payload: %d results, %v", len(code), err)
	}
}

// An XDNS profile that says more than the bounded form is shared whole, never as a link without it.
func TestXDNSExportFallsBackToJSON(t *testing.T) {
	a := xdnsExampleA(t)
	for name, profile := range map[string]string{
		"uplinkCapacity":   strings.Replace(a, `"tti": 200`, `"tti": 200, "uplinkCapacity": 5`, 1),
		"fingerprint":      strings.Replace(a, `"serverName": "vpn.example.com"`, `"serverName": "vpn.example.com", "fingerprint": "chrome"`, 1),
		"mux":              strings.Replace(a, `"protocol": "vless",`, `"protocol": "vless", "mux": {"enabled": false},`, 1),
		"mkcp":             strings.Replace(a, `"network": "kcp"`, `"network": "mkcp"`, 1),
		"another outbound": strings.Replace(a, "\n  ]\n}", ",\n    {\"protocol\": \"freedom\", \"tag\": \"direct\"}\n  ]\n}", 1),
		"FinalMask":        strings.Replace(a, `"finalmask"`, `"finalMask"`, 1),
	} {
		if profile == a {
			t.Fatalf("%s: example A has no such text to change", name)
		}
		if shared, err := ConvertXrayJsonToShareLinks([]byte(profile)); err != nil || shared != profile {
			t.Errorf("%s: shared as %q, %v", name, shared, err)
		}
	}
}
