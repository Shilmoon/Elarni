package share

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	incylink "github.com/INCY-DEV/incy-link-encoder/go"
	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"
	"github.com/xtls/xray-core/app/proxyman"
	manager "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/salamander"
	"github.com/xtls/xray-core/transport/internet/finalmask/udphop"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	"gopkg.in/yaml.v3"
	"image/png"
	"io"
	"net/url"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSubscriptionMigrationPreservesTokensAndRejectsUnsafeHints(t *testing.T) {
	const source = "https://old.example:8443/path/encoded%2Ftoken?key=a%2Bb"
	for _, test := range []struct {
		body, headers map[string]string
		want          string
		invalid       bool
	}{
		{body: map[string]string{"new-domain": "new.example"}, want: "https://new.example:8443/path/encoded%2Ftoken?key=a%2Bb"},
		{body: map[string]string{"new-domain": "old.example"}, want: ""},
		{body: map[string]string{"new-url": source}, want: ""},
		{body: map[string]string{"new-url": "https://body.example/feed"}, headers: map[string]string{"new-url": "https://header.example/new"}, want: "https://header.example/new"},
		{headers: map[string]string{"new-url": "http://new.example/feed"}, invalid: true},
		{headers: map[string]string{"new-url": "https://user:secret@new.example/feed"}, invalid: true},
		{headers: map[string]string{"new-domain": "new.example/path"}, invalid: true},
		{headers: map[string]string{"new-domain": "new.example:8443"}, invalid: true},
	} {
		got, err := SubscriptionMigrationURL(source, test.body, test.headers)
		if (err != nil) != test.invalid || got != test.want {
			t.Fatalf("migration result %q, error %v; expected %q invalid=%v", got, err, test.want, test.invalid)
		}
	}
	const profile = "vless://00000000-0000-4000-8000-000000000001@127.0.0.1:443?encryption=none#fixture"
	plain := "#new-domain next.example\n" + profile
	for _, input := range []string{plain, base64.StdEncoding.EncodeToString([]byte(plain))} {
		result, err := ImportClientProfiles(input)
		if err != nil || result.Migration["new-domain"] != "next.example" {
			t.Fatal("migration directive lost", err)
		}
	}
	// Happ writes body controls as "#name: value", Incy as "#name value".
	for _, body := range []string{"#new-url: https://next.example/feed\n#fallback-url: https://backup.example/feed\n" + profile,
		"#new-url https://next.example/feed\n#fallback-url https://backup.example/feed\n" + profile} {
		result, err := ImportClientProfiles(body)
		if err != nil || result.Migration["new-url"] != "https://next.example/feed" || result.Migration["fallback-url"] != "https://backup.example/feed" {
			t.Fatalf("body control lost from %q: %v %v", body, err, result)
		}
	}
}

// Happ's fallback-url: the provider's backup URL for when its main URL fails.
func TestSubscriptionFallbackURLIsValidatedLikeAMove(t *testing.T) {
	const source = "https://old.example/feed?token=a"
	for _, test := range []struct {
		body, headers map[string]string
		want          string
	}{
		{body: map[string]string{"fallback-url": "https://backup.example/feed?token=b"}, want: "https://backup.example/feed?token=b"},
		{body: map[string]string{"fallback-url": "https://body.example/feed"}, headers: map[string]string{"fallback-url": "https://header.example/feed"}, want: "https://header.example/feed"},
		{headers: map[string]string{"fallback-url": source}, want: ""},
		{headers: map[string]string{"fallback-url": "http://backup.example/feed"}, want: ""},
		{headers: map[string]string{"fallback-url": "https://user:secret@backup.example/feed"}, want: ""},
		{headers: map[string]string{"fallback-url": "not a url"}, want: ""},
		{want: ""},
	} {
		if got := SubscriptionFallbackURL(source, test.body, test.headers); got != test.want {
			t.Fatalf("fallback %q from %v %v, want %q", got, test.body, test.headers, test.want)
		}
	}
}

func TestClientSharingQRAndHiddenURLMetadata(t *testing.T) {
	const wire = "incy://add/https://sub.example.com/test-vector"
	encoded, err := ClientQR(wire)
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
	decoded, err := qrcode.NewQRCodeReader().DecodeWithoutHints(bitmap)
	if err != nil || decoded.GetText() != wire {
		t.Fatal("sharing QR lost the original link")
	}
	if large, err := ClientQR(strings.Repeat("x", 2801)); err != nil || len(large) != 0 {
		t.Fatal("large configuration must use Copy")
	}
	const profile = "socks://127.0.0.1:1080#Fixture"
	for _, body := range []string{"#hide-url: YES\n" + profile, base64.StdEncoding.EncodeToString([]byte("#hide-url: true\n" + profile))} {
		got, err := ImportClientProfiles(body)
		if err != nil || !got.HideURL {
			t.Fatal("hidden subscription URL marker lost")
		}
	}
}

func TestIncyInputsPreserveProfilesAndValidateCrypt1(t *testing.T) {
	const profile = "vless://00000000-0000-4000-8000-000000000001@192.0.2.1:443?encryption=none&security=tls&sni=example.com#Fixture"
	for _, input := range []string{"incy://add/" + profile, "incy://import/" + base64.StdEncoding.EncodeToString([]byte(profile)), "incy://import/?data=" + url.QueryEscape(profile)} {
		got, err := ImportClientProfiles(input)
		if err != nil || len(got.Profiles) != 1 || got.Profiles[0].Name != "Fixture" {
			t.Fatal("documented INCY profile wrapper failed")
		}
	}
	// Published upstream cross-platform vector, independent of this wrapper.
	const wire = "incy://crypt1/AAECAwQFBgcICQoLNyIQL3rDwRZqnyoD8pGKSLXP6o8NdSXQVSSALNbbUyIr__tWGFUexdIfKvvmDnuDGbmBvuppfNef6aKNZUwOm4c-Sg"
	got, err := NormalizeClientInput(wire)
	if err != nil || got.Text != "https://sub.example.com/test-vector" || got.ShareLink != wire || got.Kind != ClientInputSubscription {
		t.Fatal("crypt1 vector or original sharing format was lost")
	}
	// crypt1 carries only subscription URLs: a panel's root is one with a name or without (146.7).
	for _, test := range []struct{ target, name string }{
		{"https://sub.example.com/", ""}, {"https://sub.example.com/", "Root"}, {"http://192.0.2.1:2096/", ""}, {"https://sub.example.com", ""},
	} {
		link, err := incylink.EncryptLink(test.target, test.name)
		if err != nil {
			t.Fatal(err)
		}
		want := ClientInput{Text: test.target, Name: test.name, ShareLink: link, Kind: ClientInputSubscription}
		if got, err := NormalizeClientInput(link); err != nil || got != want {
			t.Errorf("crypt1 of %s named %q: %#v, %v; want %#v", test.target, test.name, got, err, want)
		}
	}
	for _, input := range []string{wire[:len(wire)-8] + "AAAAAAAA", "incy://crypt1/invalid", strings.Repeat("incy://add/", 6) + profile} {
		if _, err := NormalizeClientInput(input); err == nil {
			t.Fatal("invalid wrapped link accepted")
		}
	}
	if got, err := ImportClientProfiles("incy://crypt1/unsupported-provider-directive\n" + profile); err != nil || len(got.Profiles) != 1 {
		t.Fatal("mixed-feed directive broke the existing import contract")
	}
	for _, command := range []string{"elarni://routing/add/synthetic", "elarni://routing/onadd/synthetic", "elarni://routing/off"} {
		directive := command
		for _, input := range []string{directive + "\n" + profile, profile + "\n" + directive} {
			got, err := ImportClientProfiles(input)
			if err != nil || len(got.Profiles) != 1 || len(got.Directives) != 1 || got.Directives[0] != directive {
				t.Fatalf("branded routing directive was not preserved for strict domain decoding: %v", err)
			}
		}
	}
}

func TestSubscriptionImportSeparatesFragmentNameFromDownloadURL(t *testing.T) {
	const target = "https://sub.example.com:2096/sub/encoded%2Ftoken?key=a%2Bb%23c"
	const labelled = target + "#VPN%20%D0%A2%D0%B5%D1%81%D1%82"
	for _, input := range []string{labelled, "incy://add/" + labelled, base64.StdEncoding.EncodeToString([]byte(labelled))} {
		got, err := NormalizeClientInput(input)
		if err != nil || got.Text != target || got.Name != "VPN Тест" {
			t.Fatalf("subscription name or request URL changed: %#v, %v", got, err)
		}
		if _, err := feedTarget(got.Text); err != nil {
			t.Fatal("normalized subscription still rejected by downloader", err)
		}
	}
	// A panel's subscription may be its root, named in the fragment of an https link (probe N10-09).
	for input, want := range map[string]ClientInput{
		"https://sub.example.com/#VPN%20Name":         {Text: "https://sub.example.com/", Name: "VPN Name"},
		"https://sub.example.com/?token=a%2Bb#Root":   {Text: "https://sub.example.com/?token=a%2Bb", Name: "Root"},
		"happ://add/https://sub.example.com/#Wrapped": {Text: "https://sub.example.com/", Name: "Wrapped"},
		"http://192.0.2.1:2096/sub/token#Feed":        {Text: "http://192.0.2.1:2096/sub/token", Name: "Feed"},
		"https://sub.example.com/feed":                {Text: "https://sub.example.com/feed"},
	} {
		want.Kind = ClientInputSubscription
		got, err := NormalizeClientInput(input)
		if err != nil || got != want {
			t.Errorf("%s: %#v, %v; want %#v", input, got, err, want)
		} else if _, err := feedTarget(got.Text); err != nil {
			t.Errorf("%s: the downloader refuses %s: %v", input, got.Text, err)
		}
	}
	for _, input := range []string{
		"vless://00000000-0000-4000-8000-000000000001@192.0.2.1:443#VPN",
		"https://user:secret@example.com:443/path#Proxy",
		"https://example.com:443#Proxy",
		"https://t.me/proxy?server=192.0.2.1&port=443&secret=fixture#Telegram",
		// A root URL whose fragment cannot be a name stays a link, as before.
		"https://sub.example.com/#" + strings.Repeat("n", 129),
		// An HTTP proxy link with a root path, as JS URL.toString() writes it, stays a proxy (146.1).
		"http://203.0.113.5:8080/#Office",
		"http://192.0.2.1:2096/#Root",
		// A root or no path without a name is an HTTP proxy link too.
		"https://sub.example.com/",
		"https://sub.example.com",
	} {
		got, err := NormalizeClientInput(input)
		if err != nil || got != (ClientInput{Text: input, Kind: ClientInputLink}) {
			t.Errorf("%s: a link became %#v, %v", input, got, err)
		}
	}
	// Text the importer reads is a link, whatever URL it starts with.
	for _, input := range []string{"https://sub.example.com/feed\nhttps://sub.example.com/other", "https://sub.example.com/a b"} {
		if got, err := NormalizeClientInput(input); err != nil || got.Kind != ClientInputLink {
			t.Errorf("%q: %#v, %v", input, got, err)
		}
	}
}

type countedResponse struct {
	io.Reader
	closes atomic.Int32
}

func (r *countedResponse) Close() error { r.closes.Add(1); return nil }

func TestXHTTPResponsePublicationAndCancellationCloseTheBodyOnce(t *testing.T) {
	for i := 0; i < 100; i++ {
		response := &countedResponse{Reader: strings.NewReader("fixture")}
		reader := &splithttp.WaitReadCloser{Wait: make(chan struct{})}
		done := make(chan struct{})
		go func() { defer close(done); _, _ = reader.Read(make([]byte, 1)) }()
		var work sync.WaitGroup
		work.Add(2)
		go func() { defer work.Done(); reader.Set(response) }()
		go func() { defer work.Done(); _ = reader.Close() }()
		work.Wait()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("cancelled XHTTP response kept its reader blocked")
		}
		_ = reader.Close()
		if response.closes.Load() != 1 {
			t.Fatal("XHTTP response body leaked or closed twice")
		}
	}
}

type selectionFixture struct {
	outbound.Handler
	tag string
}

func (f selectionFixture) Tag() string { return f.tag }

func TestProviderSelectorsCannotSelectAppHelpersOrCollideInCache(t *testing.T) {
	m, err := manager.New(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tag := range []string{"e", "elarni-direct", "one", "two", "one,elarni-exact:two"} {
		if err := m.AddHandler(context.Background(), selectionFixture{tag: tag}); err != nil {
			t.Fatal(err)
		}
	}
	for _, fixture := range []struct{ selectors, expected []string }{
		{[]string{"elarni-exact:e"}, []string{"e"}},
		{[]string{"e"}, []string{"e", "elarni-direct"}},
		{[]string{"elarni-exact:one", "elarni-exact:two"}, []string{"one", "two"}},
		{[]string{"elarni-exact:one,elarni-exact:two"}, []string{"one,elarni-exact:two"}},
	} {
		if actual := m.Select(fixture.selectors); !slices.Equal(actual, fixture.expected) {
			t.Fatalf("selector returned %v; want %v", actual, fixture.expected)
		}
	}
}

// Trojan share links default to TLS even when they have no query string.
// Omitting optional transport parameters must not remove authentication of the peer.
func TestTrojanDefaultsToTLSWithoutQuery(t *testing.T) {
	for _, query := range []string{"", "?type=tcp", "?security=tls", "?security=none"} {
		t.Run(query, func(t *testing.T) {
			config, err := ConvertShareLinksToXrayJson("trojan://fixture-password@127.0.0.1:443" + query + "#Fixture")
			if err != nil {
				t.Fatal(err)
			}
			stream := config.OutboundConfigs[0].StreamSetting
			if query == "?security=none" {
				if stream == nil || stream.Security != "none" || stream.TLSSettings != nil {
					t.Fatal("explicit Trojan security setting changed")
				}
				return
			}
			if stream == nil || stream.Security != "tls" || stream.TLSSettings == nil {
				t.Fatal("Trojan link lost its default TLS configuration")
			}
			if stream.TLSSettings.AllowInsecure {
				t.Fatal("default TLS configuration disabled peer verification")
			}
		})
	}
}

func TestClientJSONArraysRetainWholeProfiles(t *testing.T) {
	text := `[{"remarks":"Fixture","dns":{"servers":["192.0.2.53"]},"outbounds":[{"tag":"one","protocol":"vless","settings":{"address":"127.0.0.1","port":443,"id":"00000000-0000-4000-8000-000000000001","encryption":"none"}}],"routing":{"rules":[{"type":"field","network":"tcp,udp","outboundTag":"one"}]}}]`
	for _, input := range []string{text, base64.RawURLEncoding.EncodeToString([]byte(text))} {
		result, err := ImportClientProfiles(input)
		if err != nil {
			t.Fatal(err)
		}
		if len(result.Profiles) != 1 || result.Profiles[0].Name != "Fixture" {
			t.Fatal("profile array was flattened or renamed")
		}
		var config map[string]json.RawMessage
		if err := json.Unmarshal(result.Profiles[0].Config, &config); err != nil {
			t.Fatal(err)
		}
		if string(config["dns"]) != `{"servers":["192.0.2.53"]}` || string(config["routing"]) != `{"rules":[{"type":"field","network":"tcp,udp","outboundTag":"one"}]}` {
			t.Fatal("provider DNS or routing was discarded")
		}
	}
}

func TestProviderDNSThatAsksTheSystemResolverIsReported(t *testing.T) {
	// Xray answers "localhost" (including bracketed/whitespace/empty-fragment spellings
	// normalized by net.ParseAddress and url.Parse), "+local" direct-dial schemes, and a DNS
	// block without servers from outside the tunnel.
	const outbounds = `"outbounds":[{"protocol":"vless","settings":{"address":"127.0.0.1","port":443,"id":"00000000-0000-4000-8000-000000000001","encryption":"none"}}]`
	for dns, want := range map[string]bool{
		`"dns":{"servers":["localhost","1.1.1.1"]},`:                                   true,
		`"dns":{"servers":["[localhost]","1.1.1.1"]},`:                                 true,
		`"dns":{"servers":[" localhost ","1.1.1.1"]},`:                                 true,
		`"dns":{"servers":["[ localhost# ]","1.1.1.1"]},`:                              true,
		`"dns":{"servers":[{"address":"LocalHost","domains":["geosite:private"]}]},`:   true,
		`"dns":{"servers":[{"address":"[localhost]","domains":["geosite:private"]}]},`: true,
		`"dns":{"servers":[{"address":" localhost ","domains":["geosite:private"]}]},`: true,
		`"dns":{"servers":["tcp+local://192.0.2.54"]},`:                                true,
		`"dns":{"servers":["[https+local://dns.example/dns-query]"]},`:                 true,
		`"dns":{"servers":[{"address":" https+local://dns.example/dns-query "}]},`:     true,
		`"dns":{"hosts":{"example.com":"192.0.2.1"}},`:                                 true,
		`"dns":{"servers":["1.1.1.1",{"address":"https://dns.example/dns-query"}]},`:   false,
		`"dns":{"servers":["1.1.1.1",{"address":"tcp://192.0.2.55"}]},`:                false,
		`"dns":null,`: false,
		``:            false,
	} {
		result, err := ImportClientProfiles(`[{"remarks":"Fixture",` + dns + outbounds + `}]`)
		if err != nil {
			t.Fatalf("%s: %v", dns, err)
		}
		if result.SystemResolverDNS != want {
			t.Fatalf("%s: systemResolverDNS is %v", dns, result.SystemResolverDNS)
		}
	}
}

// A member that cannot be imported is skipped and reported, the rest import; a feed with nothing
// to import still fails.
func TestPartialFeedsSkipWhatTheyCannotImport(t *testing.T) {
	valid := "vless://00000000-0000-4000-8000-000000000001@127.0.0.1:443?encryption=none"
	for input, kind := range map[string]string{valid + "\nvless://broken": "vless", valid + "\nunknown://broken": "unknown",
		"proxies:\n  - {name: valid, type: socks5, server: 127.0.0.1, port: 1080}\n  - {name: unknown, type: unsupported, server: 127.0.0.1, port: 1080}": "unsupported"} {
		result, err := ImportClientProfiles(input)
		if err != nil || len(result.Profiles) != 1 || result.SkippedCount != 1 || result.Skipped[0].Kind != kind {
			t.Fatalf("%q: %+v, %v", input, result, err)
		}
	}
	for _, input := range []string{`[]`, `[null]`} {
		if _, err := ImportClientProfiles(input); err == nil {
			t.Fatal("empty profile accepted")
		}
	}
}

// Xray 26.10.29 refuses outbound proxySettings, but saved and provider profiles still chain with
// it; the profile compiler turns it into sockopt.dialerProxy.
func TestProfilesChainedWithProxySettingsStillImport(t *testing.T) {
	for _, transportLayer := range []bool{false, true} {
		entry := map[string]any{"tag": "entry", "protocol": "vless", "settings": map[string]any{
			"address": "127.0.0.1", "port": 443, "id": "00000000-0000-4000-8000-000000000001", "encryption": "none"}}
		exit := map[string]any{"tag": "exit", "protocol": "vless", "settings": map[string]any{
			"address": "127.0.0.2", "port": 443, "id": "00000000-0000-4000-8000-000000000001", "encryption": "none"},
			"proxySettings": map[string]any{"tag": "entry", "transportLayer": transportLayer}}
		raw, err := json.Marshal(map[string]any{"outbounds": []any{exit, entry}})
		if err != nil {
			t.Fatal(err)
		}
		imported, err := ImportClientProfiles(string(raw))
		if err != nil {
			t.Fatalf("transportLayer=%v: %v", transportLayer, err)
		}
		if !bytes.Contains(imported.Profiles[0].Config, []byte(`"proxySettings"`)) {
			t.Fatalf("transportLayer=%v: chain dropped: %s", transportLayer, imported.Profiles[0].Config)
		}
	}
}

func TestOutboundsWithMissingServersAreRejectedWithoutPanicking(t *testing.T) {
	for _, outbound := range []string{`{"protocol":"socks","settings":{"servers":[{"port":1080}]}}`,
		`{"protocol":"http","settings":{"servers":[null]}}`, `{"protocol":"http","settings":{"servers":[{"port":8080}]}}`,
		`{"protocol":"hysteria","settings":{"version":2,"port":443}}`,
		`{"protocol":"vless","settings":{"vnext":[null]}}`, `{"protocol":"dns","settings":{"rules":[null]}}`,
		// Xray builds these on port 0 or at a host no share link can name.
		`{"protocol":"vless","settings":{"address":"127.0.0.1","id":"00000000-0000-4000-8000-000000000001","encryption":"none"}}`,
		`{"protocol":"vmess","settings":{"vnext":[{"address":"127.0.0.1","users":[{"id":"00000000-0000-4000-8000-000000000001"}]}]}}`,
		`{"protocol":"socks","settings":{"address":"127.0.0.1"}}`, `{"protocol":"hysteria","settings":{"version":2,"address":"127.0.0.1"}}`,
		`{"protocol":"socks","settings":{"address":"edge.example/path","port":1080}}`, `{"protocol":"http","settings":{"address":"a:b","port":8080}}`,
		"proxies:\n - {name: spaced, type: ss, server: edge example, port: 8388, cipher: chacha20-ietf-poly1305, password: fixture}"} {
		if _, err := ImportClientProfiles(outbound); err == nil {
			t.Fatalf("%s accepted", outbound)
		}
	}
}

// Every list of objects that an outbound's settings have in Xray, with a null in it. The panic hook in
// fuzz_test.go fails a builder that dereferences one.
func TestNullEntriesAreRefusedBeforeXrayBuildsThem(t *testing.T) {
	lists := 0
	for protocol, settings := range map[string]any{
		"direct": conf.FreedomConfig{}, "freedom": conf.FreedomConfig{}, "blackhole": conf.BlackholeConfig{}, "loopback": conf.LoopbackConfig{},
		"http": conf.HTTPClientConfig{}, "shadowsocks": conf.ShadowsocksClientConfig{}, "socks": conf.SocksClientConfig{},
		"vless": conf.VLessOutboundConfig{}, "vmess": conf.VMessOutboundConfig{}, "trojan": conf.TrojanClientConfig{},
		"hysteria": conf.HysteriaClientConfig{}, "tuic": conf.TUICClientConfig{}, "shadowquic": conf.ShadowQUICClientConfig{},
		"dns": conf.DNSOutboundConfig{}, "wireguard": conf.WireGuardConfig{}, "amneziawg": conf.WireGuardConfig{},
	} {
		for _, field := range reflect.VisibleFields(reflect.TypeOf(settings)) {
			if field.Type.Kind() != reflect.Slice || field.Type.Elem().Kind() != reflect.Pointer {
				continue
			}
			lists++
			name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
			// Alone, in capitals, and between lists of another type, which stop only their own decoding.
			for _, fields := range []string{`"` + name + `":[null]`, `"` + strings.ToUpper(name) + `":[null]`,
				`"unused":0,"` + name + `":[null]`, `"tag":[],"` + name + `":[null],"address":null`} {
				if _, err := ImportClientProfiles(`{"protocol":"` + protocol + `","settings":{` + fields + `}}`); err == nil {
					t.Errorf("%s: %s accepted", protocol, fields)
				}
			}
		}
	}
	if lists < 13 {
		t.Fatalf("found %d lists", lists)
	}
	for _, settings := range []string{`{"protocol":"vless","settings":{"servers":0,"rules":"","vnext":[null]}}`,
		`{"protocol":"trojan","settings":{"servers":[null],"vnext":{},"noises":true}}`} {
		if _, err := ImportClientProfiles(settings); err == nil {
			t.Errorf("%s accepted", settings)
		}
	}
	// A null that no builder reads stays harmless.
	const server = `"address":"127.0.0.1","port":443,"id":"00000000-0000-4000-8000-000000000001","encryption":"none"`
	for _, settings := range []string{`{` + server + `,"vnext":[null]}`, `{` + server + `,"rules":[null]}`} {
		if _, err := ImportClientProfiles(`{"protocol":"vless","settings":` + settings + `}`); err != nil {
			t.Errorf("%s: %v", settings, err)
		}
	}
}

func TestHTTPAndSOCKSCredentialsAndTLS(t *testing.T) {
	for _, input := range []string{"socks://user:p%2Ba%3Ass@127.0.0.1:1080", "socks://" + base64.RawURLEncoding.EncodeToString([]byte("user:p+a:ss")) + "@127.0.0.1:1080",
		"http://user:p%2Ba%3Ass@127.0.0.1:8080", "https://user:p%2Ba%3Ass@127.0.0.1:8443"} {
		result, err := ImportClientProfiles(input)
		if err != nil {
			t.Fatal(err)
		}
		var config struct {
			Outbounds []struct {
				Settings struct {
					User string `json:"user"`
					Pass string `json:"pass"`
				} `json:"settings"`
				Stream struct {
					Security string `json:"security"`
				} `json:"streamSettings"`
			} `json:"outbounds"`
		}
		if err := json.Unmarshal(result.Profiles[0].Config, &config); err != nil {
			t.Fatal(err)
		}
		if config.Outbounds[0].Settings.User != "user" || config.Outbounds[0].Settings.Pass != "p+a:ss" {
			t.Fatal("proxy credentials changed")
		}
		if input[:5] == "https" && config.Outbounds[0].Stream.Security != "tls" {
			t.Fatal("HTTPS proxy lost TLS")
		}
	}
}

func TestPortOverflowDoesNotBecomeADifferentServer(t *testing.T) {
	for _, input := range []string{"trojan://secret@127.0.0.1:65536", "hy2://secret@127.0.0.1:65537", "http://127.0.0.1:0"} {
		if _, err := ImportClientProfiles(input); err == nil {
			t.Fatal("invalid server port was accepted")
		}
	}
	for _, port := range []any{-1, 0, 65536, 65537, 131515, "65536", "-1", 443.5} {
		qr, _ := json.Marshal(map[string]any{"add": "127.0.0.1", "port": port, "id": "00000000-0000-4000-8000-000000000001"})
		if _, err := ImportClientProfiles("vmess://" + base64.StdEncoding.EncodeToString(qr)); err == nil {
			t.Fatalf("invalid VMess QR port %v was accepted", port)
		}
	}
	for _, port := range []any{1, 65535, "443"} {
		qr, _ := json.Marshal(map[string]any{"add": "127.0.0.1", "port": port, "id": "00000000-0000-4000-8000-000000000001"})
		if _, err := ImportClientProfiles("vmess://" + base64.StdEncoding.EncodeToString(qr)); err != nil {
			t.Fatalf("valid VMess QR port %v rejected: %v", port, err)
		}
	}
}

func TestClientPasswordUserinfoPreservesLiteralOctets(t *testing.T) {
	for _, scheme := range []string{"trojan", "hy2", "hysteria2"} {
		for _, password := range []string{"a+b", "a:b", "a%2Bb", "a@b", "a b"} {
			link := (&url.URL{Scheme: scheme, User: url.User(password), Host: "127.0.0.1:443"}).String()
			result, err := ImportClientProfiles(link)
			if err != nil {
				t.Fatal(err)
			}
			var config struct {
				Outbounds []struct {
					Settings struct{ Password string } `json:"settings"`
					Stream   struct {
						Hysteria struct{ Auth string } `json:"hysteriaSettings"`
					} `json:"streamSettings"`
				} `json:"outbounds"`
			}
			if err := json.Unmarshal(result.Profiles[0].Config, &config); err != nil {
				t.Fatal(err)
			}
			actual := config.Outbounds[0].Settings.Password
			if scheme != "trojan" {
				actual = config.Outbounds[0].Stream.Hysteria.Auth
			}
			if actual != password {
				t.Fatalf("%s password changed: want %q, got %q", scheme, password, actual)
			}
		}
	}
}

func TestBareKCPLinksBuildWithoutRemovedOptions(t *testing.T) {
	for _, header := range []string{"", "none"} {
		qr, _ := json.Marshal(map[string]any{"add": "127.0.0.1", "port": 443, "id": "00000000-0000-4000-8000-000000000001", "net": "kcp", "type": header})
		for _, input := range []string{
			"vmess://" + base64.StdEncoding.EncodeToString(qr),
			"vmess://00000000-0000-4000-8000-000000000001@127.0.0.1:443?type=kcp&headerType=" + header,
			"trojan://fixture@127.0.0.1:443?type=kcp&security=none&headerType=" + header,
		} {
			if _, err := ImportClientProfiles(input); err != nil {
				t.Fatalf("bare KCP import failed: %v", err)
			}
		}
	}
}

// yaml.v3 limits aliasing per decoder, but each proxy is decoded on its own, so
// one anchor reused by many proxies would multiply without a document-wide cap.
func TestClashAliasExpansionIsBoundedAcrossProxies(t *testing.T) {
	var text strings.Builder
	text.WriteString("proxies:\n - {name: p0, type: vmess, server: 127.0.0.1, port: 443, uuid: 00000000-0000-4000-8000-000000000001, network: ws, ws-opts: {headers: &h {")
	for i := range 3000 {
		fmt.Fprintf(&text, "h%d: v, ", i)
	}
	text.WriteString("x: v}}}\n")
	alpn := strings.Repeat("h2, ", 70) + "h2"
	for i := 1; i < 60; i++ {
		fmt.Fprintf(&text, " - {name: p%d, type: vmess, server: 127.0.0.1, port: 443, uuid: 00000000-0000-4000-8000-000000000001, alpn: [%s], network: ws, ws-opts: {headers: *h}}\n", i, alpn)
	}
	if _, err := ImportClientProfiles(text.String()); err == nil || !strings.Contains(err.Error(), "aliases expand too far") {
		t.Fatalf("expected the expansion cap, got %v", err)
	}
}

// The expansion cap charged nodes only when they were popped, so aliases of their
// own anchor queued 399 more nodes for every two charged: 1.6 KB allocated 2 GiB.
func TestClashSelfReferencingAliasIsRejectedInBoundedMemory(t *testing.T) {
	text := "proxies:\n  - &a [" + strings.Repeat("*a, ", 399) + "*a]\n"
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := ImportClientProfiles(text)
	runtime.ReadMemStats(&after)
	if err == nil || !strings.Contains(err.Error(), "aliases expand too far") {
		t.Fatalf("expected the expansion cap, got %v", err)
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 16<<20 {
		t.Fatalf("rejecting %d bytes of aliases allocated %d MiB", len(text), allocated>>20)
	}
}

// yaml.v3 compares every two keys of a mapping each time it decodes it: 800 KB of keys took ten
// seconds, and an import of the largest size minutes.
func TestClashMappingWithManyKeysIsRefusedEarly(t *testing.T) {
	const head = "proxies:\n - {name: p0, type: trojan, server: 127.0.0.1, port: 443, password: x}\n"
	keys := func(count int, name string) string {
		var text strings.Builder
		for i := range count {
			fmt.Fprintf(&text, "%s%d: 1, ", name, i)
		}
		return "{" + text.String() + "}"
	}
	for name, input := range map[string]string{
		"one mapping":  head + "dns: " + keys(120_000, "k"),
		"proxy fields": "proxies:\n - " + keys(120_000, "k") + "\n",
		"many":         "proxies: [" + strings.Repeat(keys(8000, "k")+", ", 32) + "]\n",
		"long keys":    head + "dns: " + keys(9000, strings.Repeat("k", 400)),
		"aliases":      "proxies: [&a " + keys(5000, "k") + strings.Repeat(", *a", 90) + "]\n",
	} {
		started := time.Now()
		_, err := ImportClientProfiles(input)
		elapsed := time.Since(started)
		// The race detector slows both down, a busy machine too.
		started = time.Now()
		_ = yaml.Unmarshal([]byte(input), new(yaml.Node))
		if err == nil || elapsed > max(5*time.Second, 10*time.Since(started)) ||
			!strings.Contains(err.Error(), "key limit") && !strings.Contains(err.Error(), "aliases expand too far") {
			t.Errorf("%s: %v after %v", name, err, elapsed)
		}
	}
	if _, err := ImportClientProfiles(head + "dns: {enable: false, hosts: " + keys(20_000, "a-long-host-name.subdomain.example-") + "}\n"); err != nil {
		t.Errorf("20000 host names: %v", err)
	}
}

// Groups that empty one another took one pass over all groups per link of the chain, copying every
// option each time: gigabytes for one import.
func TestClashGroupChainIsPrunedOnce(t *testing.T) {
	const count = 1000
	groups := make([]clashGroup, count)
	names := map[string]bool{}
	for i := range groups {
		next := fmt.Sprintf("g%d", i+1)
		if i == count-1 {
			next = "gone"
		}
		groups[i] = clashGroup{Name: fmt.Sprintf("g%d", i), Type: "select", Options: slices.Repeat([]string{next}, 500)}
		names[groups[i].Name] = true
	}
	kept := clashGroup{Name: "kept", Type: "select", Options: []string{"g0", "p", "gone"}, Selected: "g0"}
	names["kept"], names["p"] = true, true
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	pruned := pruneClashGroups(append(groups, kept), map[string]bool{"gone": true}, names)
	runtime.ReadMemStats(&after)
	if want := []clashGroup{{Name: "kept", Type: "select", Options: []string{"p"}}}; !reflect.DeepEqual(pruned, want) || len(names) != 2 {
		t.Fatalf("pruned to %+v with names %v", pruned, names)
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 200<<20 {
		t.Fatalf("pruning %d groups allocated %d MiB", count, allocated>>20)
	}
}

// yaml.v3 panics on a mapping that merges another ("<<") and has a list or mapping as a key.
func TestClashMappingKeyThatIsNotTextIsRefused(t *testing.T) {
	const proxy = "proxies:\n  - {name: p0, type: trojan, server: 127.0.0.1, port: 443, password: x}\n"
	for _, input := range []string{
		"proXY-groups:\n  - &g {}\n  - {<<,*g}",
		"proxies:\n  - {<<: {type: trojan}, {}: 1}\n",
		"proxies:\n  - {<<: {[a]: 1}, name: p0}\n",
		proxy + "proxy-groups:\n  - {<<: {type: select}, {a: b}: 1, name: g, proxies: [p0]}\n",
		proxy + "dns: {<<: {enable: false}, ? [a] : 1}\n",
		proxy + "proxy-groups:\n  - &g {name: g, type: url-test, proxies: [p0]}\n  - {<<: {}, *g : 1}\n",
	} {
		if _, err := ImportClientProfiles(input); err == nil {
			t.Errorf("%q imported", input)
		}
		if _, err := ConvertShareLinksToXrayJson(input); err == nil {
			t.Errorf("%q converted", input)
		}
	}
	merged := "proxies:\n  - &p {name: p0, type: trojan, server: 127.0.0.1, port: 443, password: x}\n  - {<<: *p, name: p1}\n"
	if result, err := ImportClientProfiles(merged); err != nil {
		t.Errorf("a merge with text keys: %v, %+v", err, result)
	}
}

func TestClashHTTPUpgradeMovesHostAndPreservesHeaders(t *testing.T) {
	for _, hostKey := range []string{"Host", "host", "HOST"} {
		input := "proxies:\n - {name: fixture, type: vmess, server: 127.0.0.1, port: 443, uuid: 00000000-0000-4000-8000-000000000001, network: httpupgrade, http-upgrade-opts: {path: /fixture, headers: {" + hostKey + ": front.example, X-Fixture: retained}}}"
		result, err := ImportClientProfiles(input)
		if err != nil {
			t.Fatal(err)
		}
		var config struct {
			Outbounds []struct {
				Stream struct {
					Upgrade struct {
						Host    string
						Path    string
						Headers map[string]string
					} `json:"httpupgradeSettings"`
				} `json:"streamSettings"`
			} `json:"outbounds"`
		}
		if err := json.Unmarshal(result.Profiles[0].Config, &config); err != nil {
			t.Fatal(err)
		}
		upgrade := config.Outbounds[0].Stream.Upgrade
		if upgrade.Host != "front.example" || upgrade.Path != "/fixture" || !reflect.DeepEqual(upgrade.Headers, map[string]string{"X-Fixture": "retained"}) {
			t.Fatal("HTTPUpgrade host, path or remaining headers changed")
		}
	}
}

func TestHysteriaFinalMaskIsPreserved(t *testing.T) {
	mask := `{"udp":[{"type":"salamander","settings":{"password":"fixture-mask"}}]}`
	result, err := ImportClientProfiles("hy2://fixture@127.0.0.1:443?fm=" + url.QueryEscape(mask))
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Outbounds []struct {
			Stream struct {
				Mask struct {
					UDP []struct {
						Type     string `json:"type"`
						Settings struct {
							Password string `json:"password"`
						} `json:"settings"`
					} `json:"udp"`
				} `json:"finalmask"`
			} `json:"streamSettings"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(result.Profiles[0].Config, &config); err != nil {
		t.Fatal(err)
	}
	udp := config.Outbounds[0].Stream.Mask.UDP
	if len(udp) != 1 || udp[0].Type != "salamander" || udp[0].Settings.Password != "fixture-mask" {
		t.Fatal("explicit Hy2 mask was lost")
	}
}

func TestHysteriaKeepsItsCertificatePin(t *testing.T) {
	pin := strings.TrimSuffix(strings.Repeat("AB:", 32), ":")
	result, err := ImportClientProfiles("hy2://fixture@127.0.0.1:443?insecure=1&sni=example.com&pinSHA256=" + url.QueryEscape(pin))
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Outbounds []struct {
			Stream struct {
				TLS struct {
					AllowInsecure bool   `json:"allowInsecure"`
					Pin           string `json:"pinnedPeerCertSha256"`
				} `json:"tlsSettings"`
			} `json:"streamSettings"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(result.Profiles[0].Config, &config); err != nil {
		t.Fatal(err)
	}
	if got := config.Outbounds[0].Stream.TLS.Pin; got != pin {
		t.Fatalf("hy2 pinSHA256 was dropped: got %q", got)
	}
}

// A SIP002 plugin changes the transport; dropping it imports a server that never works.
func TestShadowsocksPluginLinksMapOrFail(t *testing.T) {
	user := base64.RawURLEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:fixture"))
	link := func(plugin string) string {
		return "ss://" + user + "@127.0.0.1:8388/?plugin=" + url.QueryEscape(plugin) + "#Plugin"
	}
	for _, plugin := range []string{"obfs-local;obfs=tls;obfs-host=example.com", "obfs-local;obfs-host=example.com", "obfs-local;fast-open",
		"simple-obfs;obfs=websocket", "obfs-local;obfs=http;http-method=POST", "obfs-local;obfs=http;c=/etc/obfs.json",
		"v2ray-plugin;mode=quic", "v2ray-plugin;cert=/ca.pem"} {
		if _, err := ImportClientProfiles(link(plugin)); err == nil {
			t.Fatalf("imported %q without its plugin", plugin)
		}
	}
	// obfs-local's client-side flags change nothing it sends (146.4, 146.10).
	for _, plugin := range []string{"obfs-local;obfs=http;obfs-host=example.com;fast-open", "obfs-local;obfs=http;fast-open",
		"obfs-local;obfs=http;mptcp;t=60;i=eth0;a=nobody;v;V;6"} {
		if _, err := ImportClientProfiles(link(plugin)); err != nil {
			t.Errorf("%q: %v", plugin, err)
		}
	}
	result, err := ImportClientProfiles(link("v2ray-plugin;mode=websocket;tls;host=cdn.example;path=/ws;mux=1"))
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Outbounds []struct {
			Stream struct {
				Network  string `json:"network"`
				Security string `json:"security"`
				WS       struct {
					Host string `json:"host"`
					Path string `json:"path"`
				} `json:"wsSettings"`
				TLS struct {
					ServerName string `json:"serverName"`
				} `json:"tlsSettings"`
			} `json:"streamSettings"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(result.Profiles[0].Config, &config); err != nil {
		t.Fatal(err)
	}
	stream := config.Outbounds[0].Stream
	if stream.Network != "ws" && stream.Network != "websocket" || stream.Security != "tls" ||
		stream.WS.Host != "cdn.example" || stream.WS.Path != "/ws" || stream.TLS.ServerName != "cdn.example" {
		t.Fatalf("v2ray-plugin websocket was not mapped: %+v", stream)
	}
}

type rawHeader struct {
	Network  string
	Security string
	Type     string `json:"type"`
	Request  struct {
		Path    []string `json:"path"`
		Headers struct {
			Host       []string `json:"Host"`
			Upgrade    []string `json:"Upgrade"`
			Connection []string `json:"Connection"`
		} `json:"headers"`
	} `json:"request"`
}

// rawHTTPHeader is the transport of a profile's first outbound with the header of its raw stream.
func rawHTTPHeader(t *testing.T, config []byte) rawHeader {
	t.Helper()
	var profile struct {
		Outbounds []struct {
			Stream struct {
				Network  string `json:"network"`
				Security string `json:"security"`
				Raw      *struct {
					Header rawHeader `json:"header"`
				} `json:"rawSettings"`
			} `json:"streamSettings"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(config, &profile); err != nil || len(profile.Outbounds) != 1 {
		t.Fatalf("profile %s: %v", config, err)
	}
	stream := profile.Outbounds[0].Stream
	var header rawHeader
	if stream.Raw != nil {
		header = stream.Raw.Header
	}
	header.Network, header.Security = stream.Network, stream.Security
	return header
}

// 3x-ui writes a Shadowsocks inbound behind Xray's HTTP header as simple-obfs in HTTP mode (probe
// N10-03); simple-obfs's TLS mode, which Hiddify writes, fakes a TLS session Xray has no transport for.
func TestShadowsocksSimpleObfsHTTPIsARawStreamWithAnHTTPHeader(t *testing.T) {
	for _, test := range []struct {
		link        string
		host, paths []string
	}{
		{"ss://YWVzLTI1Ni1nY206cHc@example.com:8388?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dexample.com#ss-obfs-http", []string{"example.com"}, nil},
		{"ss://YWVzLTI1Ni1nY206cHc@example.com:8388/?plugin=simple-obfs%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example.com%3Bobfs-uri%3D%2Fpath#n", []string{"cdn.example.com"}, []string{"/path"}},
		// obfs-local's own default host.
		{"ss://YWVzLTI1Ni1nY206cHc@example.com:8388?plugin=obfs-local%3Bobfs%3Dhttp#n", []string{"cloudfront.net"}, nil},
		// Mihomo's simple-obfs, with its own default host.
		{"proxies:\n - {name: f, type: ss, server: example.com, port: 8388, cipher: aes-256-gcm, password: pw, plugin: obfs, plugin-opts: {mode: http, host: cdn.example.com}}\n", []string{"cdn.example.com"}, nil},
		{"proxies:\n - {name: f, type: ss, server: example.com, port: 8388, cipher: aes-256-gcm, password: pw, plugin: obfs, plugin-opts: {mode: http}}\n", []string{"bing.com"}, nil},
	} {
		imported, err := ImportClientProfiles(test.link)
		if err != nil {
			t.Errorf("%s: %v", test.link, err)
			continue
		}
		config := imported.Profiles[0].Config
		if strings.HasPrefix(test.link, "proxies:") {
			// A Clash profile adds its DIRECT and REJECT outbounds after the server.
			var profile struct {
				Outbounds []json.RawMessage `json:"outbounds"`
			}
			if err := json.Unmarshal(config, &profile); err != nil || len(profile.Outbounds) == 0 {
				t.Fatalf("profile %s: %v", config, err)
			}
			config, _ = json.Marshal(map[string]any{"outbounds": profile.Outbounds[:1]})
		}
		header := rawHTTPHeader(t, config)
		// obfs-server takes a request as obfs only with "Upgrade: websocket" (146.9).
		if header.Network != "raw" || header.Security != "none" || header.Type != "http" ||
			!slices.Equal(header.Request.Headers.Host, test.host) || !slices.Equal(header.Request.Path, test.paths) ||
			!slices.Equal(header.Request.Headers.Upgrade, []string{"websocket"}) || !slices.Equal(header.Request.Headers.Connection, []string{"Upgrade"}) {
			t.Errorf("%s imported as %s", test.link, imported.Profiles[0].Config)
		}
		builtOutbound(t, imported.Profiles[0].Config)
	}
	for _, opts := range []string{"", ", plugin-opts: {mode: tls, host: cdn.example.com}", ", plugin-opts: {host: cdn.example.com}"} {
		if _, err := ImportClientProfiles("proxies:\n - {name: f, type: ss, server: example.com, port: 8388, cipher: aes-256-gcm, password: pw, plugin: obfs" + opts + "}\n"); err == nil {
			t.Errorf("Clash obfs%s imported", opts)
		}
	}
	link, err := parseClientLink("ss://YWVzLTI1Ni1nY206cHc@example.com:443/?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Dexample.com#ss-obfs-tls")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (xrayShareLink{link: link}).outbound(); err == nil || !strings.Contains(err.Error(), "simple-obfs TLS mode") {
		t.Errorf("simple-obfs TLS mode: %v", err)
	}
}

// Many clients write SIP002 plugin options and paths with a bare ';', which net/url
// drops along with the whole parameter.
func TestShareLinkParametersKeepABareSemicolon(t *testing.T) {
	user := base64.RawURLEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:fixture"))
	// Without the plugin the link would import as a plain Shadowsocks server, without the HTTP header.
	imported, err := ImportClientProfiles("ss://" + user + "@127.0.0.1:8388/?plugin=obfs-local;obfs=http;obfs-host=example.com#Plugin")
	if err != nil {
		t.Fatal(err)
	}
	if header := rawHTTPHeader(t, imported.Profiles[0].Config); header.Type != "http" || !slices.Equal(header.Request.Headers.Host, []string{"example.com"}) {
		t.Fatalf("an obfs link with a bare ';' lost its plugin: %s", imported.Profiles[0].Config)
	}
	for link, path := range map[string]string{
		"ss://" + user + "@127.0.0.1:8388/?plugin=v2ray-plugin;mode=websocket;host=cdn.example;path=/ws#Plugin": "/ws",
		"vless://00000000-0000-4000-8000-000000000001@127.0.0.1:443?type=ws&host=cdn.example&path=/a;b#WS":      "/a;b",
	} {
		result, err := ImportClientProfiles(link)
		if err != nil {
			t.Fatal(link, err)
		}
		var config struct {
			Outbounds []struct {
				Stream struct {
					WS struct {
						Path string `json:"path"`
					} `json:"wsSettings"`
				} `json:"streamSettings"`
			} `json:"outbounds"`
		}
		if err := json.Unmarshal(result.Profiles[0].Config, &config); err != nil {
			t.Fatal(err)
		}
		if got := config.Outbounds[0].Stream.WS.Path; got != path {
			t.Fatalf("%s: path %q, want %q", link, got, path)
		}
	}
}

// The core reads a transport name in any letter case, so an import that knew only lower case kept
// the transport and lost its path, host or service name.
func TestTransportNamesAreReadInAnyLetterCase(t *testing.T) {
	const id = "00000000-0000-4000-8000-000000000001"
	qr := func(network, header string) string {
		return "vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"v":"2","ps":"q","add":"127.0.0.1","port":"443","id":"`+id+`","aid":"0","net":"`+network+
			`","type":"`+header+`","host":"cdn.example","path":"/p","tls":"tls","sni":"cdn.example"}`))
	}
	clash := func(network, options string) string {
		return "proxies:\n - {name: c, type: vless, server: 127.0.0.1, port: 443, uuid: " + id + ", tls: true, network: " + network + ", " + options + "}\n"
	}
	for _, test := range []struct{ name, plain, other string }{
		{"ws link", "vless://" + id + "@127.0.0.1:443?type=ws&host=cdn.example&path=%2Fp", "vless://" + id + "@127.0.0.1:443?type=WS&host=cdn.example&path=%2Fp"},
		{"grpc link", "trojan://fixture@127.0.0.1:443?type=grpc&security=tls&serviceName=svc", "trojan://fixture@127.0.0.1:443?type=gRPC&security=tls&serviceName=svc"},
		{"xhttp link", "vless://" + id + "@127.0.0.1:443?type=xhttp&host=cdn.example&path=%2Fp&mode=packet-up", "vless://" + id + "@127.0.0.1:443?type=XHTTP&host=cdn.example&path=%2Fp&mode=packet-up"},
		{"raw link", "vless://" + id + "@127.0.0.1:80?type=tcp&headerType=http&host=cdn.example", "vless://" + id + "@127.0.0.1:80?type=TCP&headerType=HTTP&host=cdn.example"},
		{"ws code", qr("ws", "none"), qr("WS", "none")},
		{"grpc code", qr("grpc", "multi"), qr("gRPC", "multi")},
		{"xhttp code", qr("xhttp", "packet-up"), qr("XHTTP", "packet-up")},
		{"ws clash", clash("ws", "ws-opts: {path: /p}"), clash("WS", "ws-opts: {path: /p}")},
		{"grpc clash", clash("grpc", "grpc-opts: {grpc-service-name: svc}"), clash("gRPC", "grpc-opts: {grpc-service-name: svc}")},
	} {
		plain, err := ImportClientProfiles(test.plain)
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		other, err := ImportClientProfiles(test.other)
		if err != nil {
			t.Errorf("%s in another letter case: %v", test.name, err)
		} else if want, got := plain.Profiles[0].Config, other.Profiles[0].Config; !bytes.Equal(got, want) {
			t.Errorf("%s in another letter case:\n got %s\nwant %s", test.name, got, want)
		}
	}
}

func TestTelegramLinksAreExplicitHandoffs(t *testing.T) {
	input := "https://t.me/proxy?server=proxy.example.com&port=443&secret=000102030405060708090a0b0c0d0e0f"
	result, err := ImportClientProfiles(input)
	if err != nil {
		t.Fatal(err)
	}
	if result.Profiles[0].Format != "telegram" || len(result.Profiles[0].Config) != 0 {
		t.Fatal("Telegram service became a VPN configuration")
	}
	if _, ok := TelegramProxyURL(result.Profiles[0].URL); !ok {
		t.Fatal("invalid canonical Telegram URL")
	}
	for _, bad := range []string{input + "&server=other.example.com", "https://evil.example/proxy?server=proxy.example.com&port=443&secret=000102030405060708090a0b0c0d0e0f", "tg://proxy?server=proxy.example.com&port=0&secret=000102030405060708090a0b0c0d0e0f"} {
		if _, ok := TelegramProxyURL(bad); ok {
			t.Fatal("invalid handoff accepted")
		}
	}
}

func TestShareLinksKeepEveryInsecureSpelling(t *testing.T) {
	for _, base := range []string{
		"vless://00000000-0000-4000-8000-000000000001@example.com:443?security=tls&sni=example.com&type=tcp",
		"trojan://secret@example.com:443?security=tls&sni=example.com",
	} {
		for query, want := range map[string]bool{"insecure=1": true, "allowInsecure=1": true, "allowInsecure=true": true, "allow_insecure=1": true, "allowInsecure=0": false} {
			result, err := ImportClientProfiles(base + "&" + query)
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Contains(string(result.Profiles[0].Config), `"allowInsecure":true`); got != want {
				t.Fatalf("%s&%s: allowInsecure %v, want %v", base, query, got, want)
			}
		}
	}
}

func TestWebPagesAreNotHTTPProxies(t *testing.T) {
	for _, page := range []string{
		"https://t.me/proxy?server=proxy.example.com&port=443&secret=000102030405060708090a0b0c0d0e0f&server=other.example.com",
		"https://t.me/socks?server=203.0.113.7&port=1080&user=u&pass=p",
		"https://www.example.com/support?lang=en",
		"vless://00000000-0000-4000-8000-000000000001@192.0.2.1:443?security=none#VPN\nhttp://user:pass@127.0.0.1:8080/status",
	} {
		if result, err := ImportClientProfiles(page); err == nil {
			t.Fatalf("%q imported as %d profiles", page, len(result.Profiles))
		}
	}
	// In a feed the page is skipped, not imported as a proxy.
	result, err := ImportClientProfiles("vless://00000000-0000-4000-8000-000000000001@127.0.0.1:443?security=none#VPN\nhttp://user:pass@127.0.0.1:8080/status")
	if err != nil || len(result.Profiles) != 1 || result.Profiles[0].Name != "VPN" || result.SkippedCount != 1 || result.Skipped[0].Kind != "http" {
		t.Fatalf("feed with a web page: %+v, %v", result, err)
	}
	for _, proxy := range []string{"https://user:pass@127.0.0.1:8443/", "http://127.0.0.1:8080?sni=proxy.example"} {
		if _, err := ImportClientProfiles(proxy); err != nil {
			t.Fatalf("%q: %v", proxy, err)
		}
	}
}

func TestWireGuardAndAmneziaExports(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	base := "[Interface]\nPrivateKey=" + key + "\nAddress=10.20.0.2/32,fd00::2/128\nDNS=10.20.0.1\nMTU=1280\n"
	peer := "[Peer]\nPublicKey=" + key + "\nPresharedKey=" + key + "\nEndpoint=[2001:db8::1]:51820\nAllowedIPs=0.0.0.0/0,::/0\nPersistentKeepalive=25\n"
	advanced := "Jc=4\nJmin=40\nJmax=80\nS1=16\nS2=17\nS3=18\nS4=19\nH1=100-110\nH2=200-210\nH3=300-310\nH4=400-410\nI1=<b 0x1234>;<r 8>\nI2=<r 8>\nI3=<r 9>\nI4=<r 10>\nI5=<r 11>\nHeaderProtectionKey=" + key + "\nContentPaddingAddition=4-8\nRekeyAfterTime=120-125\nRekeyTimeout=5-7\nRejectAfterTime=180-190\nKeepaliveTimeout=10-15\nMaxHandshakeAttempts=18-20\nRandomTrailers=on\nDisableCookies=on\n"
	for _, input := range []string{base + peer, "# Exported client\n; WireGuard\n\n" + base + peer, base + advanced + peer, "vpn://" + base64.RawURLEncoding.EncodeToString([]byte(base+advanced+peer))} {
		result, err := ImportClientProfiles(input)
		if err != nil {
			t.Fatal(err)
		}
		if err := validateClientProfile(result.Profiles[0].Config); err != nil {
			t.Fatal(err)
		}
		var root map[string]any
		json.Unmarshal(result.Profiles[0].Config, &root)
		outbound := root["outbounds"].([]any)[0].(map[string]any)
		settings := outbound["settings"].(map[string]any)
		if settings["mtu"] != float64(1280) || len(settings["address"].([]any)) != 2 || root["dns"] == nil {
			t.Fatal("interface settings lost")
		}
		if strings.Contains(input, "Jc=") || strings.HasPrefix(input, "vpn://") {
			if outbound["protocol"] != "amneziawg" {
				t.Fatal("AmneziaWG was downgraded")
			}
			obf := settings["amnezia"].(map[string]any)
			if len(obf) != 25 || obf["random_trailers"] != "true" || obf["disable_cookies"] != "true" || obf["h1"] != "100-110" || obf["i1"] != "<b 0x1234>;<r 8>" {
				t.Fatalf("3.1 fields lost (%d)", len(obf))
			}
		}
	}
	for _, invalid := range []string{strings.Replace(base+peer, key, "short", 1), base + "Jmin=90\nJmax=10\n" + peer, base + "PostUp=run-a-command\n" + peer, base + "S1=65536\n" + peer, base + "H1=20-10\n" + peer, base + "H1=100-200\nH2=150-300\n" + peer, strings.Replace(base+peer, ":51820", ":65536", 1)} {
		if _, err := ImportClientProfiles(invalid); err == nil {
			t.Fatal("invalid WireGuard settings accepted")
		}
	}
}

func TestStockClashProfilePreservesManualGroupAndRules(t *testing.T) {
	input := "proxies:\n  - {name: one, type: socks5, server: 127.0.0.1, port: 1080}\n  - {name: two, type: http, server: 127.0.0.1, port: 8080}\nproxy-groups:\n  - {name: PROXY, type: select, proxies: [one, two, DIRECT]}\nrules:\n  - DOMAIN-SUFFIX,example.org,DIRECT\n  - MATCH,PROXY\ndns:\n  enable: true\n  nameserver: [1.1.1.1]\n"
	result, err := ImportClientProfiles(input)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Profiles) != 1 {
		t.Fatal("Clash graph was flattened")
	}
	var root map[string]any
	json.Unmarshal(result.Profiles[0].Config, &root)
	groups := root["elarniGroups"].([]any)
	if len(groups) != 1 || groups[0].(map[string]any)["selected"] != "one" {
		t.Fatal("manual group lost its default selection")
	}
	rules := root["routing"].(map[string]any)["rules"].([]any)
	if len(rules) != 2 || rules[1].(map[string]any)["outboundTag"] != "PROXY" || root["dns"] == nil {
		t.Fatal("Clash policy lost")
	}
	if _, err := ImportClientProfiles(strings.Replace(input, "MATCH,PROXY", "MATCH,MISSING", 1)); err == nil || err.Error() != "Clash rule has a missing target" {
		t.Fatalf("missing routing target accepted: %v", err)
	}
	if _, err := ImportClientProfiles(strings.Replace(input, "MATCH,PROXY", "IP-CIDR,192.0.2.0/24,DIRECT,no-resolve", 1)); err != nil {
		t.Fatalf("no-resolve on an IP rule refused: %v", err)
	}
	for _, change := range []struct{ before, after string }{
		{"type: select", "type: select, filter: ignored"},
		{"type: select", "type: url-test"},
	} {
		if _, err := ImportClientProfiles(strings.Replace(input, change.before, change.after, 1)); err == nil {
			t.Fatal("unsupported Clash graph semantics were silently discarded")
		}
	}
}

// Xray has no per-rule no-resolve. An IP rule with it converts as it would without; the profile keeps
// domains from IP rules only when every IP rule asks for that, and resolves them otherwise.
func TestClashNoResolveOnIPRules(t *testing.T) {
	routing := func(t *testing.T, rules ...string) (string, []any) {
		t.Helper()
		input := "proxies:\n  - {name: one, type: socks5, server: 127.0.0.1, port: 1080}\nrules:\n  - " + strings.Join(rules, "\n  - ") + "\n"
		result, err := ImportClientProfiles(input)
		if err != nil {
			t.Fatalf("%v\n%s", err, input)
		}
		var root struct {
			Routing struct {
				DomainStrategy string `json:"domainStrategy"`
				Rules          []any  `json:"rules"`
			} `json:"routing"`
		}
		if err := json.Unmarshal(result.Profiles[0].Config, &root); err != nil {
			t.Fatal(err)
		}
		return root.Routing.DomainStrategy, root.Routing.Rules
	}
	ipRules := []string{"IP-CIDR,10.0.0.0/8,DIRECT", "IP-CIDR6,fd00::/8,DIRECT", "GEOIP,LAN,DIRECT"}
	var marked []string
	for _, rule := range ipRules {
		marked = append(marked, rule+",no-resolve")
	}
	plain := append(slices.Clone(ipRules), "DOMAIN-SUFFIX,example.com,one", "MATCH,one")
	strategy, withOption := routing(t, append(slices.Clone(marked), "DOMAIN-SUFFIX,example.com,one", "MATCH,one")...)
	if strategy != "AsIs" {
		t.Errorf("every IP rule with no-resolve: domainStrategy %q", strategy)
	}
	if strategy, without := routing(t, plain...); strategy != "IPOnDemand" || !reflect.DeepEqual(withOption, without) {
		t.Errorf("no-resolve changed the rules or the plain ones stopped resolving (%q):\n%v\n%v", strategy, withOption, without)
	}
	if strategy, _ := routing(t, marked[0], ipRules[2], "MATCH,one"); strategy != "IPOnDemand" {
		t.Errorf("an IP rule with and one without no-resolve: domainStrategy %q", strategy)
	}
	if strategy, _ := routing(t, "DOMAIN-SUFFIX,example.com,one", "MATCH,DIRECT"); strategy != "IPOnDemand" {
		t.Errorf("no IP rule: domainStrategy %q", strategy)
	}
	for _, rule := range []string{"DOMAIN-SUFFIX,example.com,DIRECT,no-resolve", "DST-PORT,443,DIRECT,no-resolve", "IP-CIDR,10.0.0.0/8,extra,DIRECT,no-resolve"} {
		input := "proxies:\n  - {name: one, type: socks5, server: 127.0.0.1, port: 1080}\nrules:\n  - " + rule + "\n"
		if _, err := ImportClientProfiles(input); err == nil || err.Error() != "unsupported Clash rule shape" {
			t.Errorf("%s: %v", rule, err)
		}
	}
}

// An unbracketed IPv6 host splits at its last colon into another host and port.
func TestUnbracketedIPv6HostIsRejected(t *testing.T) {
	for _, link := range []string{"trojan://fixture@2001:db8::1#IPv6", "trojan://fixture@2001:db8::1:443#IPv6"} {
		if result, err := ImportClientProfiles(link); err == nil {
			t.Fatalf("%s imported as %s", link, result.Profiles[0].Config)
		}
	}
	if _, err := ImportClientProfiles("trojan://fixture@[2001:db8::1]:443#IPv6"); err != nil {
		t.Fatal("bracketed IPv6 host", err)
	}
}

// Clash's LAN is the private ranges, which geofiles name "private"; they have no LAN code.
func TestClashLanRuleMatchesPrivateAddresses(t *testing.T) {
	rule, err := clashRoutingRule("GEOIP,LAN,DIRECT", map[string]bool{"DIRECT": true})
	if err != nil {
		t.Fatal(err)
	}
	if ip := rule["ip"].([]string); len(ip) != 1 || ip[0] != "geoip:private" {
		t.Fatalf("GEOIP,LAN became %v", ip)
	}
}

func TestImportedProfilesCannotReadCertificateFilesOrLogTLSKeys(t *testing.T) {
	for _, tls := range []string{`{"certificates":[{"certificateFile":"/never-read/client.pem"}]}`, `{"certificates":[{"keyFile":"/never-read/client.key"}]}`, `{"masterKeyLog":"/never-write/keys.log"}`} {
		profile := `{"outbounds":[{"protocol":"trojan","settings":{"address":"127.0.0.1","port":443,"password":"fixture"},"streamSettings":{"security":"tls","tlsSettings":` + tls + `}}]}`
		if _, err := ImportClientProfiles(profile); err == nil {
			t.Fatal("profile with local file side effects accepted")
		}
	}
	for _, fixture := range []struct{ name, security, settings string }{
		{"reality", "reality", `"fingerprint":"chrome","publicKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","serverName":"example.org","masterKeyLog":"/never-write/keys.log"`},
		{"case-insensitive logging", "tls", `"MasterKeyLog":"/never-write/keys.log"`},
		{"case-insensitive certificate", "tls", `"Certificates":[{"CertificateFile":"/never-read/client.pem"}]`},
		{"case-insensitive private key", "tls", `"certificates":[{"KeyFile":"/never-read/client.key"}]`},
		{"nested transport", "tls", `"serverName":"example.org"`},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			settings := fixture.settings
			if fixture.name == "nested transport" {
				settings += `},"network":"xhttp","xhttpSettings":{"extra":{"downloadSettings":{"security":"reality","realitySettings":{"fingerprint":"chrome","publicKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","serverName":"example.org","masterKeyLog":"/never-write/keys.log"}}}`
			}
			profile := `{"outbounds":[{"protocol":"vless","settings":{"address":"127.0.0.1","port":443,"id":"00000000-0000-4000-8000-000000000001","encryption":"none"},"streamSettings":{"security":"` + fixture.security + `","` + fixture.security + `Settings":{` + settings + `}}}]}`
			if !json.Valid([]byte(profile)) {
				t.Fatal("invalid regression fixture")
			}
			if _, err := ImportClientProfiles(profile); err == nil {
				t.Fatal("profile with local file side effects accepted")
			}
		})
	}
	for _, security := range []string{"tls", "reality"} {
		profile := `{"outbounds":[{"protocol":"vless","settings":{"address":"127.0.0.1","port":443,"id":"00000000-0000-4000-8000-000000000001","encryption":"none"},"streamSettings":{"security":"` + security + `","` + security + `Settings":{"fingerprint":"chrome","publicKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","serverName":"example.org"}}}]}`
		if _, err := ImportClientProfiles(profile); err != nil {
			t.Fatalf("safe %s control rejected: %v", security, err)
		}
	}
}

func TestImportedProfilesCannotReadEnvironmentVariables(t *testing.T) {
	profile := func(settings, extra string) string {
		return `{"remarks":"env: staging",` + extra + `"outbounds":[{"protocol":"trojan","settings":` + settings + `,"streamSettings":{"security":"tls","tlsSettings":{"serverName":"example.org"}}}]}`
	}
	safe := `{"address":"127.0.0.1","port":443,"password":"fixture"}`
	for name, value := range map[string]string{
		"address":    profile(`{"address":"env:HOME","port":443,"password":"fixture"}`, ""),
		"port":       profile(`{"address":"127.0.0.1","port":"env:PORT","password":"fixture"}`, ""),
		"port list":  profile(`{"servers":[{"address":"127.0.0.1","port":443,"password":"fixture"}]}`, `"routing":{"rules":[{"port":"80, env:PORT","outboundTag":"direct"}]},`),
		"dns server": profile(safe, `"dns":{"servers":["env:SECRET"]},`),
		"dns host":   profile(safe, `"dns":{"hosts":{"example.com":["192.0.2.1","env:SECRET"]}},`),
		// Unicode case folding: ſ (U+017F) folds to s, K (U+212A) to k.
		"folded address":  profile(`{"addreſs":"env:HOME","port":443,"password":"fixture"}`, ""),
		"folded dns host": profile(safe, `"dns":{"hoſts":{"example.com":["env:SECRET"]}},`),
	} {
		if !json.Valid([]byte(value)) {
			t.Fatalf("%s: invalid fixture", name)
		}
		if _, err := ImportClientProfiles(value); err == nil {
			t.Errorf("%s: profile reading the environment accepted", name)
		}
		if ValidateClientFileAccess([]byte(value)) == nil {
			t.Errorf("%s: runtime check accepted it", name)
		}
	}
	if _, err := ImportClientProfiles(profile(safe, "")); err != nil {
		t.Fatalf("remarks starting with env: rejected: %v", err)
	}
	// Text Xray never resolves may say env: (names, tags, passwords).
	text := profile(`{"address":"127.0.0.1","port":443,"password":"env:abc"}`, `"name":"EU, env: prod",`)
	if _, err := ImportClientProfiles(text); err != nil {
		t.Fatalf("password and name starting with env: rejected: %v", err)
	}
	if err := ValidateClientFileAccess([]byte(text)); err != nil {
		t.Fatalf("runtime check rejected a password starting with env: %v", err)
	}
}

func TestAdvancedShareAndClashFieldsSurviveImport(t *testing.T) {
	key := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	verification := base64.RawURLEncoding.EncodeToString(make([]byte, 1952))
	encryption := "mlkem768x25519plus.native.1rtt." + key
	extra := `{"headers":{"X-Fixture":"preserved"},"xPaddingBytes":"20-40","xmux":{"maxConcurrency":"2-4"},"downloadSettings":{"address":"download.example.com","port":8443,"network":"xhttp","security":"tls","tlsSettings":{"serverName":"download.example.com"},"xhttpSettings":{"path":"/down"}}}`
	fixtures := []struct {
		name, input string
		expected    map[string]any
	}{
		{"TLS and XHTTP link", "vless://00000000-0000-4000-8000-000000000001@upload.example.com:443?encryption=" + url.QueryEscape(encryption) + "&security=tls&sni=front.example.com&alpn=h2%2Chttp%2F1.1&fp=chrome&ech=" + url.QueryEscape("AD7+DQA6AAAgACABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fIAAEAAEAAUALZXhhbXBsZS5jb20AAA==") + "&pcs=" + strings.Repeat("01", 32) + "&vcn=front.example.com&type=xhttp&path=%2Fup&mode=auto&extra=" + url.QueryEscape(extra), map[string]any{
			"settings.encryption": encryption, "streamSettings.tlsSettings.serverName": "front.example.com", "streamSettings.tlsSettings.alpn": []any{"h2", "http/1.1"}, "streamSettings.tlsSettings.echConfigList": "AD7+DQA6AAAgACABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fIAAEAAEAAUALZXhhbXBsZS5jb20AAA==", "streamSettings.tlsSettings.pinnedPeerCertSha256": strings.Repeat("01", 32), "streamSettings.tlsSettings.verifyPeerCertByName": "front.example.com",
			"streamSettings.xhttpSettings.path": "/up", "streamSettings.xhttpSettings.extra.headers.X-Fixture": "preserved", "streamSettings.xhttpSettings.extra.downloadSettings.address": "download.example.com", "streamSettings.xhttpSettings.extra.xmux.maxConcurrency": "2-4",
		}},
		{"VLESS gRPC URL", "vless://00000000-0000-4000-8000-000000000001@edge.example.com:443?security=tls&sni=tls.example.com&alpn=h2&type=grpc&serviceName=fixture%2Fservice&authority=virtual.example.com&mode=multi", map[string]any{
			"streamSettings.network": "grpc", "streamSettings.grpcSettings.serviceName": "fixture/service", "streamSettings.grpcSettings.authority": "virtual.example.com", "streamSettings.grpcSettings.multiMode": true,
			"streamSettings.tlsSettings.serverName": "tls.example.com", "streamSettings.tlsSettings.alpn": []any{"h2"},
		}},
		{"REALITY link", "vless://00000000-0000-4000-8000-000000000001@127.0.0.1:443?security=reality&flow=xtls-rprx-vision&fp=chrome&sni=front.example.com&pbk=" + key + "&sid=0123456789abcdef&spx=%2Fspider&pqv=" + verification, map[string]any{
			"streamSettings.realitySettings.mldsa65Verify": verification, "settings.flow": "xtls-rprx-vision", "streamSettings.realitySettings.publicKey": key, "streamSettings.realitySettings.shortId": "0123456789abcdef", "streamSettings.realitySettings.spiderX": "/spider", "streamSettings.realitySettings.serverName": "front.example.com",
		}},
		{"Clash XHTTP", `proxies:
 - name: fixture
   type: vless
   server: upload.example.com
   port: 443
   uuid: 00000000-0000-4000-8000-000000000001
   tls: true
   servername: front.example.com
   ech-opts: {enable: true, config: AD7+DQA6AAAgACABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fIAAEAAEAAUALZXhhbXBsZS5jb20AAA==}
   network: xhttp
   xhttp-opts:
     path: /up
     mode: auto
     session-id-placement: header
     session-id-key: X-Session
     x-padding-bytes: 20-40
     reuse-settings: {max-concurrency: 2-4, h-keep-alive-period: 20}
     download-settings:
       server: download.example.com
       port: 8443
       tls: true
       servername: download-front.example.com
       path: /down
`, map[string]any{
			"streamSettings.tlsSettings.echConfigList": "AD7+DQA6AAAgACABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fIAAEAAEAAUALZXhhbXBsZS5jb20AAA==", "streamSettings.xhttpSettings.sessionIDKey": "X-Session", "streamSettings.xhttpSettings.xmux.maxConcurrency": "2-4", "streamSettings.xhttpSettings.xmux.hKeepAlivePeriod": float64(20), "streamSettings.xhttpSettings.downloadSettings.address": "download.example.com", "streamSettings.xhttpSettings.downloadSettings.tlsSettings.serverName": "download-front.example.com", "streamSettings.xhttpSettings.downloadSettings.xhttpSettings.path": "/down",
		}},
		{"Clash SS TLS", `proxies:
 - {name: fixture, type: ss, server: 127.0.0.1, port: 443, cipher: chacha20-ietf-poly1305, password: fixture, tls: true, servername: front.example.com}
`, map[string]any{"streamSettings.security": "tls", "streamSettings.tlsSettings.serverName": "front.example.com"}},
		{"Clash SS plugin TLS", `proxies:
 - name: fixture
   type: ss
   server: 127.0.0.1
   port: 443
   cipher: chacha20-ietf-poly1305
   password: fixture
   plugin: v2ray-plugin
   plugin-opts: {mode: websocket, tls: true, host: front.example.com, path: /ws, skip-cert-verify: true}
`, map[string]any{"streamSettings.security": "tls", "streamSettings.tlsSettings.serverName": "front.example.com", "streamSettings.tlsSettings.allowInsecure": true}},
	}
	for _, fixture := range fixtures {
		t.Run(fixture.name, func(t *testing.T) {
			imported, err := ImportClientProfiles(fixture.input)
			if err != nil {
				t.Fatal(err)
			}
			var profile map[string]any
			if err := json.Unmarshal(imported.Profiles[0].Config, &profile); err != nil {
				t.Fatal(err)
			}
			outbound := profile["outbounds"].([]any)[0]
			for path, want := range fixture.expected {
				actual := outbound
				for _, key := range strings.Split(path, ".") {
					object, ok := actual.(map[string]any)
					if !ok {
						t.Fatalf("missing %s", path)
					}
					actual = object[key]
				}
				if !reflect.DeepEqual(actual, want) {
					t.Fatalf("%s changed: got %v; want %v", path, actual, want)
				}
			}
		})
	}
	invalid := `proxies:
 - {name: fixture, type: vless, server: 127.0.0.1, port: 443, uuid: 00000000-0000-4000-8000-000000000001, tls: true, ech-opts: {enable: true, config: AA==, unknown-policy: true}}
`
	if _, err := ImportClientProfiles(invalid); err == nil {
		t.Fatal("unknown nested security policy discarded")
	}
}

func TestClashCertificateFingerprintIsAPinNotAUTLSName(t *testing.T) {
	// Mihomo's fingerprint is the SHA-256 of the server certificate; client-fingerprint is uTLS.
	pin := strings.TrimSuffix(strings.Repeat("AB:", 32), ":")
	tls := "tls: true, servername: front.example.com, skip-cert-verify: true, fingerprint: '" + pin + "', client-fingerprint: chrome"
	for name, fixture := range map[string]struct{ input, tls string }{
		"vless":     {"{name: f, type: vless, server: 127.0.0.1, port: 443, uuid: 00000000-0000-4000-8000-000000000001, " + tls + "}", "streamSettings.tlsSettings"},
		"trojan":    {"{name: f, type: trojan, server: 127.0.0.1, port: 443, password: p, " + tls + "}", "streamSettings.tlsSettings"},
		"hysteria2": {"{name: f, type: hysteria2, server: 127.0.0.1, port: 443, password: p, " + tls + "}", "streamSettings.tlsSettings"},
		"ss plugin": {"{name: f, type: ss, server: 127.0.0.1, port: 443, cipher: chacha20-ietf-poly1305, password: p, plugin: v2ray-plugin, plugin-opts: {mode: websocket, tls: true, host: front.example.com, skip-cert-verify: true, fingerprint: '" + pin + "'}}", "streamSettings.tlsSettings"},
		"xhttp download": {"{name: f, type: vless, server: 127.0.0.1, port: 443, uuid: 00000000-0000-4000-8000-000000000001, tls: true, network: xhttp, xhttp-opts: {path: /up, download-settings: {server: 127.0.0.1, port: 443, " + tls + ", path: /down}}}",
			"streamSettings.xhttpSettings.downloadSettings.tlsSettings"},
	} {
		imported, err := ImportClientProfiles("proxies:\n - " + fixture.input + "\n")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var profile map[string]any
		if err := json.Unmarshal(imported.Profiles[0].Config, &profile); err != nil {
			t.Fatal(err)
		}
		var settings any = profile["outbounds"].([]any)[0]
		for _, key := range strings.Split(fixture.tls, ".") {
			settings = settings.(map[string]any)[key]
		}
		tlsSettings := settings.(map[string]any)
		if tlsSettings["pinnedPeerCertSha256"] != pin || (name != "ss plugin" && tlsSettings["fingerprint"] != "chrome") {
			t.Fatalf("%s: certificate pin not kept: %v", name, tlsSettings)
		}
	}
}

func TestBootstrapHostsUseCorePatternsAliasesAndBlocking(t *testing.T) {
	profile := `{"dns":{"hosts":{"domain:provider.test":"192.0.2.1","regexp:^edge[0-9]+\\.provider\\.test$":"2001:db8::1","alias.test":"edge2.provider.test","external-alias.test":"lookup.test","blocked.test":"#3","empty.test":[]}}}`
	mappings, err := ProfileHostMappings(profile, []string{"edge2.provider.test.", "alias.test", "external-alias.test", "blocked.test", "empty.test", "unmapped.test"})
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"edge2.provider.test.", "alias.test"} {
		addresses := mappings[host].(map[string]any)["addresses"].([]string)
		slices.Sort(addresses)
		if !slices.Equal(addresses, []string{"192.0.2.1", "2001:db8::1"}) {
			t.Fatal("core host patterns or alias accumulation changed")
		}
	}
	if mappings["external-alias.test"].(map[string]any)["alias"] != "lookup.test" {
		t.Fatal("external DNS alias lost")
	}
	for _, host := range []string{"blocked.test", "empty.test"} {
		if mappings[host].(map[string]any)["blocked"] != true {
			t.Fatal("blocked host could fall back to system DNS")
		}
	}
	if _, ok := mappings["unmapped.test"]; ok {
		t.Fatal("unmapped host became a provider override")
	}
}

// Standard base64 userinfo has to percent-encode '/' and '=' inside a URL.
func TestShadowsocksStandardBase64UserInfoWithEscapes(t *testing.T) {
	for _, link := range []string{"ss://YWVzLTI1Ni1nY206eD4%2FeQ%3D%3D@127.0.0.1:8388#fixture", "ss://YWVzLTI1Ni1nY206eD4_eQ@127.0.0.1:8388#fixture"} {
		imported, err := ImportClientProfiles(link)
		if err != nil {
			t.Fatalf("%s: %v", link, err)
		}
		var profile struct {
			Outbounds []struct {
				Settings map[string]any `json:"settings"`
			} `json:"outbounds"`
		}
		if err := json.Unmarshal(imported.Profiles[0].Config, &profile); err != nil {
			t.Fatal(err)
		}
		settings := profile.Outbounds[0].Settings
		if servers, ok := settings["servers"].([]any); ok {
			settings = servers[0].(map[string]any)
		}
		if settings["method"] != "aes-256-gcm" || settings["password"] != "x>?y" {
			t.Fatalf("%s: credentials changed: %v", link, settings)
		}
	}
}

// A userinfo '+' is a plus sign; only query strings turn it into a space.
func TestVLESSAndVMessIDsKeepPlusSigns(t *testing.T) {
	for _, link := range []string{"vless://fixture+id@127.0.0.1:443?encryption=none", "vmess://fixture+id@127.0.0.1:443"} {
		imported, err := ImportClientProfiles(link)
		if err != nil {
			t.Fatalf("%s: %v", link, err)
		}
		if !strings.Contains(string(imported.Profiles[0].Config), `"fixture+id"`) {
			t.Fatalf("%s: id changed: %s", link, imported.Profiles[0].Config)
		}
	}
}

// The Hysteria 2 URI lists hopping ports in the authority: host:443,5000-6000.
func TestHysteria2MultiPortAuthorityHops(t *testing.T) {
	query, err := ImportClientProfiles("hysteria2://secret@127.0.0.1:443?ports=443,5000-6000#hop")
	if err != nil {
		t.Fatal(err)
	}
	// url.Parse accepts any scheme case, so the port-list fallback must too.
	for _, link := range []string{"hysteria2://secret@127.0.0.1:443,5000-6000/#hop", "hy2://secret@127.0.0.1:443,5000-6000?ports=443,5000-6000#hop", "HY2://secret@127.0.0.1:443,5000-6000/#hop"} {
		imported, err := ImportClientProfiles(link)
		if err != nil {
			t.Fatalf("%s: %v", link, err)
		}
		if string(imported.Profiles[0].Config) != string(query.Profiles[0].Config) {
			t.Fatalf("%s:\n%s\nwant\n%s", link, imported.Profiles[0].Config, query.Profiles[0].Config)
		}
	}
}

// v2rayN writes the hop range and interval as mport and mportHopInt.
func TestHysteria2V2rayNHopKeys(t *testing.T) {
	want, err := ImportClientProfiles("hysteria2://secret@example.com:443?sni=example.com&ports=20000-30000&hop-interval=30#hop")
	if err != nil {
		t.Fatal(err)
	}
	got, err := ImportClientProfiles("hysteria2://secret@example.com:443?sni=example.com&mport=20000-30000&mportHopInt=30#hop")
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Profiles[0].Config) != string(want.Profiles[0].Config) {
		t.Fatalf("v2rayN hop keys:\n%s\nwant\n%s", got.Profiles[0].Config, want.Profiles[0].Config)
	}
}

// Xray v26.10 hops Hysteria2 ports through a udphop mask under the
// obfuscation and ignores the old quicParams.udpHop, which left an imported
// port-hopping server on one port. Hysteria hops to a new port from a new
// local socket.
func TestHysteria2PortHoppingBuildsTheUDPHopMask(t *testing.T) {
	imported, err := ImportClientProfiles("hysteria2://secret@127.0.0.1:443?sni=example.com&ports=20000-20009&hop-interval=15&obfs=salamander&obfs-password=fixture#hop")
	if err != nil {
		t.Fatal(err)
	}
	var profile conf.Config
	if err := json.Unmarshal(imported.Profiles[0].Config, &profile); err != nil {
		t.Fatal(err)
	}
	built, err := profile.OutboundConfigs[0].Build()
	if err != nil {
		t.Fatal(err)
	}
	sender, err := built.SenderSettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	masks := sender.(*proxyman.SenderConfig).StreamSettings.Udpmasks
	if len(masks) != 2 {
		t.Fatalf("%d UDP masks, want salamander then udphop:\n%s", len(masks), imported.Profiles[0].Config)
	}
	hop, err := masks[1].GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	config, ok := hop.(*udphop.Config)
	if !ok || !config.Local || !config.Remote || config.RemoteOnce || config.IntervalMin != 15 || config.IntervalMax != 15 ||
		!slices.Equal(config.RemotePorts.Ports(), []uint32{20000, 20001, 20002, 20003, 20004, 20005, 20006, 20007, 20008, 20009}) {
		t.Fatalf("second mask %T %v", hop, hop)
	}
	if obfs, err := masks[0].GetInstance(); err != nil || reflect.TypeOf(obfs) != reflect.TypeOf(&salamander.Config{}) {
		t.Fatalf("first mask %T, %v", obfs, err)
	}
	links, err := ConvertXrayJsonToShareLinks(imported.Profiles[0].Config)
	if err != nil || !strings.Contains(links, "ports=20000-20009") || !strings.Contains(links, "hop-interval=15") {
		t.Fatalf("exported %q, %v", links, err)
	}
}

// Remnawave and PasarGuard write a Hysteria2 server's mask both as the link's own parameters and as
// "fm", and port hopping as the fm quicParams.udpHop the core no longer reads, or as mports (probe
// N10-01, N10-02). The two must agree where both say a setting; what only one says is kept.
func TestHysteria2LinkParametersMergeWithItsFinalMask(t *testing.T) {
	const base = "hysteria2://pw@example.com:443/?sni=example.com"
	const obfs = "&obfs=salamander&obfs-password=secret"
	fm := func(mask string) string { return "&fm=" + url.QueryEscape(mask) }
	hops := []uint32{20000, 20001, 20002, 20003, 20004, 20005, 20006, 20007, 20008, 20009}
	for _, test := range []struct {
		name, link string
		// The built UDP masks in order: "salamander", "gecko" or "udphop"; none when refused.
		masks []string
		// The hop interval, and the error a refused link gives.
		interval int64
		err      string
		// The gecko packet sizes, 512-1200 when zero.
		min, max int32
	}{
		{name: "obfs and the same salamander fm", link: base + obfs + fm(`{"udp":[{"type":"salamander","settings":{"password":"secret"}}]}`), masks: []string{"salamander"}},
		{name: "fm with a zero packet size", link: base + obfs + fm(`{"udp":[{"type":"salamander","settings":{"password":"secret","packetSize":"0"}}]}`), masks: []string{"salamander"}},
		{name: "fm spelled in another case", link: base + obfs + fm(`{"udp":[{"type":"Salamander","settings":{"Password":"secret"}}]}`), masks: []string{"salamander"}},
		{name: "gecko and the same fm", link: base + "&obfs=gecko&obfs-password=secret" + fm(`{"udp":[{"type":"salamander","settings":{"password":"secret","packetSize":"512-1200"}}]}`), masks: []string{"gecko"}},
		{name: "obfs beside an fm hop", link: base + obfs + fm(`{"udp":[{"type":"udphop","settings":{"mode":"intervalLocal,intervalRemote","remotePorts":"20000-20009"}}]}`), masks: []string{"salamander", "udphop"}, interval: 30},
		{name: "ports beside an fm salamander", link: base + "&ports=20000-20009&hop-interval=15" + fm(`{"udp":[{"type":"salamander","settings":{"password":"secret"}}]}`), masks: []string{"salamander", "udphop"}, interval: 15},
		{name: "mports", link: base + "&mports=20000-20009", masks: []string{"udphop"}, interval: 30},
		{name: "fm udpHop", link: base + fm(`{"quicParams":{"udpHop":{"ports":"20000-20009","interval":"30"}}}`), masks: []string{"udphop"}, interval: 30},
		{name: "fm udpHop and the same ports", link: base + "&ports=20000-20009&hop-interval=10" + fm(`{"quicParams":{"udpHop":{"ports":"20000-20009","interval":10}}}`), masks: []string{"udphop"}, interval: 10},
		{name: "fm udpHop beside obfs and congestion", link: base + obfs + fm(`{"quicParams":{"congestion":"bbr","udpHop":{"ports":"20000-20009"}}}`), masks: []string{"salamander", "udphop"}, interval: 30},
		{name: "fm udpHop beside an fm salamander", link: base + fm(`{"udp":[{"type":"salamander","settings":{"password":"secret"}}],"quicParams":{"udpHop":{"ports":"20000-20009"}}}`), masks: []string{"salamander", "udphop"}, interval: 30},
		{name: "bandwidth beside fm brutal", link: base + "&up=100%20mbps" + fm(`{"quicParams":{"congestion":"brutal","brutalUp":"100 mbps"}}`)},
		{name: "another password", link: base + obfs + fm(`{"udp":[{"type":"salamander","settings":{"password":"other"}}]}`), err: "conflicting"},
		// The link names no sizes: those of fm are the server's (146.2), and Hysteria's defaults stand only for sizes neither names.
		{name: "gecko and sizes only fm names", link: base + "&obfs=gecko&obfs-password=secret" + fm(`{"udp":[{"type":"salamander","settings":{"password":"secret","packetSize":"600-1000"}}]}`), masks: []string{"gecko"}, min: 600, max: 1000},
		{name: "gecko beside an fm hop", link: base + "&obfs=gecko&obfs-password=secret" + fm(`{"udp":[{"type":"udphop","settings":{"mode":"intervalLocal,intervalRemote","remotePorts":"20000-20009"}}]}`), masks: []string{"gecko", "udphop"}, interval: 30},
		{name: "another packet size", link: base + "&obfs=gecko&obfs-password=secret&minPacketSize=512&maxPacketSize=1200" + fm(`{"udp":[{"type":"salamander","settings":{"password":"secret","packetSize":"600-1000"}}]}`), err: "conflicting"},
		// Plain salamander and gecko differ on the wire (146.3).
		{name: "salamander beside an fm gecko", link: base + obfs + fm(`{"udp":[{"type":"salamander","settings":{"password":"secret","packetSize":"512-1200"}}]}`), err: "conflicting"},
		{name: "gecko beside an fm salamander", link: base + "&obfs=gecko&obfs-password=secret" + fm(`{"udp":[{"type":"salamander","settings":{"password":"secret"}}]}`), err: "conflicting"},
		{name: "sized gecko beside an fm salamander", link: base + "&obfs=gecko&obfs-password=secret&minPacketSize=600" + fm(`{"udp":[{"type":"salamander","settings":{"password":"secret"}}]}`), err: "conflicting"},
		{name: "other hop ports", link: base + "&ports=30000-30009" + fm(`{"quicParams":{"udpHop":{"ports":"20000-20009"}}}`), err: "conflicting"},
		{name: "another hop interval", link: base + "&ports=20000-20009&hop-interval=15" + fm(`{"udp":[{"type":"udphop","settings":{"mode":"intervalLocal,intervalRemote","remotePorts":"20000-20009","interval":"20"}}]}`), err: "conflicting"},
		{name: "bandwidth beside fm bbr", link: base + "&up=100%20mbps" + fm(`{"quicParams":{"congestion":"bbr"}}`), err: "conflicting"},
		{name: "udpHop not an object", link: base + fm(`{"quicParams":{"udpHop":"20000-20009"}}`), err: "invalid"},
		{name: "udp not a list", link: base + obfs + fm(`{"udp":{"type":"salamander"}}`), err: "invalid"},
		// Xray reads a key in any case, so the merge does too: a layer or setting under another
		// spelling is the mask's own, not one the link's parameters may replace.
		{name: "ports beside an fm salamander under UDP", link: base + "&ports=20000-20009" + fm(`{"UDP":[{"type":"salamander","settings":{"password":"secret"}}]}`), masks: []string{"salamander", "udphop"}, interval: 30},
		{name: "obfs and the same fm under Type and Settings", link: base + obfs + fm(`{"Udp":[{"Type":"salamander","Settings":{"password":"secret"}}]}`), masks: []string{"salamander"}},
		{name: "another password under Settings", link: base + obfs + fm(`{"udp":[{"type":"salamander","Settings":{"password":"other"}}]}`), err: "conflicting"},
		{name: "another password under Type", link: base + obfs + fm(`{"udp":[{"Type":"salamander","settings":{"password":"other"}}]}`), err: "conflicting"},
		{name: "bandwidth beside fm bbr under QuicParams", link: base + "&up=100%20mbps" + fm(`{"QuicParams":{"congestion":"bbr"}}`), err: "conflicting"},
		{name: "fm udpHop under QuicParams", link: base + fm(`{"QUICPARAMS":{"udpHop":{"ports":"20000-20009"}}}`), masks: []string{"udphop"}, interval: 30},
	} {
		link, err := parseClientLink(test.link)
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		_, err = (xrayShareLink{link: link, rawText: test.link}).outbound()
		if test.err != "" {
			if err == nil || !strings.Contains(err.Error(), test.err) {
				t.Errorf("%s: got %v, want an error with %q", test.name, err, test.err)
			}
			continue
		}
		imported, err := ImportClientProfiles(test.link)
		if err != nil {
			t.Errorf("%s: %v", test.name, err)
			continue
		}
		var masks []string
		for _, mask := range builtOutbound(t, imported.Profiles[0].Config).stream.(*internet.StreamConfig).Udpmasks {
			instance, err := mask.GetInstance()
			if err != nil {
				t.Fatal(err)
			}
			switch instance := instance.(type) {
			case *salamander.Config:
				if instance.Password != "secret" {
					t.Errorf("%s: salamander password %q", test.name, instance.Password)
				}
				masks = append(masks, "salamander")
			case *salamander.GeckoConfig:
				low, high := test.min, test.max
				if low == 0 {
					low, high = 512, 1200
				}
				if instance.Password != "secret" || instance.MinPacketSize != low || instance.MaxPacketSize != high {
					t.Errorf("%s: gecko %v", test.name, instance)
				}
				masks = append(masks, "gecko")
			case *udphop.Config:
				if !instance.Local || !instance.Remote || instance.IntervalMin != test.interval || instance.IntervalMax != test.interval || !slices.Equal(instance.RemotePorts.Ports(), hops) {
					t.Errorf("%s: udphop %v", test.name, instance)
				}
				masks = append(masks, "udphop")
			default:
				masks = append(masks, fmt.Sprintf("%T", instance))
			}
		}
		if !slices.Equal(masks, test.masks) {
			t.Errorf("%s: masks %v, want %v:\n%s", test.name, masks, test.masks, imported.Profiles[0].Config)
		}
	}
}

// An obfuscation the core cannot apply must not import as plain QUIC. Gecko without packet sizes takes
// Hysteria's defaults, from a link (TestHysteria2GeckoWithoutSizesTakesHysteriasDefaults) or a Clash file.
func TestHysteria2UnsupportedObfuscationIsRefused(t *testing.T) {
	for _, input := range []string{"hysteria2://secret@127.0.0.1:443?obfs=brutal&obfs-password=fixture", "hysteria2://secret@127.0.0.1:443?obfs=salamander",
		"hysteria2://secret@127.0.0.1:443?obfs=gecko",
		"proxies:\n - {name: f, type: hysteria2, server: 127.0.0.1, port: 443, password: secret, obfs: gecko}\n"} {
		if _, err := ImportClientProfiles(input); err == nil {
			t.Fatalf("%q imported without its obfuscation", input)
		}
	}
	if _, err := ImportClientProfiles("hysteria2://secret@127.0.0.1:443?obfs=salamander&obfs-password=fixture"); err != nil {
		t.Fatal(err)
	}
	// The same server from a Clash file and from its link (146.0a).
	clash, err := ImportClientProfiles("proxies:\n - {name: f, type: hysteria2, server: 127.0.0.1, port: 443, password: secret, sni: h.example, obfs: gecko, obfs-password: fixture}\n")
	if err != nil {
		t.Fatal(err)
	}
	masks := builtOutbound(t, clash.Profiles[0].Config).stream.(*internet.StreamConfig).Udpmasks
	if len(masks) != 1 {
		t.Fatalf("%d masks: %s", len(masks), clash.Profiles[0].Config)
	}
	if mask, err := masks[0].GetInstance(); err != nil {
		t.Fatal(err)
	} else if gecko, ok := mask.(*salamander.GeckoConfig); !ok || gecko.Password != "fixture" || gecko.MinPacketSize != 512 || gecko.MaxPacketSize != 1200 {
		t.Fatalf("Clash gecko mask %T %v", mask, mask)
	}
}

// Mihomo's vmess and vless send the ws Host as SNI when servername is unset; trojan
// falls back to the server.
func TestClashWebSocketHostIsTheDefaultSNI(t *testing.T) {
	for proxy, want := range map[string]string{
		"{name: f, type: vmess, server: 127.0.0.1, port: 443, uuid: 11111111-1111-4111-8111-111111111111, alterId: 0, cipher: auto, tls: true, network: ws, ws-opts: {path: /p, headers: {Host: cdn.example.com}}}": "cdn.example.com",
		"{name: f, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-1111-4111-8111-111111111111, tls: true, network: ws, ws-opts: {path: /p, headers: {Host: cdn.example.com}}}":                           "cdn.example.com",
		"{name: f, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-1111-4111-8111-111111111111, tls: true, servername: sni.example.com, network: ws, ws-opts: {headers: {Host: cdn.example.com}}}":        "sni.example.com",
		"{name: f, type: trojan, server: 127.0.0.1, port: 443, password: secret, network: ws, ws-opts: {path: /p, headers: {Host: cdn.example.com}}}":                                                               "",
	} {
		imported, err := ImportClientProfiles("proxies:\n - " + proxy + "\n")
		if err != nil {
			t.Fatalf("%s: %v", proxy, err)
		}
		var profile struct {
			Outbounds []struct {
				StreamSettings struct {
					TLSSettings struct {
						ServerName string `json:"serverName"`
					} `json:"tlsSettings"`
				} `json:"streamSettings"`
			} `json:"outbounds"`
		}
		if err := json.Unmarshal(imported.Profiles[0].Config, &profile); err != nil {
			t.Fatal(err)
		}
		if got := profile.Outbounds[0].StreamSettings.TLSSettings.ServerName; got != want {
			t.Errorf("%s: serverName %q, want %q", proxy, got, want)
		}
	}
}

// Mihomo fetches the ECH config over its own DNS when ech-opts names none; importing
// such a proxy without ECH would send the real server name in the clear.
func TestClashECHWithoutAConfigListIsRefused(t *testing.T) {
	const ech = "ech-opts: {enable: true}"
	for name, input := range map[string]string{
		"vless":          "{name: f, type: vless, server: 127.0.0.1, port: 443, uuid: 00000000-0000-4000-8000-000000000001, tls: true, servername: front.example.com, " + ech + "}",
		"trojan":         "{name: f, type: trojan, server: 127.0.0.1, port: 443, password: p, sni: front.example.com, " + ech + "}",
		"ss plugin":      "{name: f, type: ss, server: 127.0.0.1, port: 443, cipher: chacha20-ietf-poly1305, password: p, plugin: v2ray-plugin, plugin-opts: {mode: websocket, tls: true, host: front.example.com, " + ech + "}}",
		"xhttp download": "{name: f, type: vless, server: 127.0.0.1, port: 443, uuid: 00000000-0000-4000-8000-000000000001, tls: true, network: xhttp, xhttp-opts: {path: /up, download-settings: {server: 127.0.0.1, port: 443, tls: true, servername: front.example.com, " + ech + ", path: /down}}}",
	} {
		if _, err := ImportClientProfiles("proxies:\n - " + input + "\n"); err == nil {
			t.Errorf("%s: imported without its ECH", name)
		}
	}
	const validECH = "AD7+DQA6AAAgACABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fIAAEAAEAAUALZXhhbXBsZS5jb20AAA=="
	for input, want := range map[string]string{
		"{name: f, type: vless, server: 127.0.0.1, port: 443, uuid: 00000000-0000-4000-8000-000000000001, tls: true, servername: front.example.com, ech-opts: {enable: true, config: " + validECH + "}}": validECH,
		"{name: f, type: vless, server: 127.0.0.1, port: 443, uuid: 00000000-0000-4000-8000-000000000001, " + ech + "}":                                                                                  "",
	} {
		imported, err := ImportClientProfiles("proxies:\n - " + input + "\n")
		if err != nil {
			t.Fatalf("%s: %v", input, err)
		}
		var profile struct {
			Outbounds []struct {
				StreamSettings struct {
					TLSSettings struct {
						ECHConfigList string `json:"echConfigList"`
					} `json:"tlsSettings"`
				} `json:"streamSettings"`
			} `json:"outbounds"`
		}
		if err := json.Unmarshal(imported.Profiles[0].Config, &profile); err != nil {
			t.Fatal(err)
		}
		if got := profile.Outbounds[0].StreamSettings.TLSSettings.ECHConfigList; got != want {
			t.Errorf("%s: echConfigList %q, want %q", input, got, want)
		}
	}
}

// Apps store the migrated URL and later re-check it: no raw space, at most 16 KiB escaped.
func TestSubscriptionMigrationURLIsStorable(t *testing.T) {
	const source = "https://old.example/sub?token=ok"
	for _, hint := range []map[string]string{
		{"new-url": "https://new.example/sub?token=a b"},
		{"new-url": "https://new.example/" + strings.Repeat("\u00e9", 6000)},
	} {
		if got, err := SubscriptionMigrationURL(source, nil, hint); err == nil {
			t.Errorf("%.40q migrated to %d bytes: %.60q", hint["new-url"], len(got), got)
		}
	}
	if got, err := SubscriptionMigrationURL("https://old.example/"+strings.Repeat("\u00e9", 6000), nil, map[string]string{"new-domain": "new.example"}); err == nil {
		t.Errorf("domain move kept a path that escapes to %d bytes", len(got))
	}
	for hint, want := range map[string]string{"https://new.example/a b": "https://new.example/a%20b", "https://new.example/\u00e9": "https://new.example/%C3%A9"} {
		if got, err := SubscriptionMigrationURL(source, nil, map[string]string{"new-url": hint}); err != nil || got != want {
			t.Errorf("%q: %q %v, want %q", hint, got, err, want)
		}
	}
}

// A port to hop to past 65535 is refused also when it is a number: the core cut that to 16 bits.
func TestHysteria2HopPortPastTheLastIsRefused(t *testing.T) {
	const link = "hysteria2://pw@example.com:443/?sni=example.com&fm="
	for port, refused := range map[string]bool{`65535`: false, `"65535"`: false, `65536`: true, `70000`: true, `"65536"`: true, `"1-65536"`: true, `"443,65536"`: true} {
		mask := `{"udp":[{"type":"udphop","settings":{"mode":"intervalRemote","remotePorts":` + port + `}}]}`
		for name, text := range map[string]string{
			"a link":               link + url.QueryEscape(mask),
			"a link with udpHop":   link + url.QueryEscape(`{"quicParams":{"udpHop":{"ports":`+port+`}}}`),
			"an Xray JSON profile": `{"outbounds":[{"tag":"p","protocol":"hysteria","settings":{"version":2,"address":"example.com","port":443},"streamSettings":{"network":"hysteria","security":"tls","hysteriaSettings":{"version":2,"auth":"pw"},"finalmask":` + mask + `}}]}`,
		} {
			if _, err := ImportClientProfiles(text); (err != nil) != refused {
				t.Errorf("%s to port %s: %v", name, port, err)
			}
		}
	}
}

// Mihomo reads a bare up/down as Mbps, B as bytes and b as bits with decimal
// prefixes, ignores other forms, and accepts a hop-interval range, raising its
// start to 5 s. Passing the strings to Xray's parser rejected a bare up/down,
// read MBps as megabits and refused a range.
func TestClashHysteria2BandwidthAndHopIntervalFollowMihomo(t *testing.T) {
	for proxy, want := range map[string][4]uint64{
		"up: 100, down: 200":                                   {12500000, 25000000},
		"up: '10 MBps', down: '20 Mbps'":                       {10000000, 2500000},
		"up: '100 mbps', down: 1Gbps":                          {0, 125000000},
		"ports: '20000-30000', hop-interval: '15-30'":          {0, 0, 15, 30},
		"ports: '20000-30000', hop-interval: 3":                {0, 0, 5, 5},
		"ports: '20000-30000', hop-interval: 40, up: '1 Gbps'": {125000000, 0, 40, 40},
	} {
		imported, err := ImportClientProfiles("proxies:\n - {name: h, type: hysteria2, server: 127.0.0.1, port: 443, password: pw, " + proxy + "}\n")
		if err != nil {
			t.Fatalf("%s: %v", proxy, err)
		}
		var profile struct {
			Outbounds []struct {
				StreamSettings struct {
					FinalMask struct {
						QuicParams struct {
							BrutalUp   conf.Bandwidth `json:"brutalUp"`
							BrutalDown conf.Bandwidth `json:"brutalDown"`
						} `json:"quicParams"`
						Udp []struct {
							Type     string `json:"type"`
							Settings struct {
								Interval conf.Int32Range `json:"interval"`
							} `json:"settings"`
						} `json:"udp"`
					} `json:"finalmask"`
				} `json:"streamSettings"`
			} `json:"outbounds"`
		}
		if err := json.Unmarshal(imported.Profiles[0].Config, &profile); err != nil {
			t.Fatal(err)
		}
		mask := profile.Outbounds[0].StreamSettings.FinalMask
		up, upErr := mask.QuicParams.BrutalUp.Bps()
		down, downErr := mask.QuicParams.BrutalDown.Bps()
		var hop conf.Int32Range
		for _, udp := range mask.Udp {
			if udp.Type == "udphop" {
				hop = udp.Settings.Interval
			}
		}
		got := [4]uint64{up, down, uint64(hop.From), uint64(hop.To)}
		if upErr != nil || downErr != nil || got != want {
			t.Errorf("%s: up, down, hop = %v (%v, %v), want %v", proxy, got, upErr, downErr, want)
		}
	}
}

// v2rayN's VMess QR carries the gRPC authority in host and the certificate
// policy in insecure, vcn and pcs; dropping them left a pinned server unreachable.
func TestVMessQRKeepsGRPCAuthorityAndCertificatePolicy(t *testing.T) {
	pin := strings.Repeat("ab", 32)
	qr := `{"v":"2","ps":"g","add":"127.0.0.1","port":"443","id":"00000000-0000-4000-8000-000000000001","aid":"0","net":"grpc","type":"multi",` +
		`"host":"authority.example","path":"svc","tls":"tls","sni":"front.example","insecure":"1","vcn":"real.example","pcs":"` + pin + `"}`
	imported, err := ImportClientProfiles("vmess://" + base64.StdEncoding.EncodeToString([]byte(qr)))
	if err != nil {
		t.Fatal(err)
	}
	var profile struct {
		Outbounds []struct {
			StreamSettings struct {
				GRPCSettings struct {
					Authority   string `json:"authority"`
					ServiceName string `json:"serviceName"`
				} `json:"grpcSettings"`
				TLSSettings struct {
					ServerName           string `json:"serverName"`
					AllowInsecure        bool   `json:"allowInsecure"`
					VerifyPeerCertByName string `json:"verifyPeerCertByName"`
					PinnedPeerCertSha256 string `json:"pinnedPeerCertSha256"`
				} `json:"tlsSettings"`
			} `json:"streamSettings"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(imported.Profiles[0].Config, &profile); err != nil {
		t.Fatal(err)
	}
	stream := profile.Outbounds[0].StreamSettings
	if stream.GRPCSettings.Authority != "authority.example" || stream.GRPCSettings.ServiceName != "svc" || stream.TLSSettings.ServerName != "front.example" ||
		!stream.TLSSettings.AllowInsecure || stream.TLSSettings.VerifyPeerCertByName != "real.example" || stream.TLSSettings.PinnedPeerCertSha256 != pin {
		t.Fatalf("stream settings %+v", stream)
	}
}

// v2rayN's WireGuard links carry reserved bytes as "1,2,3"; the importer refused
// the whole link, and WARP-style peers need those bytes.
func TestWireGuardLinkKeepsReservedBytes(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	link := "wireguard://" + url.PathEscape(key) + "@127.0.0.1:51820?publickey=" + url.QueryEscape(key) + "&address=10.0.0.2%2F32&reserved="
	imported, err := ImportClientProfiles(link + "1%2C2%2C3#wg")
	if err != nil {
		t.Fatal(err)
	}
	var profile struct {
		Outbounds []struct {
			Settings struct {
				Reserved []byte `json:"reserved"`
			} `json:"settings"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(imported.Profiles[0].Config, &profile); err != nil {
		t.Fatal(err)
	}
	if got := profile.Outbounds[0].Settings.Reserved; !bytes.Equal(got, []byte{1, 2, 3}) {
		t.Fatalf("reserved %v", got)
	}
	for _, invalid := range []string{"1%2C2", "1%2C2%2C256", "a%2Cb%2Cc"} {
		if _, err := ImportClientProfiles(link + invalid + "#wg"); err == nil {
			t.Errorf("reserved %s imported", invalid)
		}
	}
}

// Mihomo reads the ws Host header in any case and sends it as the TLS SNI;
// a lowercase host left the SNI empty, so a CDN certificate failed.
func TestClashWebSocketHostHeaderGivesSNIInAnyCase(t *testing.T) {
	for _, key := range []string{"Host", "host", "HOST"} {
		imported, err := ImportClientProfiles("proxies:\n - {name: w, type: vless, server: 203.0.113.9, port: 443, uuid: 00000000-0000-4000-8000-000000000001, tls: true, network: ws, ws-opts: {path: /p, headers: {" + key + ": cdn.example}}}\n")
		if err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		var profile struct {
			Outbounds []struct {
				StreamSettings struct {
					TLSSettings struct {
						ServerName string `json:"serverName"`
					} `json:"tlsSettings"`
				} `json:"streamSettings"`
			} `json:"outbounds"`
		}
		if err := json.Unmarshal(imported.Profiles[0].Config, &profile); err != nil {
			t.Fatal(err)
		}
		if got := profile.Outbounds[0].StreamSettings.TLSSettings.ServerName; got != "cdn.example" {
			t.Errorf("headers.%s: serverName = %q, want cdn.example", key, got)
		}
	}
}

// Subscription feeds come as base64 of text that starts with a BOM, and as
// unpadded base64 wrapped into lines; both were rejected whole.
func TestBase64FeedsWithBOMOrWrappedWithoutPadding(t *testing.T) {
	feed := "trojan://pw@h.example:443#one\ntrojan://pw@h.example:8443#two\ntrojan://pw@h.example:9443#three"
	inputs := map[string]string{"bom": base64.StdEncoding.EncodeToString([]byte("\ufeff" + feed))}
	for _, extra := range []string{"", "x", "xx"} { // every length of the last base64 group
		encoded := base64.RawURLEncoding.EncodeToString([]byte(feed + extra))
		var wrapped strings.Builder
		for len(encoded) > 76 {
			wrapped.WriteString(encoded[:76] + "\r\n")
			encoded = encoded[76:]
		}
		inputs["wrapped"+extra] = wrapped.String() + encoded
	}
	for name, input := range inputs {
		result, err := ImportClientProfiles(input)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		} else if len(result.Profiles) != 3 {
			t.Errorf("%s: %d profiles, want 3", name, len(result.Profiles))
		}
	}
}

func TestClashAliasAmplificationDepthAndRawJSONElarniGroups(t *testing.T) {
	v1 := ClientImportOptions{PolicyGroupImportVersion: PolicyGroupImportV1}

	// 1. YAML alias amplification inside proxy-groups under v1 is rejected in bounded memory.
	var bomb strings.Builder
	bomb.WriteString("proxies:\n  - {name: one, type: socks5, server: 127.0.0.1, port: 1080}\nproxy-groups:\n  - {name: A, type: url-test, proxies: &g0 [one, one, one, one]}\n")
	for i := 1; i <= 12; i++ {
		fmt.Fprintf(&bomb, "  - {name: G%d, type: select, proxies: &g%d [*g%d, *g%d, *g%d, *g%d]}\n", i, i, i-1, i-1, i-1, i-1)
	}
	if _, err := ImportClientProfilesWithOptions(bomb.String(), v1); err == nil || !strings.Contains(err.Error(), "aliases expand too far") {
		t.Fatalf("proxy-groups alias bomb = %v, want aliases expand too far", err)
	}
	// Deep YAML nesting (> maxClashYAMLDepth) is rejected cleanly.
	deep := "proxies:\n  - {name: one, type: socks5, server: 127.0.0.1, port: 1080}\nproxy-groups:\n  - {name: A, type: url-test, proxies: " +
		strings.Repeat("[", 140) + "one" + strings.Repeat("]", 140) + "}\n"
	if _, err := ImportClientProfilesWithOptions(deep, v1); err == nil || !strings.Contains(err.Error(), "YAML exceeds depth limit") {
		t.Fatalf("deep YAML = %v, want depth limit error", err)
	}

	// 2. Raw JSON elarniGroups gating in Go (import v0, startup ValidateClientFileAccess, and import v1).
	socks := func(tag string, extra string) string {
		return `{"tag":"` + tag + `","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":1080}]}` + extra + `}`
	}
	validAutoRaw := `{"outbounds":[` + socks("one", "") + `,` + socks("two", "") + `,{"tag":"AUTO","protocol":"blackhole","settings":{}},{"tag":"FB","protocol":"blackhole","settings":{}},{"tag":"PROXY","protocol":"blackhole","settings":{}},{"tag":"DIRECT","protocol":"freedom","settings":{}},{"tag":"REJECT","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"AUTO","type":"url-test","options":["one","two"],"intervalSeconds":300,"toleranceMs":50},{"name":"FB","type":"fallback","options":["two","one"],"intervalSeconds":60},{"name":"PROXY","type":"select","options":["AUTO","FB","DIRECT","REJECT"],"selected":"AUTO"}]}`
	validSelectRaw := `{"outbounds":[` + socks("one", "") + `,{"tag":"PROXY","protocol":"blackhole","settings":{}},{"tag":"DIRECT","protocol":"freedom","settings":{}}],"elarniGroups":[{"name":"PROXY","type":"select","options":["one","DIRECT"],"selected":"one"}]}`

	// Disabled (0) and runtime startup boundary reject automatic raw JSON (object AND array -> no partial import!).
	if _, err := ImportClientProfiles(validAutoRaw); err != ErrPolicyGroupImportDisabled {
		t.Fatalf("raw JSON auto with v=0 = %v, want ErrPolicyGroupImportDisabled", err)
	}
	if _, err := ImportClientProfiles("[" + validSelectRaw + "," + validAutoRaw + "]"); err != ErrPolicyGroupImportDisabled {
		t.Fatalf("raw JSON array with auto and v=0 = %v, want whole-import ErrPolicyGroupImportDisabled", err)
	}
	if err := ValidateClientFileAccess([]byte(validAutoRaw)); !errors.Is(err, ErrInvalidElarniGroups) {
		t.Fatalf("ValidateClientFileAccess accepted automatic raw JSON elarniGroups: %v", err)
	}
	if err := ValidateClientFileAccessWithPolicy([]byte(validAutoRaw)); !errors.Is(err, ErrInvalidElarniGroups) {
		t.Fatalf("ValidateClientFileAccessWithPolicy accepted uncompiled automatic elarniGroups: %v", err)
	}
	if err := ValidateClientFileAccessWithPolicy([]byte(validSelectRaw)); !errors.Is(err, ErrInvalidElarniGroups) {
		t.Fatalf("ValidateClientFileAccessWithPolicy accepted uncompiled select elarniGroups: %v", err)
	}
	if _, err := ImportClientProfiles(validSelectRaw); err != nil {
		t.Fatalf("raw JSON select with v=0 failed: %v", err)
	}
	if _, err := ImportClientProfilesWithOptions(validAutoRaw, v1); err != nil {
		t.Fatalf("raw JSON auto with v=1 failed: %v", err)
	}

	// Exhaustive invalid raw JSON elarniGroups cases under v1.
	badRaw := map[string]string{
		"interval below 60":         `{"outbounds":[` + socks("one", "") + `,{"tag":"A","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"url-test","options":["one"],"intervalSeconds":59}]}`,
		"interval above 3600":       `{"outbounds":[` + socks("one", "") + `,{"tag":"A","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"fallback","options":["one"],"intervalSeconds":3601}]}`,
		"interval float":            `{"outbounds":[` + socks("one", "") + `,{"tag":"A","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"url-test","options":["one"],"intervalSeconds":300.0}]}`,
		"tolerance negative":        `{"outbounds":[` + socks("one", "") + `,{"tag":"A","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"url-test","options":["one"],"toleranceMs":-1}]}`,
		"tolerance above max":       `{"outbounds":[` + socks("one", "") + `,{"tag":"A","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"url-test","options":["one"],"toleranceMs":60001}]}`,
		"tolerance on fallback":     `{"outbounds":[` + socks("one", "") + `,{"tag":"A","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"fallback","options":["one"],"toleranceMs":50}]}`,
		"selected on auto":          `{"outbounds":[` + socks("one", "") + `,{"tag":"A","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"url-test","options":["one"],"selected":"one"}]}`,
		"forged url field":          `{"outbounds":[` + socks("one", "") + `,{"tag":"A","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"url-test","options":["one"],"url":"https://evil.invalid/204"}]}`,
		"forged lazy field":         `{"outbounds":[` + socks("one", "") + `,{"tag":"A","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"url-test","options":["one"],"lazy":true}]}`,
		"unsupported type":          `{"outbounds":[` + socks("one", "") + `,{"tag":"A","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"load-balance","options":["one"]}]}`,
		"DIRECT in auto":            `{"outbounds":[` + socks("one", "") + `,{"tag":"DIRECT","protocol":"freedom","settings":{}},{"tag":"A","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"url-test","options":["one","DIRECT"]}]}`,
		"freedom in auto":           `{"outbounds":[` + socks("one", "") + `,{"tag":"free","protocol":"freedom","settings":{}},{"tag":"A","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"fallback","options":["one","free"]}]}`,
		"nested group in auto":      `{"outbounds":[` + socks("one", "") + `,{"tag":"S","protocol":"blackhole","settings":{}},{"tag":"A","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"S","type":"select","options":["one"],"selected":"one"},{"name":"A","type":"url-test","options":["S"]}]}`,
		"dup option in auto":        `{"outbounds":[` + socks("one", "") + `,{"tag":"A","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"url-test","options":["one","one"]}]}`,
		"non-blackhole placeholder": `{"outbounds":[` + socks("one", "") + `,` + socks("A", "") + `],"elarniGroups":[{"name":"A","type":"url-test","options":["one"]}]}`,
		"dangling outbound":         `{"outbounds":[` + socks("one", "") + `,{"tag":"A","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"url-test","options":["one","missing"]}]}`,
		"unselected hidden cycle":   `{"outbounds":[` + socks("one", "") + `,{"tag":"P","protocol":"blackhole","settings":{}},{"tag":"C1","protocol":"blackhole","settings":{}},{"tag":"C2","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"P","type":"select","options":["one","C1"],"selected":"one"},{"name":"C1","type":"select","options":["C2"],"selected":"C2"},{"name":"C2","type":"select","options":["C1"],"selected":"C1"}]}`,
		"chained auto dialer":       `{"outbounds":[` + socks("hop", "") + `,` + socks("one", `,"streamSettings":{"sockopt":{"dialerProxy":"hop"}}`) + `,{"tag":"A","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"url-test","options":["one"]}]}`,
		"chained auto proxySet":     `{"outbounds":[` + socks("hop", "") + `,` + socks("one", `,"proxySettings":{"tag":"hop"}`) + `,{"tag":"A","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"fallback","options":["one"]}]}`,
		"dialer targets auto":       `{"outbounds":[` + socks("one", "") + `,` + socks("two", `,"streamSettings":{"sockopt":{"dialerProxy":"A"}}`) + `,{"tag":"A","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"url-test","options":["one"]}]}`,
		"dialer select->auto":       `{"outbounds":[` + socks("one", "") + `,` + socks("two", `,"streamSettings":{"sockopt":{"dialerProxy":"P"}}`) + `,{"tag":"A","protocol":"blackhole","settings":{}},{"tag":"P","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"url-test","options":["one"]},{"name":"P","type":"select","options":["one","A"],"selected":"one"}]}`,
		"balancer select->auto":     `{"outbounds":[` + socks("one", "") + `,{"tag":"A","protocol":"blackhole","settings":{}},{"tag":"P","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"url-test","options":["one"]},{"name":"P","type":"select","options":["one","A"],"selected":"one"}],"routing":{"balancers":[{"tag":"b","selector":["P"]}]}}`,
		"balancer wildcard auto":    `{"outbounds":[` + socks("one", "") + `,{"tag":"A","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"url-test","options":["one"]}],"routing":{"balancers":[{"tag":"b","selector":[""]}]}}`,
		"balancer fallback auto":    `{"outbounds":[` + socks("one", "") + `,{"tag":"A","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"url-test","options":["one"]}],"routing":{"balancers":[{"tag":"b","selector":["one"],"fallbackTag":"A"}]}}`,
		"observatory wildcard auto": `{"outbounds":[` + socks("one", "") + `,{"tag":"A","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"url-test","options":["one"]}],"observatory":{"subjectSelector":[""]}}`,
		"miscased elarniGroups":     `{"outbounds":[` + socks("one", "") + `,{"tag":"A","protocol":"blackhole","settings":{}}],"ElarniGroups":[{"name":"A","type":"select","options":["one"],"selected":"one"}]}`,
		"nested elarniGroups":       `{"outbounds":[` + socks("one", "") + `],"routing":{"elarniGroups":[]}}`,
		"forged cap nested":         `{"outbounds":[` + socks("one", `,"policyGroupImportVersion":1`) + `]}`,
	}
	for name, raw := range badRaw {
		if _, err := ImportClientProfilesWithOptions(raw, v1); err == nil {
			t.Errorf("invalid raw JSON case %q unexpectedly accepted", name)
		}
	}
}

func TestRawJSONElarniGroupsRound1PartialBypassAndReservedTagParity(t *testing.T) {
	v0 := ClientImportOptions{PolicyGroupImportVersion: PolicyGroupImportDisabled}
	v1 := ClientImportOptions{PolicyGroupImportVersion: PolicyGroupImportV1}
	socks := func(tag string, extra string) string {
		return `{"tag":"` + tag + `","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":1080}]}` + extra + `}`
	}
	validProfile := `{"outbounds":[` + socks("one", "") + `]}`

	// Finding 2A: malformed or disallowed automatic-group profile inside a JSON array must fail
	// the entire import (never return partial success with 1 profile + 1 skipped member).
	badArrayMembers := map[string]string{
		"duplicate type key auto then select":         `{"outbounds":[` + socks("one", "") + `,{"tag":"A","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"url-test","type":"select","options":["one"],"selected":"one"}]}`,
		"duplicate type after numeric overflow 1e400": `{"metadata":1e400,"outbounds":[` + socks("one", "") + `,{"tag":"A","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"url-test","type":"select","options":["one"],"selected":"one"}]}`,
		"auto group with routing script":              `{"outbounds":[` + socks("one", "") + `,{"tag":"A","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"url-test","options":["one"]}],"routing":{"script":"return 1"}}`,
		"dup type plus routing script":                `{"outbounds":[` + socks("one", "") + `,{"tag":"A","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"fallback","type":"select","options":["one"],"selected":"one"}],"routing":{"script":"return 1"}}`,
		"bare outbound with forged cap":               `{"protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":1080}]},"policyGroupImportVersion":1}`,
		"compiled policy":                             `{"outbounds":[` + socks("one", "") + `],"elarniPolicy":{}}`,
		"compiled policy with routing script":         `{"outbounds":[` + socks("one", "") + `],"policyManifest":{},"routing":{"script":"return 1"}}`,
		"auto group with miscased Tag":                `{"outbounds":[` + socks("one", "") + `,{"Tag":"extra","protocol":"blackhole","settings":{}},{"tag":"A","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"url-test","options":["one"]}]}`,
	}
	for name, badMember := range badArrayMembers {
		arrayInput := "[" + validProfile + "," + badMember + "]"
		for _, opts := range []ClientImportOptions{v0, v1} {
			if res, err := ImportClientProfilesWithOptions(arrayInput, opts); err == nil {
				t.Errorf("JSON array with %q (v=%d) partially succeeded: %d profiles, %d skipped", name, opts.PolicyGroupImportVersion, len(res.Profiles), res.SkippedCount)
			}
		}
	}
	// Ordinary broken member without elarniGroups still skips cleanly in an array.
	if res, err := ImportClientProfiles("[" + validProfile + `,{"outbounds":[{"tag":"bad","protocol":"snell","settings":{}}]}]`); err != nil || len(res.Profiles) != 1 || res.SkippedCount != 1 {
		t.Fatalf("ordinary JSON array skip regressed: %+v %v", res, err)
	}

	// Finding 5: reserved tags (elarni-policy-* case-folded and elarni-exact:* case-folded) across
	// EVERY outbound (including unreferenced additional outbounds and empty elarniGroups) and
	// canonical key casing parity with Rust.
	parityRejected := map[string]string{
		"extra outbound elarni-exact:x":                 `{"outbounds":[` + socks("one", "") + `,{"tag":"A","protocol":"blackhole","settings":{}},{"tag":"elarni-exact:x","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"url-test","options":["one"]}]}`,
		"extra outbound ELARNI-EXACT:x":                 `{"outbounds":[` + socks("one", "") + `,{"tag":"A","protocol":"blackhole","settings":{}},{"tag":"ELARNI-EXACT:x","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"url-test","options":["one"]}]}`,
		"extra outbound elarni-policy-x":                `{"outbounds":[` + socks("one", "") + `,{"tag":"A","protocol":"blackhole","settings":{}},{"tag":"elarni-policy-x","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"url-test","options":["one"]}]}`,
		"extra outbound ELARNI-POLICY-x":                `{"outbounds":[` + socks("one", "") + `,{"tag":"A","protocol":"blackhole","settings":{}},{"tag":"ELARNI-POLICY-x","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"url-test","options":["one"]}]}`,
		"extra outbound unicode dotted-I tag":           `{"outbounds":[` + socks("one", "") + `,{"tag":"A","protocol":"blackhole","settings":{}},{"tag":"elarn\u0130-pol\u0130cy-x","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"url-test","options":["one"]}]}`,
		"empty elarniGroups elarni-exact:x":             `{"outbounds":[` + socks("one", "") + `,{"tag":"elarni-exact:x","protocol":"blackhole","settings":{}}],"elarniGroups":[]}`,
		"empty elarniGroups elarni-policy-x":            `{"outbounds":[` + socks("one", "") + `,{"tag":"elarni-policy-x","protocol":"blackhole","settings":{}}],"elarniGroups":[]}`,
		"miscased outbound Tag":                         `{"outbounds":[` + socks("one", "") + `,{"Tag":"extra","protocol":"blackhole","settings":{}},{"tag":"A","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"url-test","options":["one"]}]}`,
		"miscased outbound Protocol":                    `{"outbounds":[` + socks("one", "") + `,{"tag":"A","Protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"url-test","options":["one"]}]}`,
		"miscased Outbounds":                            `{"Outbounds":[` + socks("one", "") + `,{"tag":"A","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"url-test","options":["one"]}]}`,
		"duplicate folded outbound tag/Tag":             `{"outbounds":[` + socks("one", "") + `,{"tag":"extra","Tag":"extra2","protocol":"blackhole","settings":{}},{"tag":"A","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"url-test","options":["one"]}]}`,
		"duplicate folded group type/Type":              `{"outbounds":[` + socks("one", "") + `,{"tag":"A","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"url-test","Type":"select","options":["one"]}]}`,
		"extra outbound unicode dotted-I interval key":  `{"outbounds":[` + socks("one", "") + `,{"tag":"extra","protocol":"blackhole","settings":{},"İnterval":1},{"tag":"A","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"url-test","options":["one"]}]}`,
		"extra outbound unicode dotted-I ip key":        `{"outbounds":[` + socks("one", "") + `,{"tag":"extra","protocol":"blackhole","settings":{},"İp":1},{"tag":"A","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"url-test","options":["one"]}]}`,
		"extra outbound unicode sigma/final-sigma keys": `{"outbounds":[` + socks("one", "") + `,{"tag":"extra","protocol":"blackhole","settings":{},"σ":1,"ς":2},{"tag":"A","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"url-test","options":["one"]}]}`,
	}
	for name, raw := range parityRejected {
		if _, err := ImportClientProfilesWithOptions(raw, v1); err == nil {
			t.Errorf("parity case %q unexpectedly accepted in Go", name)
		}
	}

	// Finding 5: raw JSON elarniGroups errors must not echo untrusted raw group type/field values.
	for name, tc := range map[string]struct {
		raw      string
		sentinel string
	}{
		"unknown raw type": {
			raw:      `{"outbounds":[` + socks("one", "") + `,{"tag":"A","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"secret-raw-type-xyz","options":["one"]}]}`,
			sentinel: "secret-raw-type-xyz",
		},
		"unknown raw field": {
			raw:      `{"outbounds":[` + socks("one", "") + `,{"tag":"A","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"url-test","options":["one"],"secret-raw-field-xyz":1}]}`,
			sentinel: "secret-raw-field-xyz",
		},
		"duplicate unknown raw field": {
			raw:      `{"outbounds":[` + socks("one", "") + `,{"tag":"A","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"A","type":"url-test","options":["one"],"secret-raw-field-xyz":1,"secret-raw-field-xyz":2}]}`,
			sentinel: "secret-raw-field-xyz",
		},
	} {
		for opts, want := range map[ClientImportOptions]error{v0: ErrPolicyGroupImportDisabled, v1: ErrInvalidElarniGroups} {
			_, err := ImportClientProfilesWithOptions(tc.raw, opts)
			if err == nil {
				t.Fatalf("%s (v=%d) unexpectedly succeeded", name, opts.PolicyGroupImportVersion)
			}
			if !errors.Is(err, want) {
				t.Errorf("%s (v=%d) error = %v, want %v", name, opts.PolicyGroupImportVersion, err, want)
			}
			if strings.Contains(err.Error(), tc.sentinel) {
				t.Errorf("%s (v=%d) echoed untrusted value %q in error: %v", name, opts.PolicyGroupImportVersion, tc.sentinel, err)
			}
		}
	}
}
