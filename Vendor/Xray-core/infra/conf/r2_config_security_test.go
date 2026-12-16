package conf

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/infra/conf/cfgcommon/duration"
	"github.com/xtls/xray-core/transport/internet/finalmask/xdns"
)

func TestR2XDriveDisabledAtConfigBoundary(t *testing.T) {
	cases := []string{
		`{"network":"xdrive"}`,
		`{"method":"xdrive"}`,
		`{"network":"raw","xdriveSettings":{"service":"local","remoteFolder":"/tmp/x"}}`,
	}
	for _, raw := range cases {
		var sc StreamConfig
		if err := json.Unmarshal([]byte(raw), &sc); err != nil {
			t.Fatalf("unmarshal %s: %v", raw, err)
		}
		if _, err := sc.Build(); err == nil {
			t.Fatalf("expected xdrive config %s to fail Build()", raw)
		}
	}
	if _, err := (&XDriveConfig{Service: "local"}).Build(); err == nil {
		t.Fatal("expected XDriveConfig.Build() to fail")
	}
}

func TestR2ObservatoryAndBurstValidation(t *testing.T) {
	// ASTRA-R2-1: invalid probeURL and probeInterval < 10s.
	for _, bad := range []ObservatoryConfig{
		{ProbeURL: "://bad-url"},
		{ProbeURL: "ftp://example.com/probe"},
		{ProbeURL: "https://example.com/\x7f"},
		{ProbeInterval: duration.Duration(time.Millisecond)},
		{ProbeInterval: duration.Duration(-time.Second)},
	} {
		if _, err := bad.Build(); err == nil {
			t.Fatalf("expected ObservatoryConfig %+v to fail Build()", bad)
		}
	}
	if _, err := (&ObservatoryConfig{
		SubjectSelector: []string{"proxy"},
		ProbeURL:        "https://example.com/generate_204",
		ProbeInterval:   duration.Duration(10 * time.Second),
	}).Build(); err != nil {
		t.Fatalf("valid ObservatoryConfig failed: %v", err)
	}

	// ASTRA-R2-2: sampling bounds, duration overflow, invalid method/URL.
	for _, bad := range []HealthCheckSettings{
		{SamplingCount: -1},
		{SamplingCount: 257},
		{HttpMethod: "POST"},
		{HttpMethod: "DELETE"},
		{Destination: "://bad"},
		{Destination: "file:///etc/passwd"},
		{Connectivity: "ftp://example.com"},
		{Interval: duration.Duration(time.Second)},
		{Interval: duration.Duration(math.MaxInt64 / 2), SamplingCount: 10},
		{Timeout: duration.Duration(-time.Second)},
		{Timeout: duration.Duration(10 * time.Minute)},
	} {
		if _, err := bad.Build(); err == nil {
			t.Fatalf("expected HealthCheckSettings %+v to fail Build()", bad)
		}
	}
	if _, err := (HealthCheckSettings{
		Destination:   "https://example.com/generate_204",
		Interval:      duration.Duration(30 * time.Second),
		SamplingCount: 10,
		Timeout:       duration.Duration(5 * time.Second),
		HttpMethod:    "HEAD",
	}).Build(); err != nil {
		t.Fatalf("valid HealthCheckSettings failed: %v", err)
	}
}

func TestR2UppercaseProtocolGuards(t *testing.T) {
	// Uppercase TUIC must not skip strict UnmarshalJSON or validateTUICTransport.
	var dupTUIC OutboundDetourConfig
	if err := json.Unmarshal([]byte(`{"protocol":"TUIC","tag":"t","tag":"t2"}`), &dupTUIC); err == nil {
		t.Fatal("expected duplicate field on uppercase TUIC to fail UnmarshalJSON")
	}
	var badTUIC OutboundDetourConfig
	if err := json.Unmarshal([]byte(`{
		"protocol":"TUIC",
		"tag":"t",
		"settings":{"address":"example.com","port":443,"uuid":"00000000-0000-4000-8000-000000000001","password":"pw"},
		"streamSettings":{"security":"tls","tlsSettings":{"fingerprint":"chrome"}}
	}`), &badTUIC); err != nil {
		t.Fatalf("unexpected unmarshal err: %v", err)
	}
	if _, err := badTUIC.Build(); err == nil {
		t.Fatal("expected uppercase TUIC with forbidden fingerprint to fail Build()")
	}

	// Uppercase TUIC chain validation must still reject HTTP upstream.
	cfg := Config{
		OutboundConfigs: []OutboundDetourConfig{
			{
				Tag:      "t",
				Protocol: "TUIC",
				StreamSetting: &StreamConfig{
					SocketSettings: &SocketConfig{DialerProxy: "up"},
				},
			},
			{Tag: "up", Protocol: "HTTP"},
		},
	}
	if err := cfg.ValidateTUICChains(); err == nil {
		t.Fatal("expected uppercase TUIC chaining through uppercase HTTP to fail ValidateTUICChains")
	}

	// Uppercase SHADOWQUIC must not skip validateShadowQUICOutbound.
	var badSQ OutboundDetourConfig
	if err := json.Unmarshal([]byte(`{
		"protocol":"SHADOWQUIC",
		"tag":"sq",
		"settings":{"address":"example.com","port":443,"username":"u","password":"p","serverName":"example.com"},
		"streamSettings":{"security":"tls"}
	}`), &badSQ); err != nil {
		t.Fatalf("unexpected unmarshal err: %v", err)
	}
	if _, err := badSQ.Build(); err == nil {
		t.Fatal("expected uppercase SHADOWQUIC with streamSettings to fail Build()")
	}

	// Uppercase HTTP over TLS must still get the http/1.1 ALPN fixup.
	var upperHTTP OutboundDetourConfig
	if err := json.Unmarshal([]byte(`{
		"protocol":"HTTP",
		"tag":"h",
		"settings":{"address":"example.com","port":443},
		"streamSettings":{"security":"tls"}
	}`), &upperHTTP); err != nil {
		t.Fatalf("unexpected unmarshal err: %v", err)
	}
	if _, err := upperHTTP.Build(); err != nil {
		t.Fatalf("valid uppercase HTTP Build failed: %v", err)
	}
	if upperHTTP.StreamSetting.TLSSettings == nil || upperHTTP.StreamSetting.TLSSettings.ALPN == nil || len(*upperHTTP.StreamSetting.TLSSettings.ALPN) != 1 || (*upperHTTP.StreamSetting.TLSSettings.ALPN)[0] != "http/1.1" {
		t.Fatalf("uppercase HTTP did not receive http/1.1 ALPN fixup: %+v", upperHTTP.StreamSetting.TLSSettings)
	}
}

func TestR2SendThroughCIDRValidation(t *testing.T) {
	for _, bad := range []string{"invalid/cidr", "192.0.2.1/99", "192.0.2.1/-1", "/24"} {
		st := bad
		ob := OutboundDetourConfig{
			Protocol:    "freedom",
			SendThrough: &st,
		}
		if _, err := ob.Build(); err == nil {
			t.Fatalf("expected invalid sendThrough CIDR %q to fail Build()", bad)
		}
	}
	good := "192.0.2.1/24"
	ob := OutboundDetourConfig{Protocol: "freedom", SendThrough: &good}
	if _, err := ob.Build(); err != nil {
		t.Fatalf("valid sendThrough CIDR failed: %v", err)
	}
}

func TestR2RealitySpiderXAndSpiderYBounds(t *testing.T) {
	base := func(spx string) REALITYConfig {
		return REALITYConfig{
			Fingerprint: "chrome",
			ServerName:  "example.com",
			PublicKey:   "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
			ShortId:     "0123abcd",
			SpiderX:     spx,
		}
	}
	for _, bad := range []string{
		"/%zz",
		"/?p=999999",
		"/?p=-5",
		"/?p=10-5",
		"/?c=100",
		"/?t=100",
		"/?i=999999",
		"/?r=999999",
		"/?p=1-2-3",
		"/?c=notanumber",
	} {
		cfg := base(bad)
		if _, err := cfg.Build(); err == nil {
			t.Fatalf("expected REALITY spiderX %q to fail Build()", bad)
		}
	}
	good := base("/path?p=10-100&c=2&t=4&i=50-200&r=100")
	if _, err := good.Build(); err != nil {
		t.Fatalf("valid REALITY spiderX failed: %v", err)
	}
}

func TestR2VLessTestseedAndTestpreBounds(t *testing.T) {
	const id = "00000000-0000-4000-8000-000000000001"
	cases := []struct {
		name string
		raw  string
		ok   bool
	}{
		{"testseed zero rand1", `{"address":"127.0.0.1","port":443,"id":"` + id + `","encryption":"none","testseed":[900,0,900,256]}`, false},
		{"testseed zero rand3", `{"address":"127.0.0.1","port":443,"id":"` + id + `","encryption":"none","testseed":[900,100,900,0]}`, false},
		{"testseed negative padding", `{"address":"127.0.0.1","port":443,"id":"` + id + `","encryption":"none","testseed":[900,1,1,1]}`, false},
		{"testseed short", `{"address":"127.0.0.1","port":443,"id":"` + id + `","encryption":"none","testseed":[900,100]}`, false},
		{"testpre exceeds 16 flat", `{"address":"127.0.0.1","port":443,"id":"` + id + `","encryption":"none","testpre":17}`, false},
		{"testpre exceeds 16 vnext", `{"vnext":[{"address":"127.0.0.1","port":443,"users":[{"id":"` + id + `","encryption":"none","testpre":100}]}]}`, false},
		{"testseed and testpre valid", `{"address":"127.0.0.1","port":443,"id":"` + id + `","encryption":"none","testpre":16,"testseed":[900,500,900,256]}`, true},
	}
	for _, tc := range cases {
		var cfg VLessOutboundConfig
		if err := json.Unmarshal([]byte(tc.raw), &cfg); err != nil {
			t.Fatalf("%s unmarshal: %v", tc.name, err)
		}
		_, err := cfg.Build()
		if tc.ok && err != nil {
			t.Fatalf("%s unexpectedly failed: %v", tc.name, err)
		}
		if !tc.ok && err == nil {
			t.Fatalf("%s unexpectedly succeeded", tc.name)
		}
	}
}

func TestR2FinalMaskXDNSAndRangesAndDebugEnv(t *testing.T) {
	// XDNS brutal congestion & excessive workers must fail.
	xdnsBrutal := XDNS{
		Resolvers: []XDNSResolver{{
			Addrs:      []string{"https://1.1.1.1/dns-query"},
			Worker:     4,
			QuicConfig: &QuicParamsConfig{Congestion: "brutal"},
		}},
	}
	if _, err := xdnsBrutal.Build(); err == nil {
		t.Fatal("expected XDNS with brutal congestion to fail Build()")
	}
	xdnsWorkers := XDNS{
		Resolvers: []XDNSResolver{{
			Addrs:  []string{"1.1.1.1:53"},
			Worker: 1000,
		}},
	}
	if _, err := xdnsWorkers.Build(); err == nil {
		t.Fatal("expected XDNS with 1000 workers to fail Build()")
	}

	// Hysteria QuicParams brutal congestion remains valid, and debug: true must NOT call os.Setenv.
	t.Setenv("HYSTERIA_BBR_DEBUG", "")
	t.Setenv("HYSTERIA_BRUTAL_DEBUG", "")
	if _, err := (&QuicParamsConfig{Congestion: "brutal", Debug: true}).Build(); err != nil {
		t.Fatalf("QuicParamsConfig brutal failed: %v", err)
	}
	if os.Getenv("HYSTERIA_BBR_DEBUG") != "" || os.Getenv("HYSTERIA_BRUTAL_DEBUG") != "" {
		t.Fatal("QuicParamsConfig.Build mutated process environment variables")
	}

	// Negative/excessive Int32Range in FragmentMask, NoiseMask, FreedomConfig.
	if _, err := (&FragmentMask{Length: Int32Range{From: -5, To: -1}}).Build(); err == nil {
		t.Fatal("expected negative FragmentMask length to fail")
	}
	if _, err := (&NoiseMask{Noise: []NoiseItem{{Rand: Int32Range{From: 1, To: 2000000}}}}).Build(); err == nil {
		t.Fatal("expected huge NoiseMask rand to fail")
	}
	if _, err := (&NoiseMask{Noise: []NoiseItem{{Rand: Int32Range{From: -10, To: -1}}}}).Build(); err == nil {
		t.Fatal("expected negative NoiseMask rand to fail")
	}
	if _, err := (&FreedomConfig{Fragment: &Fragment{Length: &Int32Range{From: -5, To: 10}, Interval: &Int32Range{From: 1, To: 5}}}).Build(); err == nil {
		t.Fatal("expected negative Freedom fragment length to fail")
	}
	if _, err := (&FreedomConfig{Noises: []*Noise{{Type: "rand", Packet: "-5-10"}}}).Build(); err == nil {
		t.Fatal("expected negative Freedom noise rand to fail")
	}
	if _, err := (&FreedomConfig{Noises: []*Noise{{Type: "rand", Packet: "1-2147483647"}}}).Build(); err == nil {
		t.Fatal("expected huge Freedom noise rand to fail")
	}
}

func TestR2SendThroughRejectsIPv4MappedIPv6CIDR(t *testing.T) {
	for _, bad := range []string{
		"::ffff:192.0.2.1/120",
		"::ffff:c000:0201/120",
		"192.0.2.1/33",
		"fe80::1%eth0/64",
	} {
		sendThrough := bad
		ob := &OutboundDetourConfig{
			Protocol:    "freedom",
			SendThrough: &sendThrough,
		}
		if _, err := ob.Build(); err == nil {
			t.Fatalf("expected invalid sendThrough CIDR %q to fail Build()", bad)
		}
	}
	for _, ok := range []string{
		"192.0.2.1/24",
		"2001:db8::1/64",
	} {
		sendThrough := ok
		ob := &OutboundDetourConfig{
			Protocol:    "freedom",
			SendThrough: &sendThrough,
		}
		if _, err := ob.Build(); err != nil {
			t.Fatalf("expected valid sendThrough CIDR %q to succeed, got %v", ok, err)
		}
	}
}

// The tunnel suffix tells an observer of the logs which DNS tunnel a client uses.
func TestXDNSBuildLogsNoTunnelSuffix(t *testing.T) {
	var access sync.Mutex
	var logged []string
	log.SetTap(func(m log.Message) {
		access.Lock()
		defer access.Unlock()
		logged = append(logged, m.String())
	}, func() log.Severity { return log.Severity_Debug })
	t.Cleanup(func() { log.SetTap(nil, nil) })
	config := XDNS{Domains: []XDNSDomain{{Names: []string{"suffix-canary.example"}, Types: []int32{16}, Edns0: 1232}},
		Resolvers: []XDNSResolver{{Addrs: []string{"udp://192.0.2.53:53"}}}}
	if _, err := config.Build(); err != nil {
		t.Fatal(err)
	}
	access.Lock()
	defer access.Unlock()
	for _, line := range logged {
		if strings.Contains(line, "suffix-canary") {
			t.Errorf("logged the tunnel suffix: %q", line)
		}
	}
}

func TestXDNSProviderSettings(t *testing.T) {
	for _, test := range []struct {
		rate, size int
		ok         bool
	}{{750, 16384, true}, {22, 1232, true}, {0, 1232, false}, {1001, 1232, false}, {100, 16385, false}, {100, 66048, false}} {
		raw := fmt.Sprintf(`{"domains":[{"names":["test.example"],"types":[16],"edns0":%d}],"queriesPerSecond":%d,"resolvers":[{"addrs":["udp://192.0.2.53:53","udp://192.0.2.54:53"]}]}`, test.size, test.rate)
		var cfg XDNS
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			t.Fatal(err)
		}
		built, err := cfg.Build()
		if (err == nil) != test.ok {
			t.Errorf("%+v: %v", test, err)
			continue
		}
		if err != nil {
			continue
		}
		// The engine receives a serialized typed message, not the JSON reader.
		decoded, err := serial.ToTypedMessage(built).GetInstance()
		if err != nil {
			t.Fatal(err)
		}
		got := decoded.(*xdns.Config)
		if int(got.QueriesPerSecond) != test.rate || len(got.Resolvers) != 2 || len(got.Domains) != 1 || int(got.Domains[0].Edns0) != test.size {
			t.Errorf("lost settings for %+v: %v", test, got)
		}
	}
}
