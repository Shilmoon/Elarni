package conf

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/proxy/http"
	"github.com/xtls/xray-core/proxy/socks"
	"github.com/xtls/xray-core/proxy/vless"
	vlessout "github.com/xtls/xray-core/proxy/vless/outbound"
	vmessout "github.com/xtls/xray-core/proxy/vmess/outbound"
	"google.golang.org/protobuf/proto"
)

const legacyID = "00000000-0000-4000-8000-000000000001"

// legacyServerForms has a nested server of each protocol, its flat twin, and the list the nested one is in.
var legacyServerForms = []struct {
	protocol, name, list, server, flat, missingAddress string
}{
	{
		"vless", "VLESS", "vnext",
		`"port":443,"users":[{"id":"` + legacyID + `","level":3,"email":"a@example.com","flow":"xtls-rprx-vision","encryption":"mlkem768x25519plus.xorpub.0rtt.100-50.` + strings.Repeat("A", 43) + `","testpre":2,"testseed":[900,500,900,256]}]`,
		`"port":443,"id":"` + legacyID + `","level":3,"email":"a@example.com","flow":"xtls-rprx-vision","encryption":"mlkem768x25519plus.xorpub.0rtt.100-50.` + strings.Repeat("A", 43) + `","testpre":2,"testseed":[900,500,900,256]`,
		`VLESS vnext: "address" is not set`,
	},
	{
		"vmess", "VMess", "vnext",
		`"port":443,"users":[{"id":"` + legacyID + `","level":3,"email":"a@example.com","security":"chacha20-poly1305","experiments":"NoTerminationSignal"}]`,
		`"port":443,"id":"` + legacyID + `","level":3,"email":"a@example.com","security":"chacha20-poly1305","experiments":"NoTerminationSignal"`,
		`VMess vnext: "address" is not set`,
	},
	{
		"trojan", "Trojan", "servers",
		`"port":443,"level":3,"email":"a@example.com","password":"p"`,
		`"port":443,"level":3,"email":"a@example.com","password":"p"`,
		`Trojan server address is not set.`,
	},
	{
		"shadowsocks", "Shadowsocks", "servers",
		`"port":443,"level":3,"email":"a@example.com","method":"aes-256-gcm","password":"p"`,
		`"port":443,"level":3,"email":"a@example.com","method":"aes-256-gcm","password":"p"`,
		`Shadowsocks server address is not set.`,
	},
	{
		"socks", "SOCKS", "servers",
		`"port":1080,"users":[{"user":"u","pass":"p","level":3,"email":"a@example.com"}]`,
		`"port":1080,"user":"u","pass":"p","level":3,"email":"a@example.com"`,
		`SOCKS servers: "address" is not set`,
	},
	{
		"http", "HTTP", "servers",
		`"port":8080,"users":[{"user":"u","pass":"p","level":3,"email":"a@example.com"}]`,
		`"port":8080,"user":"u","pass":"p","level":3,"email":"a@example.com"`,
		`HTTP servers: "address" is not set`,
	},
}

func buildOutboundSettings(protocol, settings string) (proto.Message, error) {
	config, err := outboundConfigLoader.LoadWithID([]byte(settings), protocol)
	if err != nil {
		return nil, err
	}
	return config.(Buildable).Build()
}

func TestLegacyServerBuildsAsItsFlatTwin(t *testing.T) {
	for _, form := range legacyServerForms {
		t.Run(form.protocol, func(t *testing.T) {
			extra := ""
			if form.protocol == "http" {
				extra = `,"headers":{"X-A":"b"}`
			}
			nested := `"` + form.list + `":[{"address":"192.0.2.1",` + form.server + `}]` + extra
			flat := `"address":"192.0.2.1",` + form.flat + extra
			want, err := buildOutboundSettings(form.protocol, `{`+flat+`}`)
			if err != nil {
				t.Fatal(err)
			}
			for name, settings := range map[string]string{
				"nested":                    `{` + nested + `}`,
				"nested, flat address null": `{"address":null,"port":0,` + nested + `}`,
				"flat, list null":           `{` + flat + `,"` + form.list + `":null}`,
				"both, the flat one wins":   `{` + flat + `,"` + form.list + `":[{"address":"192.0.2.2","port":1},{}]}`,
			} {
				got, err := buildOutboundSettings(form.protocol, settings)
				if err != nil {
					t.Errorf("%s: %v", name, err)
				} else if !proto.Equal(got, want) {
					t.Errorf("%s:\n%v, want\n%v", name, got, want)
				}
			}
		})
	}
}

// A nested user is an account also without a name: some proxies ask for a password only.
func TestALegacyUserWithoutANameIsAnAccount(t *testing.T) {
	socksUser := func(password string) *protocol.User {
		return &protocol.User{Level: 3, Account: serial.ToTypedMessage(&socks.Account{Password: password})}
	}
	httpUser := func(password string) *protocol.User {
		return &protocol.User{Level: 3, Account: serial.ToTypedMessage(&http.Account{Password: password})}
	}
	for name, tc := range map[string]struct {
		users       string
		socks, http *protocol.User
	}{
		"a password alone":    {`,"users":[{"user":"","pass":"token","level":3}]`, socksUser("token"), httpUser("token")},
		"nothing in the user": {`,"users":[{"level":3}]`, socksUser(""), httpUser("")},
		"an empty list":       {`,"users":[]`, nil, nil},
		"no list":             {``, nil, nil},
	} {
		settings := `{"servers":[{"address":"192.0.2.1","port":1` + tc.users + `}]}`
		if got, err := buildOutboundSettings("socks", settings); err != nil {
			t.Errorf("SOCKS, %s: %v", name, err)
		} else if user := got.(*socks.ClientConfig).Server.User; !proto.Equal(user, tc.socks) {
			t.Errorf("SOCKS, %s: the user is %v; want %v", name, user, tc.socks)
		}
		if got, err := buildOutboundSettings("http", settings); err != nil {
			t.Errorf("HTTP, %s: %v", name, err)
		} else if user := got.(*http.ClientConfig).Server.User; !proto.Equal(user, tc.http) {
			t.Errorf("HTTP, %s: the user is %v; want %v", name, user, tc.http)
		}
	}
}

// Of a flat form without an address nothing is used: it may be what a client left beside the nested one.
func TestLegacyServerReplacesAllFlatFields(t *testing.T) {
	want, err := buildOutboundSettings("socks", `{"address":"192.0.2.1","port":1080}`)
	if err != nil {
		t.Fatal(err)
	}
	got, err := buildOutboundSettings("socks", `{"port":1,"user":"other","pass":"other","level":7,"servers":[{"address":"192.0.2.1","port":1080}]}`)
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}

func TestLegacyServerErrors(t *testing.T) {
	for _, form := range legacyServerForms {
		one := form.name + ` settings: "` + form.list + `" should have one and only one member`
		server := `{"address":"192.0.2.1",` + form.server + `}`
		tests := map[string]string{
			`{"` + form.list + `":[` + server + `,` + server + `]}`: one,
			`{"` + form.list + `":[]}`:                              one,
			`{"` + form.list + `":null}`:                            one,
			`{"` + form.list + `":[{` + form.server + `}]}`:         form.missingAddress,
			`{` + form.flat + `}`:                                   `is not set`,
			`{"address":null,` + form.flat + `}`:                    `is not set`,
		}
		if strings.Contains(form.server, `"users"`) {
			users := `"users" should have one and only one member`
			if form.list == "servers" {
				users = `"users" should have one member at most`
			}
			tests[`{"`+form.list+`":[{"address":"192.0.2.1","port":1,"users":[{},{}]}]}`] = form.name + ` ` + form.list + `: ` + users
		}
		if form.list == "vnext" {
			tests[`{"vnext":[{"address":"192.0.2.1","port":1}]}`] = form.name + ` vnext: "users" should have one and only one member`
		}
		switch form.protocol {
		case "vless":
			tests[`{"vnext":[{"address":"192.0.2.1","port":1,"users":[{"id":"`+legacyID+`","encryption":"none","reverse":{"tag":"r"}}]}]}`] = `please use simplified outbound's config style to use "reverse"`
		case "trojan":
			tests[`{"servers":[{"address":"192.0.2.1","port":1,"password":"p","flow":"xtls-rprx-direct"}]}`] = `Flow for Trojan`
		}
		for settings, want := range tests {
			if _, err := buildOutboundSettings(form.protocol, settings); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s %s: error %v, want %s", form.protocol, settings, err, want)
			}
		}
	}
}

func buildOutbound(t *testing.T, raw string) (proto.Message, error) {
	t.Helper()
	var detour OutboundDetourConfig
	if err := json.Unmarshal([]byte(raw), &detour); err != nil {
		t.Fatal(err)
	}
	handler, err := detour.Build()
	if err != nil {
		return nil, err
	}
	settings, err := handler.ProxySettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	return settings, nil
}

func TestLegacyMux(t *testing.T) {
	multiplex := func(concurrency, xudp int32, udp443 string) *vless.Multiplex {
		return &vless.Multiplex{MaxInnerConns: concurrency, XudpMaxInnerConns: xudp, XudpProxyUDP443: udp443, MaxReuseTimes: 1024, XudpMaxReuseTimes: 1024}
	}
	for _, protocol := range []string{"vless", "vmess"} {
		for _, test := range []struct {
			mux  string
			want *vless.Multiplex
		}{
			{`{"enabled":true}`, multiplex(8, 0, "reject")},
			{`{"enabled":true,"concurrency":0,"xudpConcurrency":0}`, multiplex(8, 0, "reject")},
			{`{"enabled":true,"concurrency":16,"xudpConcurrency":32}`, multiplex(16, 32, "reject")},
			{`{"enabled":true,"concurrency":-1,"xudpConcurrency":16}`, multiplex(0, 16, "reject")},
			{`{"enabled":true,"concurrency":4,"xudpConcurrency":-5}`, multiplex(4, -1, "reject")},
			{`{"enabled":true,"concurrency":-1}`, multiplex(0, -1, "reject")},
			{`{"enabled":true,"concurrency":-1,"xudpConcurrency":-1}`, multiplex(0, -1, "reject")},
			{`{"enabled":true,"xudpProxyUDP443":"reject"}`, multiplex(8, 0, "reject")},
			{`{"enabled":true,"xudpProxyUDP443":"allow"}`, multiplex(8, 0, "allow")},
			{`{"enabled":true,"xudpProxyUDP443":"skip"}`, multiplex(8, 0, "skip")},
			{`{"enabled":false,"concurrency":16}`, nil},
			{`null`, nil},
		} {
			for form, settings := range map[string]string{
				"flat":   `{"address":"127.0.0.1","port":443,"id":"` + legacyID + `","encryption":"none"}`,
				"nested": `{"vnext":[{"address":"127.0.0.1","port":443,"users":[{"id":"` + legacyID + `","encryption":"none"}]}]}`,
			} {
				built, err := buildOutbound(t, `{"protocol":"`+protocol+`","settings":`+settings+`,"mux":`+test.mux+`}`)
				if err != nil {
					t.Errorf("%s, %s, mux %s: %v", protocol, form, test.mux, err)
					continue
				}
				if got := multiplexOf(built); !proto.Equal(got, test.want) {
					t.Errorf("%s, %s, mux %s: %v, want %v", protocol, form, test.mux, got, test.want)
				}
			}
		}
		settings := `"address":"127.0.0.1","port":443,"id":"` + legacyID + `","encryption":"none"`
		_, err := buildOutbound(t, `{"protocol":"`+protocol+`","settings":{`+settings+`},"mux":{"enabled":true,"xudpProxyUDP443":"other"}}`)
		if err == nil || !strings.Contains(err.Error(), `unknown "xudpProxyUDP443": other`) {
			t.Errorf("%s, unknown xudpProxyUDP443: error %v", protocol, err)
		}
		for native, want := range map[string]*vless.Multiplex{
			`{"concurrency":3}`:                                       multiplex(3, 0, "reject"),
			`{"concurrency":3,"xudpConcurrency":-1}`:                  multiplex(3, -1, "reject"),
			`{"maxInnerConns":3}`:                                     multiplex(3, 0, "reject"),
			`{"maxInnerConns":3,"concurrency":4,"xudpConcurrency":5}`: multiplex(3, 5, "reject"),
		} {
			built, err := buildOutbound(t, `{"protocol":"`+protocol+`","settings":{`+settings+`,"multiplex":`+native+`},"mux":{"enabled":true,"concurrency":16}}`)
			if err != nil {
				t.Errorf(`%s: "settings.multiplex" %s: %v`, protocol, native, err)
			} else if got := multiplexOf(built); !proto.Equal(got, want) {
				t.Errorf(`%s: "settings.multiplex" %s beside "mux" built as %v`, protocol, native, got)
			}
		}
	}
}

func multiplexOf(settings proto.Message) *vless.Multiplex {
	switch config := settings.(type) {
	case *vlessout.Config:
		return config.Multiplex
	case *vmessout.Config:
		return config.Multiplex
	}
	return nil
}

func TestLegacyMuxIsIgnoredWithoutMultiplex(t *testing.T) {
	const trojan = `"protocol":"trojan","settings":{"address":"127.0.0.1","port":443,"password":"p"}`
	want, err := buildOutbound(t, `{`+trojan+`}`)
	if err != nil {
		t.Fatal(err)
	}
	got, err := buildOutbound(t, `{`+trojan+`,"mux":{"enabled":true,"concurrency":8}}`)
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}

func TestLegacyServerWithoutEncryptionIsRefused(t *testing.T) {
	for _, protocol := range []string{
		`"protocol":"vless","settings":{"vnext":[{"address":"ADDRESS","port":443,"users":[{"id":"` + legacyID + `","encryption":"none"}]}]}`,
		`"protocol":"trojan","settings":{"servers":[{"address":"ADDRESS","port":443,"password":"p"}]}`,
	} {
		if _, err := buildOutbound(t, `{`+strings.Replace(protocol, "ADDRESS", "192.0.2.1", 1)+`}`); !errors.Is(err, ErrUnencryptedOutbound) {
			t.Errorf("%s to a public address: error %v, want %v", protocol, err, ErrUnencryptedOutbound)
		}
		if _, err := buildOutbound(t, `{`+strings.Replace(protocol, "ADDRESS", "127.0.0.1", 1)+`}`); err != nil {
			t.Errorf("%s to loopback: %v", protocol, err)
		}
	}
}
