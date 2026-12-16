package share

import (
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
)

//go:embed testdata/compose_server_cases.json
var composeServerContractFixture []byte

const composeTestID = "00000000-0000-4000-8000-000000000001"

// A typed server is stored as the same server an import of its link stores (parity), whatever its protocol.
func TestComposeServerMatchesTheImportedLink(t *testing.T) {
	for _, test := range []struct {
		name     string
		fields   ServerFields
		imported string
	}{
		{"socks", ServerFields{Protocol: "socks", Name: "Office", Host: "127.0.0.1", Port: 1080, Username: "user", Password: "p@ss:w/rd?#%"},
			"socks://user:p%40ss%3Aw%2Frd%3F%23%25@127.0.0.1:1080#Office"},
		{"socks without credentials", ServerFields{Protocol: "socks", Host: "localhost", Port: 1080},
			"socks://localhost:1080"},
		{"http", ServerFields{Protocol: "http", Name: "Proxy", Host: "127.0.0.1", Port: 8080},
			"http://127.0.0.1:8080#Proxy"},
		{"https", ServerFields{Protocol: "https", Name: "Web", Host: "proxy.example", Port: 8443, Username: "user", Password: "secret"},
			"https://user:secret@proxy.example:8443#Web"},
		{"vless reality vision", ServerFields{Protocol: "vless", Name: "Reality", Host: "127.0.0.1", Port: 443, ID: composeTestID,
			Flow: "xtls-rprx-vision", Security: "reality", SNI: "www.example.com", Fingerprint: "chrome",
			PublicKey: "Z84J2IelR9ch3k8VtlVhhs5ycBUlXA7wHBWcBrjqnAw", ShortID: "ab12"},
			"vless://" + composeTestID + "@127.0.0.1:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.example.com&fp=chrome&pbk=Z84J2IelR9ch3k8VtlVhhs5ycBUlXA7wHBWcBrjqnAw&sid=ab12&type=tcp#Reality"},
		{"vless plain", ServerFields{Protocol: "vless", Host: "127.0.0.1", Port: 8443, ID: composeTestID},
			"vless://" + composeTestID + "@127.0.0.1:8443?encryption=none&type=tcp&security=none"},
		{"vmess ws tls", ServerFields{Protocol: "vmess", Name: "VMess", Host: "vm.example", Port: 443, ID: composeTestID,
			Transport: "ws", Path: "/ws?ed=2048", HostHeader: "cdn.example", Security: "tls", SNI: "cdn.example"},
			"vmess://" + composeTestID + "@vm.example:443?type=ws&path=%2Fws%3Fed%3D2048&host=cdn.example&security=tls&sni=cdn.example#VMess"},
		{"trojan grpc", ServerFields{Protocol: "trojan", Name: "Trojan", Host: "tr.example", Port: 443, Password: "pa:ss word",
			Transport: "grpc", ServiceName: "svc", SNI: "tr.example"},
			"trojan://pa%3Ass%20word@tr.example:443?security=tls&type=grpc&serviceName=svc&sni=tr.example#Trojan"},
		{"shadowsocks on IPv6", ServerFields{Protocol: "shadowsocks", Name: "Привет #1", Host: "[::1]", Port: 8388,
			Method: "2022-blake3-aes-128-gcm", Password: "AAAAAAAAAAAAAAAAAAAAAA=="},
			"ss://2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA%3D%3D@[::1]:8388#%D0%9F%D1%80%D0%B8%D0%B2%D0%B5%D1%82%20%231"},
		{"shadowsocks on unbracketed IPv6", ServerFields{Protocol: "shadowsocks", Host: "::1", Port: 8388,
			Method: "aes-256-gcm", Password: "secret"},
			"ss://YWVzLTI1Ni1nY206c2VjcmV0@[::1]:8388"},
	} {
		t.Run(test.name, func(t *testing.T) {
			fields := test.fields
			composed := ComposeServer(&fields, "")
			if composed.Field != "" || composed.Text == "" {
				t.Fatalf("ComposeServer refused %q", composed.Field)
			}
			typed, err := ImportClientProfiles(composed.Text)
			if err != nil || len(typed.Profiles) != 1 {
				t.Fatalf("import of %s: %v %+v", composed.Text, err, typed)
			}
			want, err := ImportClientProfiles(test.imported)
			if err != nil || len(want.Profiles) != 1 {
				t.Fatalf("import of %s: %v", test.imported, err)
			}
			if typed.Profiles[0].Name != want.Profiles[0].Name || typed.Profiles[0].Format != want.Profiles[0].Format ||
				!sameJSON(t, typed.Profiles[0].Config, want.Profiles[0].Config) {
				t.Fatalf("typed %s\n  %s %s\nimported %s\n  %s %s", composed.Text, typed.Profiles[0].Name, typed.Profiles[0].Config,
					test.imported, want.Profiles[0].Name, want.Profiles[0].Config)
			}
		})
	}
}

func sameJSON(t *testing.T, a, b json.RawMessage) bool {
	t.Helper()
	var left, right any
	if json.Unmarshal(a, &left) != nil || json.Unmarshal(b, &right) != nil {
		t.Fatalf("invalid JSON %s %s", a, b)
	}
	first, _ := json.Marshal(left)
	second, _ := json.Marshal(right)
	return string(first) == string(second)
}

// A field that cannot make the server is named, so the form can show it beside the draft.
func TestComposeServerNamesTheFieldToFix(t *testing.T) {
	vless := func(change func(*ServerFields)) ServerFields {
		fields := ServerFields{Protocol: "vless", Host: "127.0.0.1", Port: 443, ID: composeTestID, Security: "tls"}
		change(&fields)
		return fields
	}
	for want, fields := range map[string]ServerFields{
		"protocol":  {Protocol: "wireguard", Host: "127.0.0.1", Port: 51820},
		"host":      vless(func(f *ServerFields) { f.Host = "" }),
		"port":      vless(func(f *ServerFields) { f.Port = 65536 }),
		"name":      vless(func(f *ServerFields) { f.Name = "line\nbreak" }),
		"id":        vless(func(f *ServerFields) { f.ID = " " }),
		"security":  vless(func(f *ServerFields) { f.Security = "xtls" }),
		"transport": vless(func(f *ServerFields) { f.Transport = "kcp" }),
		"path":      vless(func(f *ServerFields) { f.Transport = "ws"; f.Path = "ws" }),
		"flow":      vless(func(f *ServerFields) { f.Transport = "ws"; f.Flow = "xtls-rprx-vision" }),
		"sni":       vless(func(f *ServerFields) { f.Security = "reality"; f.PublicKey = "key" }),
		"publicKey": vless(func(f *ServerFields) { f.Security = "reality"; f.SNI = "www.example.com" }),
		"shortId": vless(func(f *ServerFields) {
			f.Security = "reality"
			f.SNI = "a.example"
			f.PublicKey = "k"
			f.ShortID = "xyz"
		}),
		"password":   {Protocol: "trojan", Host: "127.0.0.1", Port: 443},
		"method":     {Protocol: "shadowsocks", Host: "127.0.0.1", Port: 8388, Method: "rc4-md5", Password: "secret"},
		"username":   {Protocol: "socks", Host: "127.0.0.1", Port: 1080, Password: "secret"},
		"security ":  {Protocol: "trojan", Host: "127.0.0.1", Port: 443, Password: "secret", Security: "none"},
		"transport ": {Protocol: "socks", Host: "127.0.0.1", Port: 1080, Transport: "ws"},
		"host ":      vless(func(f *ServerFields) { f.Host = "proxy.example/feed?x" }),
		"port ":      vless(func(f *ServerFields) { f.Port = 0 }),
	} {
		got := ComposeServer(&fields, "")
		if got.Field != strings.TrimSpace(want) || got.Text != "" {
			t.Errorf("%+v: got %+v, want field %q", fields, got, strings.TrimSpace(want))
		}
	}
}

// The advanced text adds exactly one server: a subscription URL is not fetched, and a list, a routing link or
// text the importer cannot read adds nothing.
func TestComposeServerTakesOneServerAsAdvancedText(t *testing.T) {
	link := "vless://" + composeTestID + "@127.0.0.1:443?encryption=none&security=tls&type=tcp#One"
	for text, want := range map[string]string{
		"  " + link + "\n": link,
		`{"remarks":"Kept","outbounds":[{"protocol":"vless","settings":{"address":"127.0.0.1","port":443,"id":"` + composeTestID + `","encryption":"none"}}]}`: "json",
		link + "\nsocks://127.0.0.1:1080#Two":            "",
		"https://provider.example/sub":                   "",
		"happ://routing/onadd/" + url.PathEscape("e30="): "",
		"not a server": "",
		`{"outbounds":[{"protocol":"vless","settings":{"vnext":[]}}]}`: "",
		"": "",
	} {
		got := ComposeServer(nil, text)
		switch want {
		case "":
			if got.Field != "config" || got.Text != "" {
				t.Errorf("%q: got %+v, want the config field", text, got)
			}
		case "json":
			// An object goes in a one-element array: what is imported is the server that was checked.
			if got.Field != "" || !strings.HasPrefix(got.Text, "[{") {
				t.Errorf("%q: got %+v", text, got)
			}
		default:
			if got.Field != "" || got.Text != want {
				t.Errorf("%q: got %+v, want %q", text, got, want)
			}
		}
	}
}

// The answer is imported as exactly the one server that was checked: it decodes to nothing else on a second
// reading (a subscription after one more Base64 layer), and an object reaches no decoder that reads an object
// otherwise (a routing profile's name, a stored group's elarniLocalNodes).
func TestComposeServerAnswersWhatAnImportReadsAsTheCheckedServer(t *testing.T) {
	encode := func(text string) string { return base64.StdEncoding.EncodeToString([]byte(text)) }
	for _, text := range []string{
		encode(encode("https://127.0.0.1:8443/#Plan")),
		encode(encode(encode("https://127.0.0.1:8443/#Plan"))),
	} {
		if got := ComposeServer(nil, text); got.Field != "config" || got.Text != "" {
			t.Errorf("%q: got %+v, want the config field", text, got)
		}
	}
	socks := `{"protocol":"socks","settings":{"address":"127.0.0.1","port":1080}}`
	for _, text := range []string{
		`{"Name":"Office","outbounds":[` + socks + `]}`,
		`{"outbounds":[` + socks + `],"elarniLocalNodes":[{"outbounds":[` + socks + `]},{"outbounds":[` + socks + `]}]}`,
	} {
		got := ComposeServer(nil, text)
		var servers []json.RawMessage
		if got.Field != "" || json.Unmarshal([]byte(got.Text), &servers) != nil || len(servers) != 1 {
			t.Fatalf("%q: got %+v, want one server in an array", text, got)
		}
		input, err := NormalizeClientInput(got.Text)
		imported, importErr := ImportClientProfiles(got.Text)
		if err != nil || input.Kind != ClientInputLink || input.Text != got.Text || importErr != nil || len(imported.Profiles) != 1 {
			t.Errorf("%q: %+v reads as %+v (%v), imports %+v (%v)", text, got, input, err, imported, importErr)
		}
	}
}

func TestComposeServerContractFixture(t *testing.T) {
	var fixture struct {
		SchemaVersion      int      `json:"schemaVersion"`
		ShadowsocksMethods []string `json:"shadowsocksMethods"`
		FieldIDs           []string `json:"fieldIds"`
		RejectionFields    []string `json:"rejectionFields"`
		Cases              []struct {
			Name      string          `json:"name"`
			Fields    json.RawMessage `json:"fields"`
			Text      *string         `json:"text"`
			WantText  string          `json:"wantText"`
			WantField string          `json:"wantField"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(composeServerContractFixture, &fixture); err != nil {
		t.Fatal(err)
	}
	if fixture.SchemaVersion != 1 {
		t.Fatalf("schemaVersion = %d, want 1", fixture.SchemaVersion)
	}
	if !slices.Equal(ShadowsocksMethods, fixture.ShadowsocksMethods) {
		t.Fatalf("ShadowsocksMethods = %q, want %q", ShadowsocksMethods, fixture.ShadowsocksMethods)
	}
	typ := reflect.TypeOf(ServerFields{})
	gotFieldIDs := make([]string, typ.NumField())
	for i := range typ.NumField() {
		gotFieldIDs[i], _, _ = strings.Cut(typ.Field(i).Tag.Get("json"), ",")
	}
	if !slices.Equal(gotFieldIDs, fixture.FieldIDs) {
		t.Fatalf("ServerFields json tags = %q, want %q", gotFieldIDs, fixture.FieldIDs)
	}
	seenRejections := map[string]bool{}
	for _, tc := range fixture.Cases {
		if tc.WantField != "" {
			seenRejections[tc.WantField] = true
		}
		t.Run(tc.Name, func(t *testing.T) {
			hasFields := len(tc.Fields) > 0 && string(tc.Fields) != "null"
			if hasFields == (tc.Text != nil) {
				t.Fatalf("case must set exactly one of fields or text")
			}
			var fields *ServerFields
			var text string
			if hasFields {
				var raw map[string]any
				var parsed ServerFields
				if err := json.Unmarshal(tc.Fields, &raw); err != nil {
					t.Fatal(err)
				}
				for key := range raw {
					if !slices.Contains(fixture.FieldIDs, key) {
						t.Errorf("unknown field key %q", key)
					}
				}
				if err := json.Unmarshal(tc.Fields, &parsed); err != nil {
					t.Fatal(err)
				}
				fields = &parsed
			} else {
				text = *tc.Text
			}
			got := ComposeServer(fields, text)
			if tc.WantField == "" {
				if tc.WantText == "" || got.Field != "" || got.Text != tc.WantText {
					t.Fatalf("got %+v, want text %q", got, tc.WantText)
				}
				return
			}
			if !slices.Contains(fixture.RejectionFields, tc.WantField) {
				t.Fatalf("wantField %q missing from rejectionFields", tc.WantField)
			}
			if got.Text != "" || got.Field != tc.WantField {
				t.Fatalf("got %+v, want field %q", got, tc.WantField)
			}
		})
	}
	for _, field := range fixture.RejectionFields {
		if !seenRejections[field] {
			t.Errorf("rejectionFields entry %q has no rejection case", field)
		}
	}
}
