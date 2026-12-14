package share

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// reserveLink is a VLESS server named name at host.
func reserveLink(name, host string) string {
	return "vless://11111111-1111-4111-8111-111111111111@" + host + ":443?encryption=none&security=tls&sni=" + host + "&type=tcp#" + name
}

// encodeReserve is the provider's encoder: unpadded base64url of the policy's JSON.
func encodeReserve(t testing.TB, policy any) string {
	data, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(data)
}

var reserveFeed = strings.Join([]string{
	reserveLink("Auto", "auto.example"), reserveLink("NL", "nl.example"), reserveLink("FI", "fi.example"),
	reserveLink("Mobile%20A", "ma.example"), reserveLink("Mobile%20B", "mb.example"),
}, "\n")

func reserveOf(t *testing.T, feed string, headers map[string]string) *ProviderReserve {
	t.Helper()
	imported, err := ImportFeedProfiles(feed, "https://provider.example/sub")
	if err != nil {
		t.Fatal(err)
	}
	return ReadProviderReply(headers, imported).Reserve
}

func TestProviderReserveResolvesNamesToProfiles(t *testing.T) {
	value := encodeReserve(t, map[string]any{"v": 1, "primary": []string{"Auto", "NL", "FI"}, "reserve": []string{"Mobile A", "Mobile B"}})
	got := reserveOf(t, reserveFeed, map[string]string{"elarni-reserve": value})
	if want := (&ProviderReserve{Primary: []int{0, 1, 2}, Reserve: []int{3, 4}}); !reflect.DeepEqual(got, want) {
		t.Fatalf("reserve = %+v, want %+v", got, want)
	}
	// The order is the policy's, not the feed's.
	value = encodeReserve(t, map[string]any{"v": 1, "primary": []string{"FI", "Auto"}, "reserve": []string{"Mobile B"}})
	got = reserveOf(t, reserveFeed, map[string]string{"elarni-reserve": value})
	if want := (&ProviderReserve{Primary: []int{2, 0}, Reserve: []int{4}}); !reflect.DeepEqual(got, want) {
		t.Fatalf("reserve = %+v, want %+v", got, want)
	}
}

func TestProviderReserveRejectsInvalidPolicies(t *testing.T) {
	valid := map[string]any{"v": 1, "primary": []string{"Auto"}, "reserve": []string{"Mobile A"}}
	with := func(key string, value any) map[string]any {
		policy := map[string]any{}
		for k, v := range valid {
			policy[k] = v
		}
		if value == nil {
			delete(policy, key)
		} else {
			policy[key] = value
		}
		return policy
	}
	cases := map[string]string{
		"padded":             base64.URLEncoding.EncodeToString([]byte(`{"v":1,"primary":["Auto"],"reserve":["Mobile A"]}`)),
		"not base64":         "{not base64}",
		"unknown version":    encodeReserve(t, with("v", 2)),
		"no version":         encodeReserve(t, with("v", nil)),
		"unknown field":      encodeReserve(t, with("probe", "https://x.example/")),
		"no reserve":         encodeReserve(t, with("reserve", []string{})),
		"three reserves":     encodeReserve(t, with("reserve", []string{"Mobile A", "Mobile B", "NL"})),
		"four primaries":     encodeReserve(t, with("primary", []string{"Auto", "NL", "FI", "Mobile B"})),
		"no primary":         encodeReserve(t, with("primary", []string{})),
		"overlap":            encodeReserve(t, with("reserve", []string{"Auto"})),
		"repeated name":      encodeReserve(t, with("primary", []string{"Auto", "Auto"})),
		"empty name":         encodeReserve(t, with("primary", []string{""})),
		"control in name":    encodeReserve(t, with("primary", []string{"Au\u0007to"})),
		"long name":          encodeReserve(t, with("primary", []string{strings.Repeat("я", 65)})),
		"missing server":     encodeReserve(t, with("primary", []string{"Germany"})),
		"case differs":       encodeReserve(t, with("primary", []string{"auto"})),
		"string version":     encodeReserve(t, with("v", "1")),
		"wrong key case":     base64.RawURLEncoding.EncodeToString([]byte(`{"v":1,"Primary":["Auto"],"reserve":["Mobile A"]}`)),
		"overwritten key":    base64.RawURLEncoding.EncodeToString([]byte(`{"v":1,"primary":["NL"],"PRIMARY":["Auto"],"reserve":["Mobile A"]}`)),
		"extra delimiter":    base64.RawURLEncoding.EncodeToString([]byte(`{"v":1,"primary":["Auto"],"reserve":["Mobile A"]}}`)),
		"duplicate key":      base64.RawURLEncoding.EncodeToString([]byte(`{"v":1,"primary":["NL"],"primary":["Auto"],"reserve":["Mobile A"]}`)),
		"trailing data":      base64.RawURLEncoding.EncodeToString([]byte(`{"v":1,"primary":["Auto"],"reserve":["Mobile A"]} {}`)),
		"oversized":          base64.RawURLEncoding.EncodeToString([]byte(`{"v":1,"primary":["Auto"],"reserve":["Mobile A"],"x":"` + strings.Repeat("a", 4096) + `"}`)),
		"not an object":      encodeReserve(t, []string{"Auto"}),
		"names not a string": encodeReserve(t, with("primary", []int{1})),
	}
	// Go's decoder skips CR and LF anywhere in the text; the canonical form has none.
	canonical := encodeReserve(t, valid)
	for name, inserted := range map[string]string{"interior CR": "\r", "interior LF": "\n", "interior CRLF": "\r\n", "space": " "} {
		cases[name] = canonical[:8] + inserted + canonical[8:]
	}
	for name, value := range cases {
		t.Run(name, func(t *testing.T) {
			if got := reserveOf(t, reserveFeed, map[string]string{"elarni-reserve": value}); got != nil {
				t.Fatalf("reserve = %+v, want none", got)
			}
		})
	}
	if got := reserveOf(t, reserveFeed, map[string]string{"elarni-reserve": encodeReserve(t, valid)}); got == nil {
		t.Fatal("the valid policy was refused")
	}
}

func TestProviderReserveNeedsExplicitUniqueSupportedNames(t *testing.T) {
	policy := encodeReserve(t, map[string]any{"v": 1, "primary": []string{"Auto"}, "reserve": []string{"Mobile A"}})
	cases := map[string]string{
		// Two servers carry the name: which one the provider means is unknown.
		"ambiguous": reserveFeed + "\n" + reserveLink("Auto", "auto2.example"),
		// The name the app made for an unnamed server is no provider's name.
		"generated": strings.Replace(reserveFeed, "#Auto", "", 1),
		// A Telegram proxy cannot carry traffic for the tunnel.
		"unsupported": strings.Replace(reserveFeed, reserveLink("Mobile%20A", "ma.example"),
			"tg://proxy?server=tg.example&port=443&secret=ee00112233445566778899aabbccddeeff7777772e6578616d706c652e636f6d#Mobile%20A", 1),
		// A reserve that is the same server as a primary is no other path.
		"same endpoint": strings.Replace(reserveFeed, reserveLink("Mobile%20A", "ma.example"), reserveLink("Mobile%20A", "auto.example"), 1),
	}
	for name, feed := range cases {
		t.Run(name, func(t *testing.T) {
			if got := reserveOf(t, feed, map[string]string{"elarni-reserve": policy}); got != nil {
				t.Fatalf("reserve = %+v, want none", got)
			}
		})
	}
	// A generated name for an unnamed server does not hide the provider's explicit one.
	value := encodeReserve(t, map[string]any{"v": 1, "primary": []string{"VLESS · tcp · tls"}, "reserve": []string{"Mobile A"}})
	if got := reserveOf(t, strings.Replace(reserveFeed, "#Auto", "", 1), map[string]string{"elarni-reserve": value}); got != nil {
		t.Fatalf("a generated name matched: %+v", got)
	}
	// A pasted feed, which has no headers, carries no policy.
	imported, err := ImportFeedProfiles(reserveFeed, "")
	if err != nil {
		t.Fatal(err)
	}
	if reply := ReadProviderReply(nil, imported); reply.Reserve != nil {
		t.Fatalf("reserve without headers = %+v", reply.Reserve)
	}
}

// reserveFetch fetches url as FetchSubscription does, with download (FetchResource's own
// handling) trusting the loopback HTTPS servers' certificates; approved names its hops.
func reserveFetch(t *testing.T, url string, approved []string, servers ...*httptest.Server) map[string]string {
	t.Helper()
	roots := x509.NewCertPool()
	for _, server := range servers {
		roots.AddCert(server.Certificate())
	}
	download := func(ctx context.Context, request SubscriptionFetchRequest, limit int64, timeout time.Duration, binaryBody bool) (any, error) {
		return fetchResourceUsing(ctx, request, net.DefaultResolver.LookupNetIP,
			func() *http.Transport { return &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}} }, limit, timeout, binaryBody, "")
	}
	value, err := fetchSubscription(context.Background(), SubscriptionFetchRequest{URL: url, ApprovedChain: approved}, download)
	if err != nil {
		t.Fatal(err)
	}
	headers, ok := value.(map[string]any)["headers"].(map[string]string)
	if !ok {
		t.Fatalf("fetch = %+v", value)
	}
	return headers
}

func fetchReserveHeaders(t *testing.T, handler http.HandlerFunc) map[string]string {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	return reserveFetch(t, server.URL, []string{approvalFingerprint(server.URL, []string{"loopback_target"})}, server)
}

func TestSubscriptionFetchReadsReservePolicyOnce(t *testing.T) {
	policy := encodeReserve(t, map[string]any{"v": 1, "primary": []string{"Auto"}, "reserve": []string{"Mobile A"}})
	other := encodeReserve(t, map[string]any{"v": 1, "primary": []string{"NL"}, "reserve": []string{"Mobile B"}})
	body := func(lines ...string) string { return strings.Join(append(lines, reserveFeed), "\n") }
	encodedBody := func(lines ...string) string { return base64.StdEncoding.EncodeToString([]byte(body(lines...))) }
	cases := []struct {
		name    string
		headers []string
		body    string
		want    string
	}{
		{name: "header", headers: []string{policy}, body: reserveFeed, want: policy},
		{name: "plain body", body: body("#elarni-reserve: " + policy), want: policy},
		{name: "base64 body", body: encodedBody("#elarni-reserve: " + policy), want: policy},
		// The header wins over the body, even when it is not valid.
		{name: "header wins", headers: []string{policy}, body: body("#elarni-reserve: " + other), want: policy},
		{name: "invalid header wins", headers: []string{"!"}, body: body("#elarni-reserve: " + other), want: "!"},
		// A repeated field, or two lines, is no policy at all.
		{name: "repeated header", headers: []string{policy, policy}, body: body("#elarni-reserve: " + policy)},
		{name: "repeated line", body: body("#elarni-reserve: "+policy, "#elarni-reserve: "+policy)},
		{name: "indented line", body: body("  #elarni-reserve: " + policy)},
		{name: "oversized header", headers: []string{strings.Repeat("a", 4097)}},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			headers := fetchReserveHeaders(t, func(w http.ResponseWriter, _ *http.Request) {
				for _, value := range item.headers {
					w.Header().Add("Elarni-Reserve", value)
				}
				_, _ = io.WriteString(w, item.body)
			})
			if got := headers["elarni-reserve"]; got != item.want {
				t.Fatalf("elarni-reserve = %q, want %q", got, item.want)
			}
		})
	}
}

// The provider guide's example (docs/PROVIDERS.md): the feed a loopback server sends, read as every app reads it.
func TestProviderReserveGuideRoundTrip(t *testing.T) {
	policy := encodeReserve(t, map[string]any{"v": 1, "primary": []string{"Auto", "NL", "FI"}, "reserve": []string{"Mobile A", "Mobile B"}})
	if policy != "eyJwcmltYXJ5IjpbIkF1dG8iLCJOTCIsIkZJIl0sInJlc2VydmUiOlsiTW9iaWxlIEEiLCJNb2JpbGUgQiJdLCJ2IjoxfQ" {
		t.Fatalf("the guide's example encodes as %s", policy)
	}
	headers := fetchReserveHeaders(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "#elarni-reserve: "+policy+"\n"+reserveFeed)
	})
	if got := reserveOf(t, reserveFeed, headers); !reflect.DeepEqual(got, &ProviderReserve{Primary: []int{0, 1, 2}, Reserve: []int{3, 4}}) {
		t.Fatalf("reserve = %+v", got)
	}
}

// A reserve is another path only when its servers' addresses are known and none is a primary's,
// however the feed spells it; a participant whose addresses cannot be read refuses the policy.
func TestProviderReserveComparesEndpointsOfEveryKnownShape(t *testing.T) {
	const key = "xZirRKTxA325fjhUvhxuztg6m%2F7tMLYe80RV0DcxqsU%3D"
	const peer = "publickey=TgNJhyP2BguxwtnHSwW0jLnqtqMMXQFgDPolsdOAjv8%3D&address=10.0.0.2/32&mtu=1380"
	wireGuard := func(name, endpoint string) string {
		return "wireguard://" + key + "@" + endpoint + "?" + peer + "#" + name
	}
	policy := encodeReserve(t, map[string]any{"v": 1, "primary": []string{"Auto", "NL"}, "reserve": []string{"Mobile A"}})
	feed := func(auto, nl, mobile string) string { return strings.Join([]string{auto, nl, mobile}, "\n") }
	for name, item := range map[string]struct {
		feed string
		want bool
	}{
		// WireGuard's interface addresses are a list beside its peers' endpoints.
		"wireguard apart": {feed(wireGuard("Auto", "auto.example:51820"), reserveLink("NL", "nl.example"), wireGuard("Mobile%20A", "ma.example:51820")), true},
		"wireguard same":  {feed(wireGuard("Auto", "auto.example:51820"), reserveLink("NL", "nl.example"), wireGuard("Mobile%20A", "AUTO.example.:51820")), false},
		"wireguard and vless on one address": {feed(reserveLink("Auto", "[2001:db8::1]"), reserveLink("NL", "nl.example"),
			wireGuard("Mobile%20A", "[2001:db8::1]:443")), false},
		"ipv6 spellings": {feed(reserveLink("Auto", "[2001:db8::1]"), reserveLink("NL", "nl.example"), reserveLink("Mobile%20A", "[2001:DB8:0:0::0001]")), false},
		"mapped ipv4":    {feed(reserveLink("Auto", "192.0.2.1"), reserveLink("NL", "nl.example"), reserveLink("Mobile%20A", "[::ffff:192.0.2.1]")), false},
		"other ipv6":     {feed(reserveLink("Auto", "[2001:db8::1]"), reserveLink("NL", "nl.example"), reserveLink("Mobile%20A", "[2001:db8::2]")), true},
	} {
		t.Run(name, func(t *testing.T) {
			// ImportClientProfiles: a feed reads servers on documentation addresses as notices.
			imported, err := ImportClientProfiles(item.feed)
			if err != nil || len(imported.Profiles) != 3 {
				t.Fatalf("imported %+v, %v", imported, err)
			}
			if got := ReadProviderReply(map[string]string{"elarni-reserve": policy}, imported).Reserve; (got != nil) != item.want {
				t.Fatalf("reserve = %+v, want one: %v", got, item.want)
			}
		})
	}

	for name, item := range map[string]struct {
		config string
		want   []string
	}{
		"flat":                     {`{"outbounds":[{"protocol":"vless","settings":{"address":"A.example.","port":443,"vnext":null}}]}`, []string{"a.example:443"}},
		"vnext":                    {`{"outbounds":[{"protocol":"vmess","settings":{"vnext":[{"address":"v.example","port":"0443"}]}},{"protocol":"freedom"}]}`, []string{"v.example:443"}},
		"servers":                  {`{"outbounds":[{"protocol":"trojan","settings":{"servers":[{"address":"2001:db8::1","port":443},{"address":"t.example","port":8443}]}}]}`, []string{"[2001:db8::1]:443", "t.example:8443"}},
		"amneziawg":                {`{"outbounds":[{"protocol":"amneziawg","settings":{"address":["10.0.0.2/32","fd00::2/128"],"peers":[{"endpoint":"[2001:DB8::1]:51820"}]}}]}`, []string{"[2001:db8::1]:51820"}},
		"redirect":                 {`{"outbounds":[{"protocol":"freedom","settings":{"redirect":"r.example:53"}},{"protocol":"vless","settings":{"address":"a.example","port":443}}]}`, []string{"r.example:53", "a.example:443"}},
		"download":                 {`{"outbounds":[{"protocol":"vless","settings":{"address":"a.example","port":443},"streamSettings":{"network":"xhttp","xhttpSettings":{"extra":{"downloadSettings":{"address":"d.example","port":443}}}}}]}`, []string{"a.example:443", "d.example:443"}},
		"no server":                {`{"outbounds":[{"protocol":"freedom"},{"protocol":"blackhole"}]}`, nil},
		"no port":                  {`{"outbounds":[{"protocol":"vless","settings":{"address":"a.example"}}]}`, nil},
		"no peer":                  {`{"outbounds":[{"protocol":"wireguard","settings":{"address":["10.0.0.2/32"],"peers":[]}}]}`, nil},
		"bad peer":                 {`{"outbounds":[{"protocol":"wireguard","settings":{"peers":[{"endpoint":"w.example"}]}}]}`, nil},
		"bad server":               {`{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"","port":443}]}}]}`, nil},
		"download without address": {`{"outbounds":[{"protocol":"vless","settings":{"address":"a.example","port":443},"streamSettings":{"network":"xhttp","xhttpSettings":{"downloadSettings":{"port":443}}}}]}`, nil},
	} {
		t.Run(name, func(t *testing.T) {
			got, ok := profileEndpoints(json.RawMessage(item.config))
			if ok != (item.want != nil) || item.want != nil && !reflect.DeepEqual(got, item.want) {
				t.Fatalf("endpoints = %v, %v; want %v", got, ok, item.want)
			}
		})
	}
}

// Only the final answer of a subscription's feed over HTTPS carries a policy: not a cleartext
// answer, not a redirect's own headers, not a download of anything else.
func TestReservePolicyComesOnlyFromAFinalHTTPSFeed(t *testing.T) {
	policy := encodeReserve(t, map[string]any{"v": 1, "primary": []string{"Auto"}, "reserve": []string{"Mobile A"}})
	other := encodeReserve(t, map[string]any{"v": 1, "primary": []string{"NL"}, "reserve": []string{"Mobile B"}})
	answer := func(value string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Profile-Title", "Provider")
			if value != "" {
				w.Header().Set("Elarni-Reserve", value)
			}
			_, _ = io.WriteString(w, "#elarni-reserve: "+policy+"\n"+reserveFeed)
		}
	}
	loopback := []string{"loopback_target"}
	cleartext := []string{"cleartext_http", "loopback_target"}

	// Cleartext: the header and the feed line are both ignored; other metadata stays.
	plain := httptest.NewServer(answer(policy))
	defer plain.Close()
	value, err := FetchSubscription(context.Background(), SubscriptionFetchRequest{URL: plain.URL,
		ApprovedChain: []string{approvalFingerprint(plain.URL, cleartext)}})
	if err != nil {
		t.Fatal(err)
	}
	if headers := value.(map[string]any)["headers"].(map[string]string); headers["elarni-reserve"] != "" || headers["profile-title"] != "Provider" {
		t.Fatalf("cleartext headers = %v", headers)
	}
	if filled, _ := value.(map[string]any)["bodyMetadata"].([]string); slices.Contains(filled, "elarni-reserve") {
		t.Fatalf("cleartext body metadata = %v", filled)
	}

	// HTTPS that moves to cleartext: the final answer decides.
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Elarni-Reserve", other)
		http.Redirect(w, r, plain.URL+"/feed", http.StatusFound)
	}))
	defer secure.Close()
	headers := reserveFetch(t, secure.URL, []string{approvalFingerprint(secure.URL, loopback), approvalFingerprint(plain.URL+"/feed", cleartext)}, secure)
	if headers["elarni-reserve"] != "" {
		t.Fatalf("a redirect to cleartext kept %q", headers["elarni-reserve"])
	}

	// Cleartext that moves to HTTPS: the policy is the final answer's, not the redirect's.
	final := httptest.NewTLSServer(answer(""))
	defer final.Close()
	hop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Elarni-Reserve", other)
		http.Redirect(w, r, final.URL+"/feed", http.StatusFound)
	}))
	defer hop.Close()
	headers = reserveFetch(t, hop.URL, []string{approvalFingerprint(hop.URL, cleartext), approvalFingerprint(final.URL+"/feed", loopback)}, final)
	if headers["elarni-reserve"] != policy {
		t.Fatalf("elarni-reserve = %q, want the final feed's line %q", headers["elarni-reserve"], policy)
	}

	// Any other download over HTTPS, text or binary, carries none.
	resource := httptest.NewTLSServer(answer(policy))
	defer resource.Close()
	roots := x509.NewCertPool()
	roots.AddCert(resource.Certificate())
	for _, binaryBody := range []bool{false, true} {
		value, err := fetchResourceUsing(context.Background(), SubscriptionFetchRequest{URL: resource.URL,
			ApprovedChain: []string{approvalFingerprint(resource.URL, loopback)}}, net.DefaultResolver.LookupNetIP,
			func() *http.Transport { return &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}} }, 1<<20, 10*time.Second, binaryBody, "")
		if err != nil {
			t.Fatal(err)
		}
		if headers := value.(map[string]any)["headers"].(map[string]string); headers["elarni-reserve"] != "" {
			t.Fatalf("a resource download (binary %v) gave %q", binaryBody, headers["elarni-reserve"])
		}
	}
	// The same server as a subscription's feed gives it.
	if headers := reserveFetch(t, resource.URL, []string{approvalFingerprint(resource.URL, loopback)}, resource); headers["elarni-reserve"] != policy {
		t.Fatalf("the feed gave %q", headers["elarni-reserve"])
	}
}

func TestProviderReserveRejectsConflictingServerShapes(t *testing.T) {
	policy := encodeReserve(t, map[string]any{"v": 1, "primary": []string{"A"}, "reserve": []string{"R"}})
	for _, protocol := range []string{"trojan", "shadowsocks", "socks", "http"} {
		t.Run(protocol, func(t *testing.T) {
			server := `{"address":"127.0.0.1","port":443,"password":"p","method":"aes-128-gcm"}`
			feed := `[{"remarks":"A","outbounds":[{"protocol":"` + protocol + `","settings":{"servers":[` + server + `]}}]},` +
				`{"remarks":"R","outbounds":[{"protocol":"` + protocol + `","settings":{"servers":[` + server + `],"vnext":[{"address":"127.0.0.2","port":443}]}}]}]`
			imported, err := ImportClientProfiles(feed)
			if err != nil || len(imported.Profiles) != 2 {
				t.Fatalf("import: %v, %v", imported, err)
			}
			if ReadProviderReply(map[string]string{"elarni-reserve": policy}, imported).Reserve != nil {
				t.Fatal("two representations enabled reserve")
			}
		})
	}
}
