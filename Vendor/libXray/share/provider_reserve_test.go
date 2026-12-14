package share

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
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

func fetchReserveHeaders(t *testing.T, handler http.HandlerFunc) map[string]string {
	t.Helper()
	server := httptest.NewServer(handler)
	defer server.Close()
	value, err := FetchSubscription(context.Background(), SubscriptionFetchRequest{
		URL: server.URL, ApprovedChain: []string{approvalFingerprint(server.URL, []string{"cleartext_http", "loopback_target"})},
	})
	if err != nil {
		t.Fatal(err)
	}
	return value.(map[string]any)["headers"].(map[string]string)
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
