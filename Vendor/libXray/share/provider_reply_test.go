package share

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

const providerFixtureLink = "vless://11111111-1111-4111-8111-111111111111@a1.example:443?encryption=none&security=tls&sni=a1.example&type=tcp#US"

type providerCase struct {
	Name      string                     `json:"name"`
	Headers   map[string]string          `json:"headers"`
	BodyLines []string                   `json:"bodyLines"`
	Expect    map[string]json.RawMessage `json:"expect"`
}

func loadProviderCases(t testing.TB) []providerCase {
	data, err := os.ReadFile("testdata/provider_reply_cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Cases []providerCase `json:"cases"`
	}
	if err := json.Unmarshal(data, &fixture); err != nil || len(fixture.Cases) == 0 {
		t.Fatal("provider reply fixture:", err)
	}
	return fixture.Cases
}

// The shared cases (stage 0 of the subscription move) pin what every app reads from a provider.
func TestProviderReplyCases(t *testing.T) {
	for _, item := range loadProviderCases(t) {
		t.Run(item.Name, func(t *testing.T) {
			body := strings.Join(append([]string{providerFixtureLink}, item.BodyLines...), "\n")
			imported, err := ImportFeedProfiles(body, "https://provider.example/sub")
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := json.Marshal(ReadProviderReply(item.Headers, imported))
			if err != nil {
				t.Fatal(err)
			}
			var reply map[string]json.RawMessage
			if err := json.Unmarshal(encoded, &reply); err != nil {
				t.Fatal(err)
			}
			for key, want := range item.Expect {
				got, present := reply[key]
				if string(want) == "null" {
					if present {
						t.Errorf("%s: want absent, got %s", key, got)
					}
					continue
				}
				var wantValue, gotValue any
				_ = json.Unmarshal(want, &wantValue)
				_ = json.Unmarshal(got, &gotValue)
				if !present || !reflect.DeepEqual(wantValue, gotValue) {
					t.Errorf("%s: want %s, got %s", key, want, got)
				}
			}
		})
	}
}

func TestServerNamesAreCleanedOnceForEveryApp(t *testing.T) {
	long := strings.Repeat("n", 257)
	feed := strings.Join([]string{
		strings.Replace(providerFixtureLink, "#US", "#%E2%80%AE%20US%07%20", 1),
		strings.Replace(providerFixtureLink, "#US", "#line%0Atwo", 1),
		// A name is one line of words: a TAB inside it is a space (Apple refused such a stored name).
		strings.Replace(providerFixtureLink, "#US", "#North%09South", 1),
		strings.Replace(providerFixtureLink, "#US", "#"+long, 1),
		strings.Replace(providerFixtureLink, "#US", "", 1),
	}, "\n")
	imported, err := ImportFeedProfiles(feed, "https://provider.example/sub")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, profile := range imported.Profiles {
		names = append(names, profile.Name)
	}
	if want := []string{"US", "line two", "North South", "VLESS · tcp · tls", "VLESS · tcp · tls"}; !reflect.DeepEqual(names, want) {
		t.Fatalf("names %q, want %q", names, want)
	}
	// An unnamed profile is named the same wherever the provider lists it, not "Profile 2".
	trojan := `{"outbounds":[{"protocol":"trojan","settings":{"servers":[{"address":"d1.example","port":443,"password":"p"}]},"streamSettings":{"network":"ws","security":"tls","tlsSettings":{"serverName":"d1.example"}}}]}`
	imported, err = ImportFeedProfiles("["+trojan+","+strings.Replace(trojan, "d1.example", "d2.example", 3)+"]", "https://provider.example/sub")
	if err != nil || len(imported.Profiles) != 2 || imported.Profiles[0].Name != "Trojan · ws · tls" || imported.Profiles[1].Name != "Trojan · ws · tls" {
		t.Fatalf("unnamed profiles %+v %v", imported, err)
	}
	// An Xray JSON outbound without streamSettings defaults to Xray's raw/TCP transport, not the protocol name.
	noStream := `{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":443,"users":[{"id":"00000000-0000-4000-8000-000000000001","encryption":"none"}]}]}}]}`
	imported, err = ImportFeedProfiles(noStream, "")
	if err != nil || len(imported.Profiles) != 1 || imported.Profiles[0].Name != "VLESS · tcp · none" {
		t.Fatalf("default transport name %+v %v", imported, err)
	}
}

func accountPageServer(t *testing.T, page func(base string) map[string]any) (*httptest.Server, *[]string) {
	t.Helper()
	var requests []string
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.URL.RequestURI())
		switch r.URL.Path {
		case "/sub/abc":
			w.Header().Set("ETag", `"page"`)
			_ = json.NewEncoder(w).Encode(page(server.URL))
		case "/json/abc":
			w.Header().Set("Profile-Title", "Followed")
			_, _ = w.Write([]byte(providerFixtureLink))
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(server.Close)
	return server, &requests
}

func directFetch(request SubscriptionFetchRequest) (any, error) {
	return fetchFeedUsing(request, net.DefaultResolver.LookupNetIP, func() *http.Transport { return &http.Transport{} })
}

// D-4: a subscription link that answers with 3x-ui's account page leads to the feed it names.
func TestAnAccountPageLeadsToItsFeedOnce(t *testing.T) {
	server, requests := accountPageServer(t, func(base string) map[string]any {
		return map[string]any{"sId": "abc", "enabled": true, "subUrl": base + "/sub/abc", "subJsonUrl": base + "/json/abc", "subClashUrl": base + "/clash/abc#x", "hide_url": true}
	})
	page, feed := server.URL+"/sub/abc", server.URL+"/json/abc"
	result, err := followAccountPage(SubscriptionFetchRequest{URL: page, ApprovedChain: loopbackApprovals(page, feed), FallbackURL: "https://backup.example/feed"}, directFetch)
	if err != nil {
		t.Fatal(err)
	}
	reply := result.(map[string]any)
	headers := reply["headers"].(map[string]string)
	if reply["body"] != providerFixtureLink || reply["url"] != feed || headers["profile-title"] != "Followed" || headers["hide-url"] != "true" {
		t.Fatalf("followed reply %v", reply)
	}
	if links := reply["formatLinks"].(map[string]string); !reflect.DeepEqual(links, map[string]string{"raw": page, "json": feed}) {
		t.Fatalf("format links %v: a feed link with a fragment must be left out", links)
	}
	if _, kept := reply["etag"]; kept || len(reply["approvedChain"].([]string)) != 2 {
		t.Fatalf("validators or approvals of the followed reply: %v", reply)
	}
	if !reflect.DeepEqual(*requests, []string{"/sub/abc", "/json/abc"}) {
		t.Fatalf("requests %v", *requests)
	}

	// Approving the page does not approve the feed it names.
	result, err = followAccountPage(SubscriptionFetchRequest{URL: page, ApprovedChain: loopbackApprovals(page)}, directFetch)
	warning, _ := result.(map[string]any)["warning"].(map[string]any)
	if err != nil || warning == nil || len(warning["chain"].([]string)) != 2 {
		t.Fatalf("the followed link skipped approval: %v %v", result, err)
	}
}

// A followed page's link on an origin that neither answers as the subscription nor served the feed
// is not kept: a 3x-ui behind a reverse proxy names its own listener's port.
func TestAFollowedPageKeepsOnlyLinksOnKnownOrigins(t *testing.T) {
	server, _ := accountPageServer(t, func(base string) map[string]any {
		return map[string]any{"sId": "abc", "enabled": true, "subUrl": base + "/sub/abc", "subJsonUrl": base + "/json/abc", "subClashUrl": "https://provider.example:12096/clash/abc"}
	})
	page, feed := server.URL+"/sub/abc", server.URL+"/json/abc"
	result, err := followAccountPage(SubscriptionFetchRequest{URL: page, ApprovedChain: loopbackApprovals(page, feed)}, directFetch)
	if err != nil {
		t.Fatal(err)
	}
	if links := result.(map[string]any)["formatLinks"].(map[string]string); !reflect.DeepEqual(links, map[string]string{"raw": page, "json": feed}) {
		t.Fatalf("format links %v", links)
	}
}

// Only a caller that asks is taken past the page: Apple still reads it itself.
func TestFetchSubscriptionFollowsAnAccountPageOnlyWhenAsked(t *testing.T) {
	server, _ := accountPageServer(t, func(base string) map[string]any {
		return map[string]any{"sId": "abc", "enabled": true, "subJsonUrl": base + "/json/abc"}
	})
	page, feed := server.URL+"/sub/abc", server.URL+"/json/abc"
	for _, follow := range []bool{false, true} {
		result, err := FetchSubscription(context.Background(), SubscriptionFetchRequest{URL: page, ApprovedChain: loopbackApprovals(page, feed), FollowAccountPage: follow})
		if err != nil {
			t.Fatal(err)
		}
		reply := result.(map[string]any)
		if _, page := readAccountPage(reply["body"].(string)); page == follow || (reply["formatLinks"] != nil) != follow {
			t.Fatalf("follow %v: %v", follow, reply)
		}
	}
}

func TestAnAccountPageThatNamesOnlyItselfOrAnotherPageFails(t *testing.T) {
	for name, page := range map[string]func(string) map[string]any{
		"itself": func(base string) map[string]any {
			return map[string]any{"sId": "abc", "enabled": true, "subUrl": base + "/sub/abc"}
		},
		"nothing": func(string) map[string]any { return map[string]any{"sId": "abc", "enabled": false} },
	} {
		server, _ := accountPageServer(t, page)
		link := server.URL + "/sub/abc"
		if _, err := followAccountPage(SubscriptionFetchRequest{URL: link, ApprovedChain: loopbackApprovals(link)}, directFetch); err == nil || err.Error() != "invalid_feed" {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// A page that leads to another page stops there.
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"sId": "abc", "enabled": true, "subJsonUrl": server.URL + "/json/" + r.URL.Path[len(r.URL.Path)-1:] + "x"})
	}))
	defer server.Close()
	first, second := server.URL+"/sub/a", server.URL+"/json/ax"
	if _, err := followAccountPage(SubscriptionFetchRequest{URL: first, ApprovedChain: loopbackApprovals(first, second)}, directFetch); err == nil || err.Error() != "invalid_feed" {
		t.Fatal("a second account page was followed or accepted:", err)
	}
}

// D-4: the details view asks the account page live; only whole non-negative numbers count.
func TestSubscriptionAccountInfoAsksTheInfoFormat(t *testing.T) {
	var query string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.RawQuery
		_, _ = w.Write([]byte(`{"sId":"abc","enabled":true,"isOnline":true,"lastOnline":1767225600123,"hide_url":true,
			"uploadByte":1024,"downloadByte":2048.5,"totalByte":0,"expire":-86400,
			"subUrl":"` + "http://" + r.Host + "/sub/abc" + `","subJsonUrl":"javascript:x",
			"subClashUrl":"https://provider.example:12096/clash/abc"}`))
	}))
	defer server.Close()
	link := server.URL + "/sub/abc?Format=raw&format=json&x=%20y"
	info := server.URL + "/sub/abc?Format=raw&x=%20y&format=info"
	result, err := subscriptionAccountInfo(SubscriptionFetchRequest{URL: link, ApprovedChain: loopbackApprovals(info)}, directFetch)
	if err != nil {
		t.Fatal(err)
	}
	if query != "Format=raw&x=%20y&format=info" {
		t.Fatalf("query %q", query)
	}
	encoded, _ := json.Marshal(result)
	// A link on another origin is left out: 3x-ui behind a reverse proxy names its own listener.
	want := `{"enabled":true,"online":true,"lastOnline":1767225600,"usage":{"upload":1024},"formatLinks":{"raw":"` + server.URL + `/sub/abc"},"hideURL":true}`
	if string(encoded) != want {
		t.Fatalf("account info\n got %s\nwant %s", encoded, want)
	}
	// The subscription's own same-origin approval covers its ?format=info request with the same risks and overrides.
	inherited, err := subscriptionAccountInfo(SubscriptionFetchRequest{URL: link, ApprovedChain: loopbackApprovals(link)}, directFetch)
	if err != nil {
		t.Fatalf("same-origin approval was not inherited: %v", err)
	}
	if encodedInherited, _ := json.Marshal(inherited); string(encodedInherited) != want {
		t.Fatalf("inherited account info\n got %s\nwant %s", encodedInherited, want)
	}
	// Without approval, ?format=info still returns a warning and never reaches the server.
	query = ""
	unapproved, err := subscriptionAccountInfo(SubscriptionFetchRequest{URL: link}, directFetch)
	if err != nil {
		t.Fatalf("unapproved info error: %v", err)
	}
	if reply, ok := unapproved.(map[string]any); !ok || reply["warning"] == nil || query != "" {
		t.Fatalf("unapproved info bypassed review: %#v (query=%q)", unapproved, query)
	}
	// Redirecting ?format=info to an unapproved destination still requires review.
	redirected := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, server.URL+"/other", http.StatusFound)
	}))
	defer redirected.Close()
	redirectLink := redirected.URL + "/sub/abc"
	redirectReply, err := subscriptionAccountInfo(SubscriptionFetchRequest{URL: redirectLink, ApprovedChain: loopbackApprovals(redirectLink)}, directFetch)
	if err != nil {
		t.Fatalf("redirected info error: %v", err)
	}
	if reply, ok := redirectReply.(map[string]any); !ok || reply["warning"] == nil {
		t.Fatalf("unapproved redirect bypassed review: %#v", redirectReply)
	}
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(providerFixtureLink)) })
	if _, err := subscriptionAccountInfo(SubscriptionFetchRequest{URL: link, ApprovedChain: loopbackApprovals(info)}, directFetch); err == nil || err.Error() != "invalid_feed" {
		t.Fatal("a feed was taken for an account page:", err)
	}
}

func FuzzProviderReply(f *testing.F) {
	for _, item := range loadProviderCases(f) {
		for _, value := range item.Headers {
			f.Add(value)
		}
	}
	f.Fuzz(func(t *testing.T, value string) {
		headers := map[string]string{}
		for _, key := range []string{"subscription-userinfo", "profile-title", "profile-update-interval", "announce", "routing", "routing-enable", "hide-settings", "x-hwid-active", "support-url", "profile-web-page-url", "banner-text", "banner-button-text", "banner-button-url", "premium-url", "hide-url"} {
			headers[key] = value
		}
		reply := ReadProviderReply(headers, nil)
		if _, err := json.Marshal(reply); err != nil {
			t.Fatal(err)
		}
		for _, text := range []string{reply.Title, reply.Announcement, reply.BannerText, reply.BannerButtonText} {
			if !utf8.ValidString(text) || text != strings.TrimSpace(text) || strings.IndexFunc(text, func(r rune) bool {
				return r != '\n' && r != '\t' && unicode.IsControl(r) || r >= '‪' && r <= '‮' || r >= '⁦' && r <= '⁩'
			}) >= 0 {
				t.Fatalf("display text %q", text)
			}
		}
		if strings.Contains(reply.Title, "\n") || utf8.RuneCountInString(reply.Title) > 256 || reply.UpdateIntervalHours < 0 || reply.UpdateIntervalHours > 168 {
			t.Fatalf("title %q, hours %d", reply.Title, reply.UpdateIntervalHours)
		}
		for _, link := range []string{reply.Links.Support, reply.Links.Account, reply.Links.Banner} {
			if _, ok := ProviderURL(link, false); link != "" && !ok {
				t.Fatalf("link %q", link)
			}
		}
		for _, number := range []*int64{reply.Usage.Upload, reply.Usage.Download, reply.Usage.Total, reply.Usage.Expire} {
			if number != nil && *number < 0 {
				t.Fatal("negative usage")
			}
		}
		if page, ok := readAccountPage(value); ok {
			for _, link := range page.formatLinks() {
				if _, ok := ProviderURL(link, true); !ok || bytes.ContainsRune([]byte(link), '#') {
					t.Fatalf("feed link %q", link)
				}
			}
		}
	})
}

// fakeLegs answers the page leg with page and the feed leg with feed, recording each request.
func fakeLegs(page, feed map[string]any) (func(SubscriptionFetchRequest) (any, error), *[]SubscriptionFetchRequest) {
	var requests []SubscriptionFetchRequest
	return func(request SubscriptionFetchRequest) (any, error) {
		requests = append(requests, request)
		reply := feed
		if len(requests) == 1 {
			reply = page
		}
		copied := map[string]any{}
		for key, value := range reply {
			copied[key] = value
		}
		if headers, ok := reply["headers"].(map[string]string); ok {
			copied["headers"] = maps.Clone(headers)
		}
		return copied, nil
	}, &requests
}

func pageReply(final string, links map[string]any, headers map[string]string) map[string]any {
	body, _ := json.Marshal(maps.Collect(func(yield func(string, any) bool) {
		yield("sId", "abc")
		yield("enabled", true)
		for key, value := range links {
			if !yield(key, value) {
				return
			}
		}
	}))
	return map[string]any{"body": string(body), "url": final, "headers": headers, "approvedChain": []string{strings.Repeat("a", 64)}, "destinations": []string{"http://page.example"}}
}

// The feed request a page leads to: whose device ID, overrides and options it carries.
func TestTheFeedRequestAfterAnAccountPage(t *testing.T) {
	base := SubscriptionFetchRequest{URL: "https://sub.example/sub/abc", FallbackHosts: []string{"mirror.example"}, FallbackURL: "https://backup.example/f",
		ConnectAddress: "203.0.113.1", HTTPHost: "front.example", FragmentLength: "10-20", FragmentInterval: "1-2", ETag: `"v1"`, LastModified: "Wed, 28 Oct 2026 10:00:00 GMT"}
	feed := map[string]any{"body": providerFixtureLink, "url": "", "headers": map[string]string{"new-url": "https://feed.example/next"}, "etag": `"feed"`, "lastModified": "x"}
	for _, test := range []struct {
		name, final, link       string
		identity                string
		connect, host, fragment bool
	}{
		{"the subscription's own origin", "https://sub.example/sub/abc", "https://SUB.example:443/json/abc", base.URL, true, true, true},
		{"a mirror", "https://mirror.example/sub/abc", "https://mirror.example/json/abc", base.URL, true, true, true},
		{"another host", "https://sub.example/sub/abc", "https://other.example/json/abc", "", false, false, true},
		// Another scheme is another origin, with its own device ID.
		{"cleartext on the same host", "https://sub.example/sub/abc", "http://sub.example/json/abc", "", false, false, false},
	} {
		page := pageReply(test.final, map[string]any{"subJsonUrl": test.link}, map[string]string{"hide-url": "yes", "new-url": "https://sub.example/moved", "fallback-url": "https://backup.example/g"})
		fetch, requests := fakeLegs(page, feed)
		result, err := followAccountPage(base, fetch)
		if err != nil || len(*requests) != 2 {
			t.Fatalf("%s: %v %v", test.name, err, *requests)
		}
		next := (*requests)[1]
		if next.identity != test.identity || (next.ConnectAddress != "") != test.connect || (next.HTTPHost != "") != test.host || (next.FragmentLength != "") != test.fragment {
			t.Errorf("%s: identity %q connect %q host %q fragment %q", test.name, next.identity, next.ConnectAddress, next.HTTPHost, next.FragmentLength)
		}
		if next.ETag != "" || next.LastModified != "" || next.FallbackHosts != nil || next.FallbackURL != "" || !(*requests)[0].reportDestinations || next.reportDestinations ||
			!reflect.DeepEqual(next.destinations, []string{"http://page.example"}) || !reflect.DeepEqual(next.EncounteredChain, []string{strings.Repeat("a", 64)}) {
			t.Errorf("%s: feed request %+v", test.name, next)
		}
		reply := result.(map[string]any)
		headers := reply["headers"].(map[string]string)
		if _, kept := reply["etag"]; kept || reply["lastModified"] != nil || reply["destinations"] != nil ||
			headers["hide-url"] != "yes" || headers["new-url"] != "https://sub.example/moved" || headers["fallback-url"] != "https://backup.example/g" {
			t.Errorf("%s: reply %v", test.name, reply)
		}
	}
	// The same page, written with its default port and an empty path, is not followed back.
	page := pageReply("https://sub.example", map[string]any{"subJsonUrl": "https://sub.example:443/", "subUrl": "https://sub.example/raw"}, map[string]string{})
	fetch, requests := fakeLegs(page, feed)
	if _, err := followAccountPage(SubscriptionFetchRequest{URL: "https://sub.example"}, fetch); err != nil || (*requests)[1].URL != "https://sub.example/raw" {
		t.Fatalf("self reference: %v %v", err, *requests)
	}
	// A page that is not one ("sId": null) is the feed as it came, without the internal fields.
	notPage := map[string]any{"body": `{"sId":null,"enabled":true}`, "url": base.URL, "destinations": []string{"x"}}
	fetch, requests = fakeLegs(notPage, feed)
	result, err := followAccountPage(base, fetch)
	if err != nil || len(*requests) != 1 || result.(map[string]any)["destinations"] != nil {
		t.Fatalf("not a page: %v %v %v", result, err, *requests)
	}
}

// A mirror that serves the page is asked for the feed as the subscription, with the same device ID.
func TestAFollowedMirrorSeesOneDeviceID(t *testing.T) {
	devices := map[string]string{}
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.Host)
		devices[host+r.URL.Path] = r.Header.Get("X-HWID")
		_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
		switch {
		case host == "primary.invalid":
			w.WriteHeader(503)
		case r.URL.Path == "/sub":
			_ = json.NewEncoder(w).Encode(map[string]any{"sId": "abc", "enabled": true, "subJsonUrl": "http://mirror.invalid:" + port + "/json"})
		default:
			_, _ = w.Write([]byte(providerFixtureLink))
		}
	}))
	defer server.Close()
	_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	resolve := func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	fetch := func(request SubscriptionFetchRequest) (any, error) {
		return fetchFeedUsing(request, resolve, func() *http.Transport { return &http.Transport{} })
	}
	request := SubscriptionFetchRequest{URL: "http://primary.invalid:" + port + "/sub", FallbackHosts: []string{"mirror.invalid"}, InstallationID: "installation"}
	var result any
	for range 4 {
		var err error
		result, err = followAccountPage(request, fetch)
		if err != nil {
			t.Fatal(err)
		}
		warning, ok := result.(map[string]any)["warning"].(map[string]any)
		if !ok {
			break
		}
		request.ApprovedChain = warning["chain"].([]string)
	}
	if result.(map[string]any)["body"] != providerFixtureLink {
		t.Fatalf("followed %v", result)
	}
	if devices["mirror.invalid/sub"] == "" || devices["mirror.invalid/json"] != devices["mirror.invalid/sub"] || devices["primary.invalid/sub"] != devices["mirror.invalid/sub"] {
		t.Fatalf("device IDs %v", devices)
	}
}

// Repeated header fields: a counter given twice is unknown, and any field may hide the URL.
func TestRepeatedProviderHeaderFields(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Add("Subscription-Userinfo", "upload=1")
		w.Header().Add("Subscription-Userinfo", "upload=2; download=4")
		w.Header().Add("Hide-Url", "0")
		w.Header().Add("Hide-Url", "yes")
		_, _ = w.Write([]byte(providerFixtureLink))
	}))
	defer server.Close()
	result, err := directFetch(SubscriptionFetchRequest{URL: server.URL, ApprovedChain: loopbackApprovals(server.URL)})
	if err != nil {
		t.Fatal(err)
	}
	headers := result.(map[string]any)["headers"].(map[string]string)
	reply := ReadProviderReply(headers, nil)
	if reply.Usage.Upload != nil || reply.Usage.Download == nil || *reply.Usage.Download != 4 || !reply.HideURL {
		t.Fatalf("headers %v read as %+v", headers, reply.Usage)
	}
}

func TestProviderAndFallbackURLsAreFeedLinks(t *testing.T) {
	for text, want := range map[string]bool{
		"https://example.test/account":      true,
		"https://example.test:/account":     false,
		"https://example.test/?q=%XX":       false,
		"https://example.test/?q=%2":        false,
		"https://example.test/?q=%2F":       true,
		"https://example.test/a#":           false,
		"https://example.test/a b":          false,
		"https://example.test:65536/":       false,
		"https://[2001:db8::1]:8443/feed?x": true,
	} {
		if _, ok := ProviderURL(text, true); ok != want {
			t.Errorf("%q: %v", text, ok)
		}
	}
	for _, fallback := range []string{"https://backup.example/a b", "https://backup.example/a#"} {
		if got := SubscriptionFallbackURL("https://sub.example/feed", nil, map[string]string{"fallback-url": fallback}); got != "" {
			t.Errorf("fallback %q kept as %q", fallback, got)
		}
	}
}
