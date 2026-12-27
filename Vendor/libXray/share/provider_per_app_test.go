package share

import (
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func TestProviderPerApp(t *testing.T) {
	offer := func(mode string, replace bool, processes ...string) *ProviderPerApp {
		return &ProviderPerApp{Mode: mode, Processes: processes, Replace: replace}
	}
	many := make([]string, maxPerAppRules+1)
	for index := range many {
		many[index] = "com.example.app" + strconv.Itoa(index)
	}
	type values = map[string]string
	for name, item := range map[string]struct {
		goos          string
		headers, body values
		want          *ProviderPerApp
	}{
		"android bypass": {"android", values{"per-app-proxy-mode": "bypass", "per-app-proxy-list": "com.a.one, com.b.two,com.a.one"}, nil,
			offer("bypass", false, "com.a.one", "com.b.two")},
		"android on":  {"android", values{"per-app-proxy-mode": " ON ", "per-app-proxy-list": "com.a.one"}, nil, offer("proxyOnly", false, "com.a.one")},
		"android set": {"android", values{"per-app-proxy-mode": "on", "per-app-proxy-list-set": "com.a.one", "per-app-proxy-list": "com.b.two"}, nil, offer("proxyOnly", true, "com.a.one", "com.b.two")},
		// "Every app except these uses the VPN" is a bypass of these, and the other way round.
		"android invert on":     {"android", values{"per-app-proxy-mode": "on", "per-app-proxy-list-invert": "com.a.one"}, nil, offer("bypass", true, "com.a.one")},
		"android invert bypass": {"android", values{"per-app-proxy-mode": "bypass", "per-app-proxy-list-invert": "com.a.one"}, nil, offer("proxyOnly", true, "com.a.one")},
		"a list beats invert":   {"android", values{"per-app-proxy-mode": "on", "per-app-proxy-list": "com.a.one", "per-app-proxy-list-invert": "com.b.two"}, nil, offer("proxyOnly", false, "com.a.one")},
		"body":                  {"android", nil, values{"per-app-proxy-mode": "on", "per-app-proxy-list": "com.a.one"}, offer("proxyOnly", false, "com.a.one")},
		"a header beats the body": {"android", values{"per-app-proxy-mode": "bypass"},
			values{"per-app-proxy-mode": "on", "per-app-proxy-list": "com.a.one"}, offer("bypass", false, "com.a.one")},
		"an empty header beats the body": {"android", values{"per-app-proxy-mode": ""},
			values{"per-app-proxy-mode": "on", "per-app-proxy-list": "com.a.one"}, nil},
		"unknown owner's aliases": {"windows", values{"per-app-proxy-mode-windows": "bypass", "per-app-proxy-list-windows-add": "-1.exe,-1.EXE,a.exe"}, nil, offer("bypass", false, "a.exe")},
		"a macOS bundle on Linux": {"linux", values{"per-app-proxy-mode-linux": "bypass", "per-app-proxy-list-linux-add": "Example.app,-1.exe,curl"}, nil, offer("bypass", false, "curl")},
		"no package":              {"android", values{"per-app-proxy-mode": "on", "per-app-proxy-list": "chrome,com.a.one,-1"}, nil, offer("proxyOnly", false, "com.a.one")},
		"windows":                 {"windows", values{"per-app-proxy-mode-windows": "bypass", "per-app-proxy-list-windows-add": "explorer.exe,discord.exe"}, nil, offer("bypass", false, "explorer.exe", "discord.exe")},
		"macos":                   {"darwin", values{"per-app-proxy-mode-macos": "on", "per-app-proxy-list-macos-set": "Google Chrome,finder"}, nil, offer("proxyOnly", true, "Google Chrome", "finder")},
		"linux":                   {"linux", values{"per-app-proxy-mode-linux": "on", "per-app-proxy-list-linux-add": "firefox"}, nil, offer("proxyOnly", false, "firefox")},
		"names, no rules":         {"linux", values{"per-app-proxy-mode-linux": "on", "per-app-proxy-list-linux-add": "-1,self/,/usr/bin/x,children:sh,a\u202eb,exact:x,curl"}, nil, offer("proxyOnly", false, "curl")},
		"another desktop's": {"linux", values{"per-app-proxy-mode-windows": "on", "per-app-proxy-list-windows-add": "a.exe",
			"per-app-proxy-mode": "on", "per-app-proxy-list": "com.a.one"}, nil, nil},
		"off":           {"android", values{"per-app-proxy-mode": "off", "per-app-proxy-list": "com.a.one"}, nil, nil},
		"no mode":       {"android", values{"per-app-proxy-list": "com.a.one"}, nil, nil},
		"no list":       {"android", values{"per-app-proxy-mode": "on"}, nil, nil},
		"too many apps": {"android", values{"per-app-proxy-mode": "on", "per-app-proxy-list": strings.Join(many, ",")}, nil, nil},
		"ios":           {"ios", values{"per-app-proxy-mode": "on", "per-app-proxy-list": "com.a.one"}, nil, nil},
	} {
		if got := readPerApp(item.headers, item.body, item.goos); !reflect.DeepEqual(got, item.want) {
			t.Errorf("%s: want %+v, got %+v", name, item.want, got)
		}
	}
}

// A fetched feed's repeated header fields and a body's "#" lines reach the reply.
func TestProviderPerAppReachesTheReply(t *testing.T) {
	keys := perAppKeysFor(runtime.GOOS)
	if keys == nil {
		t.Skip("no per-app routing here")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(keys.mode, "bypass")
		w.Header().Add(keys.add, "com.a.one")
		w.Header().Add(keys.add, "com.b.two")
		_, _ = w.Write([]byte("#" + keys.mode + ": on\n" + providerFixtureLink))
	}))
	defer server.Close()
	target := server.URL + "/sub"
	request := SubscriptionFetchRequest{URL: target, ApprovedChain: loopbackApprovals(target)}
	value, err := fetchFeedUsing(request, net.DefaultResolver.LookupNetIP, func() *http.Transport { return &http.Transport{} })
	if err != nil {
		t.Fatal(err)
	}
	fetched, ok := value.(map[string]any)["headers"].(map[string]string)
	if !ok {
		t.Fatalf("no feed: %v", value)
	}
	want := &ProviderPerApp{Mode: "bypass", Processes: []string{"com.a.one", "com.b.two"}}
	if got := ReadProviderReply(fetched, nil).PerApp; !reflect.DeepEqual(got, want) {
		t.Errorf("headers: want %+v, got %+v", want, got)
	}
	// A header too long to keep still keeps the body's list out.
	long := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(keys.mode, "on")
		w.Header().Set(keys.add, strings.Repeat("com.example.long,", 1024))
		_, _ = w.Write([]byte(providerFixtureLink))
	}))
	defer long.Close()
	target = long.URL + "/sub"
	value, err = fetchFeedUsing(SubscriptionFetchRequest{URL: target, ApprovedChain: loopbackApprovals(target)}, net.DefaultResolver.LookupNetIP, func() *http.Transport { return &http.Transport{} })
	if err != nil {
		t.Fatal(err)
	}
	tooLong := value.(map[string]any)["headers"].(map[string]string)
	imported, err := ImportFeedProfiles("#"+keys.add+": com.a.one\n"+providerFixtureLink, "https://provider.example/sub")
	if err != nil {
		t.Fatal(err)
	}
	if got := ReadProviderReply(tooLong, imported).PerApp; got != nil {
		t.Errorf("a header too long gave way to the body: %+v", got)
	}
	imported, err = ImportFeedProfiles("#"+strings.ToUpper(keys.mode)+": on\r\n#"+keys.add+": com.a.one\n"+providerFixtureLink, "https://provider.example/sub")
	if err != nil {
		t.Fatal(err)
	}
	want = &ProviderPerApp{Mode: "proxyOnly", Processes: []string{"com.a.one"}}
	if got := ReadProviderReply(map[string]string{}, imported).PerApp; !reflect.DeepEqual(got, want) {
		t.Errorf("body: want %+v, got %+v", want, got)
	}
}
