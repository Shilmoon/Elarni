package libXray

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	stderrors "errors"
	"fmt"
	stdlog "log"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/xtls/libxray/nodep"
	"github.com/xtls/libxray/share"
	"github.com/xtls/libxray/xray"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/transport/internet"
	"google.golang.org/protobuf/proto"
)

// A single successful probe cannot catch serial admission or one temporary
// core using another core's DNS settings. Exercise the production Invoke/HTTP
// boundary with all 26 requests held open and conflicting static host maps.
func TestParallelProbesKeepIndependentDNSAndCompleteInOneRound(t *testing.T) {
	const count = 26
	arrived := make(chan struct{}, count)
	release := make(chan struct{})
	servers := make([]*http.Server, 0, 2)
	port := 0
	addresses := []string{"127.0.0.1", "::1"}
	for index, address := range addresses {
		listener, err := net.Listen("tcp", net.JoinHostPort(address, fmt.Sprint(port)))
		if err != nil {
			t.Fatal(err)
		}
		port = listener.Addr().(*net.TCPAddr).Port
		body := fmt.Sprintf("fixture-%d", index)
		server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			arrived <- struct{}{}
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
			time.Sleep(200 * time.Millisecond)
			fmt.Fprint(w, body)
		})}
		servers = append(servers, server)
		go server.Serve(listener)
	}
	defer func() {
		for _, server := range servers {
			_ = server.Close()
		}
	}()
	// Below the ephemeral ranges, as in freePort: a reserved ephemeral port, freed for the probe core to
	// bind, went to another test process's connection first under CI load ("only 25/26 probes", 2026-12-04).
	socksPorts, taken := make([]int, count), map[int]bool{}
	for index := range socksPorts {
		port := freePort(t)
		for taken[port] {
			port = freePort(t)
		}
		socksPorts[index], taken[port] = port, true
	}
	var workers sync.WaitGroup
	workers.Add(count)
	replies := make([]invokeResponse, count)
	started := time.Now()
	for index := range count {
		go func() {
			defer workers.Done()
			socks := socksPorts[index]
			config := fmt.Sprintf(`{"log":{"loglevel":"none"},"dns":{"hosts":{"probe.test":"%s"}},"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"socks"}],"outbounds":[{"protocol":"freedom","settings":{"domainStrategy":"UseIP"}}]}`, addresses[index%2], socks)
			operation := fmt.Sprintf("00000000-0000-4000-8000-%012x", index)
			payload, _ := json.Marshal(map[string]any{"operationId": operation, "configJSON": config, "proxy": fmt.Sprintf("socks5://127.0.0.1:%d", socks),
				"url": fmt.Sprintf("http://probe.test:%d/parallel", port), "method": "GET", "mode": "default", "timeout": 4,
				"expectedStatus": 200, "expectedBody": fmt.Sprintf("fixture-%d", index%2)})
			if err := json.Unmarshal([]byte(invokeProbeOperation(LibXrayMethodPrepareProbe, payload)), &replies[index]); err != nil {
				t.Error(err)
				return
			}
			defer invokeProbeOperation(LibXrayMethodReleaseProbe, payload)
			if !replies[index].Success {
				return
			}
			if err := json.Unmarshal([]byte(invokePing(payload)), &replies[index]); err != nil {
				t.Error(err)
			}
		}()
	}
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	reached := 0
wait:
	for reached < count {
		select {
		case <-arrived:
			reached++
		case <-deadline.C:
			break wait
		}
	}
	close(release)
	workers.Wait()
	t.Logf("26 parallel proxy probes: %s; %d reached responder together", time.Since(started), reached)
	if reached != count {
		t.Errorf("only %d/%d probes reached the responder before release", reached, count)
	}
	for index, reply := range replies {
		if !reply.Success {
			t.Errorf("probe %d failed: %s", index, reply.Err)
		}
	}
	if time.Since(started) >= 3*time.Second {
		t.Error("probes did not complete in one round")
	}
}

// Exercise the same dispatcher used by CGoInvoke and the desktop helper. A
// malformed feed must be an import error, never a process-wide panic.
func TestImportRejectsNullTLSCertificateThroughInvoke(t *testing.T) {
	for _, certificates := range []string{`[null]`, `[{"certificate":["fixture"]},null]`} {
		t.Run(certificates, func(t *testing.T) {
			profile := `{"protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":1080}]},"streamSettings":{"security":"tls","tlsSettings":{"certificates":` + certificates + `}}}`
			request, err := json.Marshal(map[string]any{"apiVersion": 1, "method": "importClientProfiles", "payload": map[string]any{"text": profile}})
			if err != nil {
				t.Fatal(err)
			}
			var response invokeResponse
			if err := json.Unmarshal([]byte(Invoke(string(request))), &response); err != nil {
				t.Fatal(err)
			}
			if response.Success || response.Err == "" || len(response.Err) > 1024 || strings.Contains(response.Err, "127.0.0.1") {
				t.Fatalf("expected bounded validation error, got %+v", response)
			}
		})
	}
	request := `{"apiVersion":1,"method":"importClientProfiles","payload":{"text":"socks://127.0.0.1:1080"}}`
	var response invokeResponse
	if err := json.Unmarshal([]byte(Invoke(request)), &response); err != nil || !response.Success {
		t.Fatalf("valid import after rejected input failed: %v, %+v", err, response)
	}
}

// A provider's broken move hint must not freeze a feed whose servers parse.
func TestImportKeepsServersWhenTheMigrationHintIsInvalid(t *testing.T) {
	for name, headers := range map[string]map[string]string{
		"port in New-Domain":    {"new-domain": "mirror.example:8443"},
		"http new-url on https": {"new-url": "http://mirror.example/feed"},
	} {
		t.Run(name, func(t *testing.T) {
			request, err := json.Marshal(map[string]any{"apiVersion": 1, "method": "importClientProfiles", "payload": map[string]any{
				// Not a loopback server: in a public feed that line would be a provider's message.
				"text": "socks://10.0.0.1:1080", "sourceURL": "https://feed.example/sub", "migrationHeaders": headers,
			}})
			if err != nil {
				t.Fatal(err)
			}
			var response struct {
				Success bool   `json:"success"`
				Err     string `json:"error"`
				Data    struct {
					Profiles     []json.RawMessage `json:"profiles"`
					NewSourceURL string            `json:"newSourceURL"`
				} `json:"data"`
			}
			if err := json.Unmarshal([]byte(Invoke(string(request))), &response); err != nil {
				t.Fatal(err)
			}
			if !response.Success || len(response.Data.Profiles) != 1 || response.Data.NewSourceURL != "" {
				t.Fatalf("invalid hint broke a working feed: %+v", response)
			}
		})
	}
}

// Every platform passes the feed's URL and shows the notices the core returns (156.3, 156.6).
func TestImportOfAPublicFeedReturnsItsNotices(t *testing.T) {
	for source, want := range map[string]struct {
		profiles int
		notices  []string
	}{
		"https://feed.example/sub":  {1, []string{"📊 10GB left"}},
		"http://127.0.0.1:2096/sub": {2, nil},
		"":                          {2, nil},
	} {
		request, err := json.Marshal(map[string]any{"apiVersion": 1, "method": "importClientProfiles", "payload": map[string]any{
			"text": "socks://127.0.0.1:1080#📊 10GB left\nsocks://10.0.0.1:1080#DE-1", "sourceURL": source,
		}})
		if err != nil {
			t.Fatal(err)
		}
		var response struct {
			Success bool `json:"success"`
			Data    struct {
				Profiles []json.RawMessage `json:"profiles"`
				Notices  []string          `json:"notices"`
			} `json:"data"`
		}
		if err := json.Unmarshal([]byte(Invoke(string(request))), &response); err != nil {
			t.Fatal(err)
		}
		if !response.Success || len(response.Data.Profiles) != want.profiles || !slices.Equal(response.Data.Notices, want.notices) {
			t.Errorf("%q: %+v", source, response)
		}
	}
}

func TestPingInvalidTargetRetainsDiagnostic(t *testing.T) {
	for _, target := range []string{"", "not-a-url", "https:///missing-host"} {
		t.Run(target, func(t *testing.T) {
			payload, err := json.Marshal(map[string]any{
				"configJSON": "{}", "url": target, "timeout": 1,
				"method": "GET", "mode": "default", "expectedStatus": 204, "expectedBody": "",
			})
			if err != nil {
				t.Fatal(err)
			}
			var response struct {
				Success bool         `json:"success"`
				Error   string       `json:"error"`
				Data    PingResponse `json:"data"`
			}
			if err := json.Unmarshal([]byte(invokePing(payload)), &response); err != nil {
				t.Fatal(err)
			}
			if response.Success || response.Error != "invalid_target" ||
				response.Data.Diagnostics == nil || response.Data.Diagnostics.Code != "invalid_target" ||
				response.Data.Diagnostics.TransportCode != "invalid_target" {
				t.Fatalf("invalid target lost its diagnostic: %+v", response)
			}
		})
	}
}

// Check exit reads Cloudflare's trace through one server: a temporary core, or the
// running one on Apple, names the address and country the request left from.
func TestExitTraceNamesWhereTheServerLeavesTheInternet(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	trace := "fl=29f\nh=cp.cloudflare.com\nip=203.0.113.7\nts=1761730000.1\nvisit_scheme=https\ncolo=FRA\nloc=DE\ntls=TLSv1.3\nwarp=off\n"
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cdn-cgi/trace":
			fmt.Fprint(w, trace)
		case "/no-country":
			fmt.Fprint(w, "ip=203.0.113.7\ncolo=FRA\n")
		default:
			fmt.Fprint(w, "ip=not-an-address\nloc=DE\n")
		}
	})}
	go server.Serve(listener)
	defer server.Close()
	reserved, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	socks := reserved.Addr().(*net.TCPAddr).Port
	_ = reserved.Close()
	freedom := `{"protocol":"freedom","settings":{"finalRules":[{"action":"allow","ip":["127.0.0.1/32"]}]}}`
	ping := func(path string, extra map[string]any) (bool, string, PingResponse) {
		request := map[string]any{"configJSON": fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"socks"}],"outbounds":[%s]}`, socks, freedom),
			"proxy": fmt.Sprintf("socks5://127.0.0.1:%d", socks), "url": "http://" + listener.Addr().String() + path, "timeout": 4,
			"method": "GET", "mode": "default", "expectedStatus": 200, "expectedBody": "", "trace": true}
		for key, value := range extra {
			if value == nil {
				delete(request, key)
			} else {
				request[key] = value
			}
		}
		payload, _ := json.Marshal(request)
		var response struct {
			Success bool         `json:"success"`
			Error   string       `json:"error"`
			Data    PingResponse `json:"data"`
		}
		if err := json.Unmarshal([]byte(invokePing(payload)), &response); err != nil {
			t.Fatal(err)
		}
		return response.Success, response.Error, response.Data
	}
	ok, code, data := ping("/cdn-cgi/trace", nil)
	if !ok || data.Exit == nil || data.Exit.IP != "203.0.113.7" || data.Exit.Country != "DE" || data.Delay < 0 {
		t.Fatalf("the exit was not named: %v %q %+v", ok, code, data.Exit)
	}
	// The probe core reports a failed check under its own diagnostic code.
	for _, path := range []string{"/no-country", "/bad-address"} {
		if ok, code, data := ping(path, nil); ok || code == "" || data.Exit != nil {
			t.Fatalf("%s: an unreadable trace passed: %v %q %+v", path, ok, code, data.Exit)
		}
	}
	// A plain test names no exit, and a trace needs a GET.
	if ok, _, data := ping("/cdn-cgi/trace", map[string]any{"trace": nil, "expectedBody": trace}); !ok || data.Exit != nil {
		t.Fatalf("a plain test changed: %v %+v", ok, data.Exit)
	}
	if ok, code, _ := ping("/cdn-cgi/trace", map[string]any{"method": "HEAD"}); ok || code != "invalid_response_contract" {
		t.Fatalf("a HEAD trace was accepted: %v %q", ok, code)
	}
	if err := xray.RunXrayFromJSON(`{"outbounds":[` + freedom + `]}`); err != nil {
		t.Fatal(err)
	}
	ok, code, data = ping("/cdn-cgi/trace", map[string]any{"runningCore": true, "configJSON": nil, "proxy": nil})
	if err := xray.StopXray(); err != nil {
		t.Fatal(err)
	}
	if !ok || data.Exit == nil || data.Exit.Country != "DE" {
		t.Fatalf("the running core named no exit: %v %q %+v", ok, code, data.Exit)
	}
}

// The tunnel's liveness check goes through the running core's routing, without a
// listener login or a second core.
func TestPingThroughTheRunningCore(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })}
	go server.Serve(listener)
	defer server.Close()
	ping := func(extra map[string]any) (bool, string) {
		request := map[string]any{"runningCore": true, "url": "http://" + listener.Addr().String() + "/", "timeout": 2,
			"method": "GET", "expectedStatus": 204, "expectedBody": ""}
		for key, value := range extra {
			request[key] = value
		}
		payload, _ := json.Marshal(request)
		var response struct {
			Success bool   `json:"success"`
			Error   string `json:"error"`
		}
		if err := json.Unmarshal([]byte(invokePing(payload)), &response); err != nil {
			t.Fatal(err)
		}
		return response.Success, response.Error
	}
	if ok, code := ping(nil); ok || code != "not_connected" {
		t.Fatalf("a probe without a core: %v %q", ok, code)
	}
	for _, outbound := range []struct {
		config string
		passes bool
	}{
		{`{"protocol":"freedom","settings":{"finalRules":[{"action":"allow","ip":["127.0.0.1/32"]}]}}`, true},
		{`{"protocol":"blackhole"}`, false},
	} {
		if err := xray.RunXrayFromJSON(`{"outbounds":[` + outbound.config + `]}`); err != nil {
			t.Fatal(err)
		}
		ok, code := ping(nil)
		if err := xray.StopXray(); err != nil {
			t.Fatal(err)
		}
		if ok != outbound.passes {
			t.Fatalf("%s: passed=%v %q", outbound.config, ok, code)
		}
	}
	if ok, code := ping(map[string]any{"proxy": "socks5://127.0.0.1:1"}); ok || code != "invalid_running_core_probe" {
		t.Fatalf("a running-core probe took a proxy: %v %q", ok, code)
	}
}

// Each platform reads the core log and sets its level through Invoke.
func TestLogsThroughInvoke(t *testing.T) {
	call := func(method string, payload any) (bool, map[string]any) {
		body, _ := json.Marshal(map[string]any{"apiVersion": 1, "method": method, "payload": payload})
		var response struct {
			Success bool           `json:"success"`
			Data    map[string]any `json:"data"`
		}
		if err := json.Unmarshal([]byte(Invoke(string(body))), &response); err != nil {
			t.Fatal(err)
		}
		return response.Success, response.Data
	}
	defer xray.SetLogLevel("warning")
	if ok, _ := call("setLogLevel", map[string]any{"level": "loud"}); ok {
		t.Fatal("an unknown level was accepted")
	}
	if ok, data := call("setLogLevel", map[string]any{"level": "info"}); !ok || data["level"] != "info" {
		t.Fatalf("setLogLevel: %v %v", ok, data)
	}
	_, before := call("readLogs", map[string]any{})
	entries, _ := before["entries"].([]any)
	after := int64(0)
	if len(entries) > 0 {
		after = int64(entries[len(entries)-1].(map[string]any)["seq"].(float64))
	}
	errors.LogInfo(context.Background(), "reached 192.0.2.10")
	ok, data := call("readLogs", map[string]any{"after": after})
	entries, _ = data["entries"].([]any)
	if !ok || data["level"] != "info" || len(entries) != 1 ||
		!strings.HasSuffix(entries[0].(map[string]any)["text"].(string), "reached [ip]") {
		t.Fatalf("readLogs: %v %v", ok, data)
	}
}

// The Apple path monitor reports a move of the default path through Invoke, as the
// desktop helpers do in process, so long-lived connections can reopen on it.
func TestSocketPathChangedThroughInvoke(t *testing.T) {
	signals := 0
	defer internet.OnSocketPathChange(func() { signals++ })()
	reply := Invoke(`{"apiVersion":1,"method":"socketPathChanged"}`)
	if reply != `{"success":true,"data":{},"error":""}` || signals != 1 {
		t.Fatalf("reply %s, %d signals", reply, signals)
	}
}

// With the feed's headers the import says what the provider said, and takes the move hints from
// them; without them the reply is as before.
func TestImportReadsTheProviderReplyFromHeaders(t *testing.T) {
	link := "vless://11111111-1111-4111-8111-111111111111@a1.example:443?encryption=none&security=tls&sni=a1.example&type=tcp#US"
	for _, headers := range []map[string]string{nil, {"profile-title": "base64:UHJvdmlkZXI=", "new-url": "https://next.example/sub", "routing-enable": "0"}} {
		payload := map[string]any{"text": link, "sourceURL": "https://feed.example/sub"}
		if headers != nil {
			payload["headers"] = headers
		}
		request, err := json.Marshal(map[string]any{"apiVersion": 1, "method": "importClientProfiles", "payload": payload})
		if err != nil {
			t.Fatal(err)
		}
		var response struct {
			Success bool `json:"success"`
			Data    struct {
				NewSourceURL string          `json:"newSourceURL"`
				Provider     json.RawMessage `json:"provider"`
			} `json:"data"`
		}
		if err := json.Unmarshal([]byte(Invoke(string(request))), &response); err != nil || !response.Success {
			t.Fatal(err, response)
		}
		if headers == nil {
			if response.Data.Provider != nil || response.Data.NewSourceURL != "" {
				t.Fatalf("without headers: %+v", response.Data)
			}
			continue
		}
		var provider struct {
			Title          string   `json:"title"`
			RoutingEnabled *bool    `json:"routingEnabled"`
			Routing        []string `json:"routing"`
		}
		if err := json.Unmarshal(response.Data.Provider, &provider); err != nil || provider.Title != "Provider" ||
			provider.RoutingEnabled == nil || *provider.RoutingEnabled || provider.Routing == nil || response.Data.NewSourceURL != "https://next.example/sub" {
			t.Fatalf("with headers: %s %+v %v", response.Data.Provider, response.Data, err)
		}
	}
}

// The Apple tunnels give the core the servers it changes between together with its configuration,
// and read what the selector did, through Invoke (xray/failover.go).
func TestFailoverThroughInvoke(t *testing.T) {
	call := func(method string, payload any) (bool, map[string]any) {
		body, _ := json.Marshal(map[string]any{"apiVersion": 1, "method": method, "payload": payload})
		var response struct {
			Success bool           `json:"success"`
			Data    map[string]any `json:"data"`
		}
		if err := json.Unmarshal([]byte(Invoke(string(body))), &response); err != nil {
			t.Fatal(err)
		}
		return response.Success, response.Data
	}
	const config = `{"outbounds":[{"tag":"a","protocol":"freedom"},{"tag":"b","protocol":"freedom"}],` +
		`"routing":{"balancers":[{"tag":"elarni-failover","selector":["elarni-exact:a"]}],` +
		`"rules":[{"type":"field","network":"tcp,udp","balancerTag":"elarni-failover"}]}}`
	spec := func(members ...string) map[string]any {
		return map[string]any{"balancer": "elarni-failover", "members": members,
			"targets": []map[string]string{{"url": "http://probe.test/"}}}
	}
	t.Cleanup(func() { _ = xray.StopXray() })
	if ok, data := call("readFailover", nil); !ok || data["running"] != false || data["status"] != nil {
		t.Fatalf("without a core: %v %v", ok, data)
	}
	if ok, _ := call("runXrayFromJson", map[string]any{"configJSON": config, "failover": spec("a", "b")}); !ok {
		t.Fatal("the core did not start with its failover servers")
	}
	ok, data := call("readFailover", nil)
	status, _ := data["status"].(map[string]any)
	members, _ := status["members"].([]any)
	if !ok || data["running"] != true || status["active"] != "a" || len(members) != 2 ||
		members[1].(map[string]any)["tag"] != "b" || members[1].(map[string]any)["state"] != "standby" {
		t.Fatalf("the selector's status: %v %v", ok, data)
	}
	if err := xray.StopXray(); err != nil {
		t.Fatal(err)
	}
	// Servers the core cannot change between cost the failover, not the tunnel.
	if ok, _ := call("runXrayFromJson", map[string]any{"configJSON": config, "failover": spec("a", "gone")}); !ok || !xray.GetXrayState() {
		t.Fatal("a failover the core cannot take stopped the tunnel")
	}
	if ok, data := call("readFailover", nil); !ok || data["running"] != false {
		t.Fatalf("a refused failover runs: %v %v", ok, data)
	}
	if err := xray.StopXray(); err != nil {
		t.Fatal(err)
	}
	// A core started without servers to change between has no selector.
	if ok, _ := call("runXrayFromJson", map[string]any{"configJSON": config}); !ok {
		t.Fatal("the core did not start")
	}
	if ok, data := call("readFailover", nil); !ok || data["running"] != false {
		t.Fatalf("a selector nobody asked for: %v %v", ok, data)
	}
}

// A host gives the running core the outbound of a server whose name had no address at the start.
func TestInvokeRestoreFailover(t *testing.T) {
	call := func(method string, payload any) bool {
		body, err := json.Marshal(map[string]any{"apiVersion": 1, "method": method, "payload": payload})
		if err != nil {
			t.Fatal(err)
		}
		var response struct {
			Success bool `json:"success"`
		}
		if err := json.Unmarshal([]byte(Invoke(string(body))), &response); err != nil {
			t.Fatal(err)
		}
		return response.Success
	}
	restore := map[string]any{"outbounds": []map[string]any{{"tag": "b", "protocol": "freedom"}}}
	t.Cleanup(func() { _ = xray.StopXray() })
	if call("restoreFailover", restore) {
		t.Fatal("a restore without a core")
	}
	const config = `{"outbounds":[{"tag":"a","protocol":"freedom"},{"tag":"b","protocol":"blackhole","settings":{}},` +
		`{"tag":"r","protocol":"freedom"}],` +
		`"routing":{"balancers":[{"tag":"elarni-failover","selector":["elarni-exact:a"]}],` +
		`"rules":[{"type":"field","network":"tcp,udp","balancerTag":"elarni-failover"}]}}`
	// The policy's start is checked by pages that do not answer here: it is not reported as working.
	spec := map[string]any{"balancer": "elarni-failover", "members": []string{"a", "b", "r"}, "reserve": []string{"r"},
		"missing": []string{"b"}, "targets": []map[string]any{{"url": "https://probe.test/204", "expectedStatus": 204}},
		"transfers": []map[string]string{{"url": "https://probe.test/big"}}}
	if err := xray.RunXrayFromJSON(config); err != nil {
		t.Fatal(err)
	}
	if err := xray.StartFailover(*decodeSpec(t, spec)); err != nil {
		t.Fatal(err)
	}
	if call("restoreFailover", restore) {
		t.Fatal("a restore without the status's token")
	}
	status, _ := xray.ReadFailover()
	restore["restoreToken"] = status.RestoreToken
	if !call("restoreFailover", restore) {
		t.Fatal("the missing server was not restored")
	}
	if call("restoreFailover", restore) {
		t.Fatal("a server was restored twice")
	}
}

// A reserve policy none of whose servers has an open outbound does not start the core.
func TestInvokeRunWithNoOpenReserveServerFails(t *testing.T) {
	t.Cleanup(func() { _ = xray.StopXray() })
	const config = `{"outbounds":[{"tag":"a","protocol":"blackhole","settings":{}},{"tag":"r","protocol":"blackhole","settings":{}}],` +
		`"routing":{"balancers":[{"tag":"elarni-failover","selector":["elarni-exact:a"]}],` +
		`"rules":[{"type":"field","network":"tcp,udp","balancerTag":"elarni-failover"}]}}`
	spec := map[string]any{"balancer": "elarni-failover", "members": []string{"a", "r"}, "reserve": []string{"r"},
		"missing": []string{"a", "r"}, "targets": []map[string]any{{"url": "https://probe.test/204", "expectedStatus": 204}},
		"transfers": []map[string]string{{"url": "https://probe.test/big"}}}
	body, err := json.Marshal(map[string]any{"apiVersion": 1, "method": "runXrayFromJson",
		"payload": map[string]any{"configJSON": config, "failover": spec}})
	if err != nil {
		t.Fatal(err)
	}
	var response struct {
		Success bool   `json:"success"`
		Error   string `json:"error"`
	}
	if err := json.Unmarshal([]byte(Invoke(string(body))), &response); err != nil {
		t.Fatal(err)
	}
	if response.Success || response.Error != "connection_failed" || xray.GetXrayState() {
		t.Fatalf("run answered %+v, running %v", response, xray.GetXrayState())
	}
}

func decodeSpec(t *testing.T, spec map[string]any) *xray.FailoverSpec {
	t.Helper()
	raw, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	var decoded xray.FailoverSpec
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	return &decoded
}

func TestProfileHostMappingsUsesAssetDirectory(t *testing.T) {
	dir := t.TempDir()
	raw, err := proto.Marshal(&geodata.GeoSiteList{Entry: []*geodata.GeoSite{{
		Code:   "CUSTOM",
		Domain: []*geodata.Domain{{Value: "edge.custom.test", Type: geodata.Domain_Full}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "geosite.dat"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	call := func(assetDir *string) (bool, map[string]any) {
		payload := map[string]any{
			"configJSON": `{"dns":{"hosts":{"geosite:custom":"192.0.2.9"}}}`,
			"hosts":      []string{"edge.custom.test"},
		}
		if assetDir != nil {
			payload["assetDirectory"] = *assetDir
		}
		req, _ := json.Marshal(map[string]any{
			"apiVersion": 1,
			"method":     LibXrayMethodProfileHostMappings,
			"payload":    payload,
		})
		var response struct {
			Success bool           `json:"success"`
			Data    map[string]any `json:"data"`
		}
		if err := json.Unmarshal([]byte(Invoke(string(req))), &response); err != nil {
			t.Fatal(err)
		}
		return response.Success, response.Data
	}
	ok, data := call(&dir)
	if !ok {
		t.Fatalf("expected geosite:custom to resolve from assetDirectory %q", dir)
	}
	entry, _ := data["edge.custom.test"].(map[string]any)
	addrs, _ := entry["addresses"].([]any)
	if len(addrs) != 1 || addrs[0] != "192.0.2.9" {
		t.Fatalf("unexpected mapping from assetDirectory: %#v", data)
	}
	// An explicit empty assetDirectory must not inherit a stale xray.location.asset env var.
	t.Setenv(platform.AssetLocation, dir)
	empty := ""
	if ok, data := call(&empty); ok {
		t.Fatalf("empty assetDirectory leaked stale env assets: %#v", data)
	}

	// Profiles whose dns.hosts carry no geodata/ext keys need no asset swap at all.
	if share.ProfileHostMappingsNeedsAssets(`{"dns":{"hosts":{"edge.test":"192.0.2.1","domain:example.com":"192.0.2.2"}}}`) {
		t.Fatal("plain/domain hosts should not require geodata assets")
	}
	for _, key := range []string{"geosite:custom", "geoip:private", "ext:custom.dat:foo", "ext-site:custom.dat:foo", "ext-domain:custom.dat:foo"} {
		if !share.ProfileHostMappingsNeedsAssets(`{"dns":{"hosts":{"` + key + `":"192.0.2.1"}}}`) {
			t.Fatalf("expected key %q to require geodata assets", key)
		}
	}
	plainReq, _ := json.Marshal(map[string]any{
		"apiVersion": 1,
		"method":     LibXrayMethodProfileHostMappings,
		"payload": map[string]any{
			"configJSON":     `{"dns":{"hosts":{"edge.plain.test":"192.0.2.5"}}}`,
			"hosts":          []string{"edge.plain.test"},
			"assetDirectory": filepath.Join(t.TempDir(), "nonexistent"),
		},
	})
	var plainResp struct {
		Success bool           `json:"success"`
		Data    map[string]any `json:"data"`
	}
	if err := json.Unmarshal([]byte(Invoke(string(plainReq))), &plainResp); err != nil {
		t.Fatal(err)
	}
	if !plainResp.Success {
		t.Fatalf("plain profileHostMappings failed: %#v", plainResp)
	}
	plainEntry, _ := plainResp.Data["edge.plain.test"].(map[string]any)
	plainAddrs, _ := plainEntry["addresses"].([]any)
	if len(plainAddrs) != 1 || plainAddrs[0] != "192.0.2.5" {
		t.Fatalf("unexpected plain mapping: %#v", plainResp.Data)
	}
}

func TestInvokeRecoversFromPanicWithStructuredError(t *testing.T) {
	previous := invokeRequestDispatch
	invokeRequestDispatch = func(LibXrayInvokeRequest) string {
		panic("boom")
	}
	t.Cleanup(func() { invokeRequestDispatch = previous })

	var captured bytes.Buffer
	prevOut := stdlog.Writer()
	stdlog.SetOutput(&captured)
	t.Cleanup(func() { stdlog.SetOutput(prevOut) })

	for name, got := range map[string]string{
		"Invoke":        Invoke(`{"apiVersion":1,"method":"xrayVersion"}`),
		"InvokeRequest": InvokeRequest(LibXrayInvokeRequest{APIVersion: 1, Method: LibXrayMethodXrayVersion}),
	} {
		if got != internalErrorResponse {
			t.Fatalf("%s returned %q, want %q", name, got, internalErrorResponse)
		}
		var decoded invokeResponse
		if err := json.Unmarshal([]byte(got), &decoded); err != nil {
			t.Fatalf("%s invalid JSON %q: %v", name, got, err)
		}
		if decoded.Success || decoded.Data != nil || decoded.Err != "internal_error" {
			t.Fatalf("%s decoded %+v, want structured internal_error", name, decoded)
		}
	}
	logged := captured.String()
	if !strings.Contains(logged, "recovered panic") || !strings.Contains(logged, "boom") || !strings.Contains(logged, "TestInvokeRecoversFromPanicWithStructuredError") {
		t.Fatalf("panic value and stack were not logged: %q", logged)
	}
}

func TestPrepareAndRetireRoutingAssetsThroughInvoke(t *testing.T) {
	siteBody, _ := proto.Marshal(&geodata.GeoSiteList{Entry: []*geodata.GeoSite{{Code: "TEST", Domain: []*geodata.Domain{{Value: "example.com", Type: geodata.Domain_Full}}}}})
	ipBody, _ := proto.Marshal(&geodata.GeoIPList{Entry: []*geodata.GeoIP{{Code: "PRIVATE", Cidr: []*geodata.CIDR{{Ip: []byte{10, 0, 0, 0}, Prefix: 8}}}}})
	blocked := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/geosite.dat":
			_, _ = w.Write(siteBody)
		case "/geoip.dat":
			_, _ = w.Write(ipBody)
		case "/hang":
			blocked <- struct{}{}
			<-r.Context().Done()
		}
	}))
	defer server.Close()
	call := func(method string, payload map[string]any) map[string]any {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{"apiVersion": 1, "method": method, "payload": payload})
		var resp map[string]any
		if err := json.Unmarshal([]byte(Invoke(string(raw))), &resp); err != nil {
			t.Fatal(err)
		}
		return resp
	}
	prepare := func(op string, payload map[string]any) map[string]any {
		t.Helper()
		payload["operationId"] = op
		payload["resourceKind"] = "routingAssets"
		if r := call("prepareFetch", payload); r["success"] != true {
			t.Fatalf("prepareFetch: %v", r)
		}
		defer call("releaseFetch", map[string]any{"operationId": op})
		return call("prepareRoutingAssets", payload)
	}
	root := t.TempDir()
	files := map[string]string{"geoip": server.URL + "/geoip.dat", "geosite": server.URL + "/geosite.dat"}

	// 1. Unapproved loopback target returns warning envelope with file name and removes stage.
	res := prepare("00000000-0000-4000-8000-000000000101", map[string]any{"root": root, "files": map[string]string{"geosite": files["geosite"]}, "selectors": []string{"geosite:test"}, "reduce": true})
	data, _ := res["data"].(map[string]any)
	warning, _ := data["warning"].(map[string]any)
	if res["success"] != true || data["file"] != "geosite" || data["assetRevision"] != nil || warning["chain"] == nil || warning["riskCodes"] == nil || warning["destinations"] == nil {
		t.Fatalf("warning envelope: %v", res)
	}
	if entries, _ := os.ReadDir(root); len(entries) != 0 {
		t.Fatalf("warning left stage behind: %d entries", len(entries))
	}
	siteChain := warning["chain"]
	// Approve geoip too.
	ipWarn := prepare("00000000-0000-4000-8000-000000000102", map[string]any{"root": root, "files": map[string]string{"geoip": files["geoip"]}, "selectors": []string{"geoip:private"}, "reduce": true})
	ipChain := ipWarn["data"].(map[string]any)["warning"].(map[string]any)["chain"]
	approved := map[string]any{"geoip": ipChain, "geosite": siteChain}

	// 2. Approved preparation succeeds and reports downloaded=true; reuse reports downloaded=false.
	ok := prepare("00000000-0000-4000-8000-000000000103", map[string]any{"root": root, "files": files, "selectors": []string{"geosite:test", "geoip:private"}, "reduce": true, "approvedChains": approved})
	if ok["success"] != true {
		t.Fatalf("approved prepare: %v", ok)
	}
	okData := ok["data"].(map[string]any)
	rev := okData["assetRevision"].(string)
	if okData["reductionStatus"] != "ready" || okData["geofiles"].([]any)[0].(map[string]any)["downloaded"] != true {
		t.Fatalf("unexpected prepared data: %v", okData)
	}
	reused := prepare("00000000-0000-4000-8000-000000000104", map[string]any{"root": root, "previous": rev, "files": files, "selectors": []string{"geosite:test", "geoip:private"}, "reduce": true, "approvedChains": approved})
	if reused["success"] != true || reused["data"].(map[string]any)["assetRevision"] != rev || reused["data"].(map[string]any)["geofiles"].([]any)[0].(map[string]any)["downloaded"] != false {
		t.Fatalf("reused prepare: %v", reused)
	}

	// 3. Missing codes from both files aggregate sorted in data.missing and remove stage.
	miss := prepare("00000000-0000-4000-8000-000000000105", map[string]any{"root": root, "previous": rev, "files": files, "selectors": []string{"geosite:proxied", "geoip:ru"}, "reduce": true, "approvedChains": approved})
	missList, _ := miss["data"].(map[string]any)["missing"].([]any)
	if miss["success"] != false || miss["error"] != "missing_geodata" || len(missList) != 2 || missList[0] != "geoip:ru" || missList[1] != "geosite:proxied" {
		t.Fatalf("missing envelope: %v", miss)
	}
	if entries, _ := os.ReadDir(root); len(entries) != 1 {
		t.Fatalf("missing failure left stage behind: %d", len(entries))
	}

	// 4. Mid-download cancellation removes stage.
	hangWarn := prepare("00000000-0000-4000-8000-000000000106", map[string]any{"root": root, "files": map[string]string{"geosite": server.URL + "/hang"}, "selectors": []string{"geosite:test"}, "reduce": true})
	hangChain := hangWarn["data"].(map[string]any)["warning"].(map[string]any)["chain"]
	cancelOp := "00000000-0000-4000-8000-000000000107"
	cancelReq := map[string]any{"operationId": cancelOp, "resourceKind": "routingAssets", "root": root, "files": map[string]string{"geosite": server.URL + "/hang"}, "selectors": []string{"geosite:test"}, "reduce": true, "approvedChains": map[string]any{"geosite": hangChain}}
	call("prepareFetch", cancelReq)
	done := make(chan map[string]any, 1)
	go func() { done <- call("prepareRoutingAssets", cancelReq) }()
	select {
	case <-blocked:
	case <-time.After(5 * time.Second):
		t.Fatal("hang download did not start")
	}
	call("cancelFetch", map[string]any{"operationId": cancelOp})
	cancelRes := <-done
	call("releaseFetch", map[string]any{"operationId": cancelOp})
	if cancelRes["success"] != false || cancelRes["error"] != "fetch_cancelled" {
		t.Fatalf("cancel result: %v", cancelRes)
	}
	if entries, _ := os.ReadDir(root); len(entries) != 1 {
		t.Fatalf("canceled download left stage: %d", len(entries))
	}

	// 5. retireRoutingAssets with legacyUUID removes unkept UUID and keeps kept hex.
	oldUUID := "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	if err := os.Mkdir(filepath.Join(root, oldUUID), 0o700); err != nil {
		t.Fatal(err)
	}
	ret := call("retireRoutingAssets", map[string]any{"root": root, "keep": []string{rev}, "legacyUUID": true})
	if ret["success"] != true {
		t.Fatalf("retireRoutingAssets: %v", ret)
	}
	if _, err := os.Stat(filepath.Join(root, oldUUID)); !os.IsNotExist(err) {
		t.Fatal("legacy UUID directory was not retired")
	}
	if _, err := os.Stat(filepath.Join(root, rev)); err != nil {
		t.Fatal("kept revision was retired")
	}
}

func TestR2StartupProbeAndReloadRejectDuplicateJSONKeysAndRawPolicyViolations(t *testing.T) {
	// Start a minimal valid core so ReloadRouting exercises the live reload boundary too.
	validConfig := `{"log":{"loglevel":"none"},"outbounds":[{"tag":"direct","protocol":"freedom","settings":{}}]}`
	if err := xray.RunXrayFromJSON(validConfig); err != nil {
		t.Fatalf("RunXrayFromJSON valid config failed: %v", err)
	}
	defer func() { _ = xray.StopXray() }()

	badConfigs := map[string]string{
		"duplicate streamSettings":      `{"log":{"loglevel":"none"},"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"address":"127.0.0.1","port":443,"id":"00000000-0000-4000-8000-000000000001","encryption":"none"},"streamSettings":{"security":"tls","tlsSettings":{"certificates":[{"certificateFile":"/etc/passwd"}]}},"streamSettings":{"security":"tls","tlsSettings":{"serverName":"example.com"}}}]}`,
		"duplicate tlsSettings":         `{"log":{"loglevel":"none"},"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"address":"127.0.0.1","port":443,"id":"00000000-0000-4000-8000-000000000001","encryption":"none"},"streamSettings":{"security":"tls","tlsSettings":{"masterKeyLog":"/tmp/keys.log"},"tlsSettings":{"serverName":"example.com"}}}]}`,
		"observatory wildcard":          `{"log":{"loglevel":"none"},"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"address":"127.0.0.1","port":443,"id":"00000000-0000-4000-8000-000000000001","encryption":"none"}},{"tag":"direct","protocol":"freedom","settings":{}}],"observatory":{"subjectSelector":[""],"probeURL":"https://probe.example.com"}}`,
		"wireguard missing noKernelTun": `{"log":{"loglevel":"none"},"outbounds":[{"tag":"proxy","protocol":"wireguard","settings":{"secretKey":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=","address":["10.0.0.2/32"],"peers":[{"publicKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","endpoint":"127.0.0.1:51820"}]}}]}`,
	}
	for name, raw := range badConfigs {
		t.Run(name, func(t *testing.T) {
			if instance, err := xray.StartXrayFromJSON(raw); err == nil {
				_ = instance.Close()
				t.Fatalf("StartXrayFromJSON unexpectedly accepted %s", name)
			}
			if err := xray.ReloadRouting(raw); err == nil {
				t.Fatalf("ReloadRouting unexpectedly accepted %s", name)
			}
			if _, _, _, err := xray.PingJSONWithPreparation(
				context.Background(),
				raw,
				2,
				"https://example.com",
				"socks5://127.0.0.1:1080",
				"HEAD",
				"",
				"",
				1,
				nil,
			); err == nil {
				t.Fatalf("PingJSONWithPreparation unexpectedly accepted %s", name)
			}
		})
	}
}

// freePort picks a port below the ephemeral ranges (Linux 32768 and up, Windows and macOS 49152 and
// up), free for TCP and UDP, as the splithttp tests do: a port the system handed out and this test freed
// could go to another test process's outgoing connection before the core binds it.
func freePort(t *testing.T) int {
	t.Helper()
	for range 64 {
		port := 20000 + rand.IntN(12000)
		address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		tcp, err := net.Listen("tcp", address)
		if err != nil {
			continue
		}
		udp, err := net.ListenPacket("udp", address)
		tcp.Close()
		if err == nil {
			udp.Close()
			return port
		}
	}
	t.Fatal("no free port below the ephemeral range")
	return 0
}

// Replays the shared probe_schedule.json contract fixture against Go's probe
// budget calculation (nodep.ProbeLimit) and invokePing / prepareProbe limit guards.
func TestProbeScheduleAndRequestLimitContract(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "native", "elarni-domain", "tests", "fixtures", "probe_schedule.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		SchemaVersion int `json:"schemaVersion"`
		ScheduleCases []struct {
			Name  string `json:"name"`
			Kind  string `json:"kind"`
			Cases []struct {
				Timeout       int    `json:"timeout"`
				Samples       int    `json:"samples"`
				Mode          string `json:"mode"`
				ExpectSeconds int    `json:"expectSeconds"`
				ExpectLimitMs int    `json:"expectLimitMs"`
			} `json:"cases"`
		} `json:"scheduleCases"`
		RequestLimitCases []struct {
			Name     string         `json:"name"`
			Caller   string         `json:"caller"`
			Protocol string         `json:"protocol"`
			Request  map[string]any `json:"request"`
			Accepted bool           `json:"accepted"`
			Error    string         `json:"error"`
		} `json:"requestLimitCases"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	if fixture.SchemaVersion != 1 {
		t.Fatalf("schemaVersion = %d, want 1", fixture.SchemaVersion)
	}
	budgetChecked := 0
	for _, sc := range fixture.ScheduleCases {
		if sc.Kind != "budget" {
			continue
		}
		for _, tc := range sc.Cases {
			got := nodep.ProbeLimit(tc.Timeout, tc.Samples, tc.Mode)
			want := time.Duration(tc.ExpectLimitMs) * time.Millisecond
			if got != want {
				t.Errorf("%s timeout=%d samples=%d mode=%q: ProbeLimit=%v, want %v",
					sc.Name, tc.Timeout, tc.Samples, tc.Mode, got, want)
			}
			budgetChecked++
		}
	}
	if budgetChecked == 0 {
		t.Fatal("no budget cases replayed from probe_schedule.json")
	}

	goCases := 0
	for _, tc := range fixture.RequestLimitCases {
		if tc.Caller != "go" {
			continue
		}
		goCases++
		t.Run(tc.Name, func(t *testing.T) {
			req := map[string]any{
				"runningCore": true,
				"url":         "https://example.test/check",
			}
			for key, value := range tc.Request {
				switch key {
				case "omitExpectedBody":
					// Explicitly leave expectedBody absent so PingRequest.ExpectedBody stays nil.
				case "expectedBodyRepeat":
					req["expectedBody"] = strings.Repeat("a", int(value.(float64)))
				default:
					req[key] = value
				}
			}
			payload, err := json.Marshal(req)
			if err != nil {
				t.Fatal(err)
			}
			var response struct {
				Success bool   `json:"success"`
				Error   string `json:"error"`
			}
			if err := json.Unmarshal([]byte(invokePing(payload)), &response); err != nil {
				t.Fatal(err)
			}
			if tc.Accepted {
				// RunningCore without a live core stops right after passing invoke.go's request validator.
				if response.Success || response.Error != "not_connected" {
					t.Fatalf("accepted request failed validation: success=%v error=%q (want not_connected)", response.Success, response.Error)
				}
			} else {
				if response.Success || response.Error != tc.Error {
					t.Fatalf("rejected request got success=%v error=%q, want error=%q", response.Success, response.Error, tc.Error)
				}
			}
		})
	}
	if goCases == 0 {
		t.Fatal("no Go requestLimitCases replayed from probe_schedule.json")
	}

	// Pin prepareProbe admission bounds (timeout 1..=15, samples 0..=5, transfer rejects samples != 0).
	for _, adm := range []struct {
		name     string
		payload  map[string]any
		accepted bool
	}{
		{"timeout_0", map[string]any{"operationId": "00000000-0000-4000-8000-000000000201", "timeout": 0, "samples": 0}, false},
		{"timeout_1", map[string]any{"operationId": "00000000-0000-4000-8000-000000000202", "timeout": 1, "samples": 0}, true},
		{"timeout_15_samples_5", map[string]any{"operationId": "00000000-0000-4000-8000-000000000203", "timeout": 15, "samples": 5}, true},
		{"timeout_16", map[string]any{"operationId": "00000000-0000-4000-8000-000000000204", "timeout": 16, "samples": 0}, false},
		{"samples_neg1", map[string]any{"operationId": "00000000-0000-4000-8000-000000000205", "timeout": 5, "samples": -1}, false},
		{"samples_6", map[string]any{"operationId": "00000000-0000-4000-8000-000000000206", "timeout": 5, "samples": 6}, false},
		{"transfer_with_samples", map[string]any{"operationId": "00000000-0000-4000-8000-000000000207", "timeout": 5, "samples": 1, "transfer": true}, false},
		{"transfer_no_samples", map[string]any{"operationId": "00000000-0000-4000-8000-000000000208", "timeout": 5, "samples": 0, "transfer": true}, true},
	} {
		t.Run("prepareProbe_"+adm.name, func(t *testing.T) {
			rawPayload, _ := json.Marshal(adm.payload)
			var resp invokeResponse
			if err := json.Unmarshal([]byte(invokeProbeOperation(LibXrayMethodPrepareProbe, rawPayload)), &resp); err != nil {
				t.Fatal(err)
			}
			if resp.Success {
				defer invokeProbeOperation(LibXrayMethodReleaseProbe, rawPayload)
			}
			if resp.Success != adm.accepted {
				t.Fatalf("prepareProbe %s: success=%v err=%q, want accepted=%v", adm.name, resp.Success, resp.Err, adm.accepted)
			}
			if !adm.accepted && resp.Err != "probe_admission_failed" {
				t.Fatalf("prepareProbe %s: err=%q, want probe_admission_failed", adm.name, resp.Err)
			}
		})
	}
}

func TestInvokeRunXrayFromJSONWithPolicyManifestAndOptionalFailover(t *testing.T) {
	withPolicyReleaseStage(t, "groups")
	t.Cleanup(func() { _ = xray.StopXray() })

	callRaw := func(raw string) invokeResponse {
		t.Helper()
		var resp invokeResponse
		if err := json.Unmarshal([]byte(Invoke(raw)), &resp); err != nil {
			t.Fatalf("invalid invoke JSON %q: %v", raw, err)
		}
		return resp
	}
	call := func(method string, payload any) invokeResponse {
		t.Helper()
		body, err := json.Marshal(map[string]any{"apiVersion": 1, "method": method, "payload": payload})
		if err != nil {
			t.Fatal(err)
		}
		return callRaw(string(body))
	}

	policyConfig := `{` +
		`"log":{"loglevel":"none"},` +
		`"elarniPolicy":true,` +
		`"outbounds":[` +
		`{"tag":"primary","protocol":"http","settings":{"address":"127.0.0.1","port":18080}},` +
		`{"tag":"backup","protocol":"http","settings":{"address":"127.0.0.1","port":18081}},` +
		`{"tag":"elarni-policy-block","protocol":"blackhole","settings":{}},` +
		`{"tag":"elarni-policy-client-a","protocol":"http","settings":{"address":"127.0.0.1","port":18082}}` +
		`],` +
		`"routing":{` +
		`"domainStrategy":"AsIs",` +
		`"balancers":[` +
		`{"tag":"elarni-failover","selector":["elarni-exact:primary","elarni-exact:backup"]},` +
		`{"tag":"elarni-policy-media","selector":["elarni-exact:elarni-policy-block"]}` +
		`],` +
		`"rules":[` +
		`{"type":"field","ruleTag":"elarni-rule-0","domain":["full:media.test"],"balancerTag":"elarni-policy-media"},` +
		`{"type":"field","network":"tcp,udp","balancerTag":"elarni-failover"}` +
		`]}}`
	sum := sha256.Sum256([]byte(policyConfig))
	policyDigest := hex.EncodeToString(sum[:])
	validManifest := map[string]any{
		"version": 1, "revision": 12, "configDigest": policyDigest, "blockTag": "elarni-policy-block", "requiresDefaultProxy": true,
		"groups": []any{map[string]any{
			"slot": 0, "balancer": "elarni-policy-media", "strategy": "select", "selected": 0,
			"members": []any{map[string]any{"slot": 0, "tag": "elarni-policy-client-a", "prepared": true}},
		}},
		"rules":  []any{map[string]any{"slot": 0, "tags": []string{"elarni-rule-0"}, "group": 0}},
		"owners": []any{map[string]any{"tag": "elarni-policy-client-a", "group": 0, "member": 0}},
	}
	failoverSpec := map[string]any{
		"balancer": "elarni-failover",
		"members":  []string{"primary", "backup"},
		"targets":  []map[string]string{{"url": "http://probe.test/"}},
	}

	// 1. Reject explicit null, non-object, unknown outer field, wrong case, duplicate keys, and missing manifest for marked config.
	badPayloads := map[string]string{
		"null policyManifest":       fmt.Sprintf(`{"apiVersion":1,"method":"runXrayFromJson","payload":{"configJSON":%q,"policyManifest":null}}`, policyConfig),
		"array policyManifest":      fmt.Sprintf(`{"apiVersion":1,"method":"runXrayFromJson","payload":{"configJSON":%q,"policyManifest":[]}}`, policyConfig),
		"unknown outer field":       fmt.Sprintf(`{"apiVersion":1,"method":"runXrayFromJson","payload":{"configJSON":%q,"unknownField":true}}`, `{"outbounds":[{"protocol":"freedom"}]}`),
		"wrong case PolicyManifest": fmt.Sprintf(`{"apiVersion":1,"method":"runXrayFromJson","payload":{"configJSON":%q,"PolicyManifest":{}}}`, policyConfig),
		"duplicate configJSON":      `{"apiVersion":1,"method":"runXrayFromJson","payload":{"configJSON":"{}","configJSON":"{}"}}`,
		"marked without manifest":   fmt.Sprintf(`{"apiVersion":1,"method":"runXrayFromJson","payload":{"configJSON":%q}}`, policyConfig),
	}
	for name, raw := range badPayloads {
		t.Run(name, func(t *testing.T) {
			resp := callRaw(raw)
			if resp.Success || resp.Err == "" {
				t.Fatalf("%s unexpectedly succeeded: %+v", name, resp)
			}
			if xray.GetXrayState() || xray.ActivePolicySession() != nil {
				t.Fatalf("%s left running state behind", name)
			}
		})
	}

	// 2. Policy validation failure must abort BEFORE StartFailover runs.
	badManifest := map[string]any{
		"version": 1, "revision": 12, "configDigest": policyDigest, "blockTag": "elarni-policy-block", "requiresDefaultProxy": true,
		"groups": []any{map[string]any{
			"slot": 0, "balancer": "elarni-policy-media", "strategy": "fallback", "selected": 0,
			"members": []any{map[string]any{"slot": 0, "tag": "elarni-policy-client-a", "prepared": true}},
		}},
		"rules":  []any{map[string]any{"slot": 0, "tags": []string{"elarni-rule-0"}, "group": 0}},
		"owners": []any{map[string]any{"tag": "elarni-policy-client-a", "group": 0, "member": 0}},
	}
	if resp := call("runXrayFromJson", map[string]any{"configJSON": policyConfig, "policyManifest": badManifest, "failover": failoverSpec}); resp.Success {
		t.Fatalf("invalid policy manifest unexpectedly succeeded: %+v", resp)
	}
	if xray.GetXrayState() || xray.ActivePolicySession() != nil {
		t.Fatal("failed policy startup left core running")
	}
	if _, running := xray.ReadFailover(); running {
		t.Fatal("failover started despite failed policy manifest installation")
	}

	// 3. Valid policyManifest + valid separate optional failover both start cleanly.
	if resp := call("runXrayFromJson", map[string]any{"configJSON": policyConfig, "policyManifest": validManifest, "failover": failoverSpec}); !resp.Success {
		t.Fatalf("valid policyManifest + failover failed: %+v", resp)
	}
	if sess := xray.ActivePolicySession(); sess == nil || sess.Revision() != 12 {
		t.Fatalf("unexpected ActivePolicySession: %+v", sess)
	}
	if status, running := xray.ReadFailover(); !running || status.Active != "primary" {
		t.Fatalf("expected optional failover running on primary, got (%+v, %v)", status, running)
	}
	if resp := call("stopXray", nil); !resp.Success {
		t.Fatalf("stopXray failed: %+v", resp)
	}
	if xray.ActivePolicySession() != nil {
		t.Fatal("policy session lingered after stopXray")
	}

	// 4. Optional failover colliding with policy balancer or policy members (first or standby)
	// is refused without failing or disturbing the running policy core.
	collidingFailovers := map[string]map[string]any{
		"policy balancer": {
			"balancer": "elarni-policy-media",
			"members":  []string{"primary", "backup"},
			"targets":  []map[string]string{{"url": "http://probe.test/"}},
		},
		"policy member first": {
			"balancer": "elarni-failover",
			"members":  []string{"elarni-policy-client-a", "backup"},
			"targets":  []map[string]string{{"url": "http://probe.test/"}},
		},
		"policy member standby": {
			"balancer": "elarni-failover",
			"members":  []string{"primary", "elarni-policy-client-a"},
			"targets":  []map[string]string{{"url": "http://probe.test/"}},
		},
	}
	for name, spec := range collidingFailovers {
		t.Run("colliding_failover_"+name, func(t *testing.T) {
			if resp := call("runXrayFromJson", map[string]any{"configJSON": policyConfig, "policyManifest": validManifest, "failover": spec}); !resp.Success {
				t.Fatalf("policy core failed when optional failover (%s) collided: %+v", name, resp)
			}
			if !xray.GetXrayState() || xray.ActivePolicySession() == nil {
				t.Fatalf("policy core should still be running when optional failover (%s) is refused", name)
			}
			if _, running := xray.ReadFailover(); running {
				t.Fatalf("colliding failover (%s) unexpectedly started", name)
			}
			if err := xray.StopXray(); err != nil {
				t.Fatal(err)
			}
		})
	}

	// 5. Legacy runXrayFromJson with elarni-core passthrough options and no policy remains unchanged.
	if resp := call("runXrayFromJson", map[string]any{
		"configJSON":    `{"log":{"loglevel":"none"},"outbounds":[{"tag":"direct","protocol":"freedom"}]}`,
		"logLevel":      "warning",
		"memoryLimitMB": 64,
		"streamMetrics": true,
	}); !resp.Success {
		t.Fatalf("legacy runXrayFromJson failed: %+v", resp)
	}
	if !xray.GetXrayState() || xray.ActivePolicySession() != nil {
		t.Fatal("legacy runXrayFromJson state unexpected")
	}
	if err := xray.StopXray(); err != nil {
		t.Fatal(err)
	}

	// 6. Untrusted provider input smuggling forged internal policy fields or reserved
	// elarni-policy-* tags (JSON or Clash YAML) is rejected through importClientProfiles.
	for _, key := range []string{"elarniPolicy", "elarniPolicyManifest", "policyManifest", "elarniRuleSets"} {
		profile := fmt.Sprintf(`{"outbounds":[{"tag":"p","protocol":"socks","settings":{"servers":[{"address":"10.0.0.1","port":1080}]}}],%q:{"version":1}}`, key)
		if resp := call("importClientProfiles", map[string]any{"text": profile}); resp.Success {
			t.Fatalf("importClientProfiles accepted forged provider field %q: %+v", key, resp)
		}
	}
	for name, text := range map[string]string{
		"json reserved tag":  `{"outbounds":[{"tag":"elarni-policy-client-a","protocol":"socks","settings":{"servers":[{"address":"10.0.0.1","port":1080}]}}]}`,
		"clash reserved tag": "proxies:\n  - name: elarni-policy-client-a\n    type: vless\n    server: 198.51.100.1\n    port: 443\n    uuid: 00000000-0000-4000-8000-000000000001\n    tls: true\n",
	} {
		if resp := call("importClientProfiles", map[string]any{"text": text}); resp.Success {
			t.Fatalf("importClientProfiles accepted %s: %+v", name, resp)
		}
	}
}

func TestInvokeRunXrayFromJSONPolicyManifestSizeBoundary(t *testing.T) {
	withPolicyReleaseStage(t, "groups")
	t.Cleanup(func() { _ = xray.StopXray() })

	policyConfig := `{` +
		`"log":{"loglevel":"none"},` +
		`"elarniPolicy":true,` +
		`"outbounds":[` +
		`{"tag":"primary","protocol":"http","settings":{"address":"127.0.0.1","port":18080}},` +
		`{"tag":"elarni-policy-block","protocol":"blackhole","settings":{}},` +
		`{"tag":"elarni-policy-client-a","protocol":"http","settings":{"address":"127.0.0.1","port":18082}}` +
		`],` +
		`"routing":{` +
		`"domainStrategy":"AsIs",` +
		`"balancers":[` +
		`{"tag":"elarni-policy-media","selector":["elarni-exact:elarni-policy-block"]}` +
		`],` +
		`"rules":[` +
		`{"type":"field","ruleTag":"elarni-rule-0","domain":["full:media.test"],"balancerTag":"elarni-policy-media"}` +
		`]}}`
	sum := sha256.Sum256([]byte(policyConfig))
	baseManifestBytes, err := json.Marshal(map[string]any{
		"version": 1, "revision": 12, "configDigest": hex.EncodeToString(sum[:]),
		"blockTag": "elarni-policy-block", "requiresDefaultProxy": true,
		"groups": []any{map[string]any{
			"slot": 0, "balancer": "elarni-policy-media", "strategy": "select", "selected": 0,
			"members": []any{map[string]any{"slot": 0, "tag": "elarni-policy-client-a", "prepared": true}},
		}},
		"rules":  []any{map[string]any{"slot": 0, "tags": []string{"elarni-rule-0"}, "group": 0}},
		"owners": []any{map[string]any{"tag": "elarni-policy-client-a", "group": 0, "member": 0}},
	})
	if err != nil {
		t.Fatal(err)
	}
	padManifest := func(targetLen int) []byte {
		pad := targetLen - len(baseManifestBytes)
		if pad < 0 {
			t.Fatalf("base manifest %d exceeds targetLen %d", len(baseManifestBytes), targetLen)
		}
		out := make([]byte, 0, targetLen)
		out = append(out, baseManifestBytes[:len(baseManifestBytes)-1]...)
		out = append(out, bytes.Repeat([]byte(" "), pad)...)
		out = append(out, '}')
		if len(out) != targetLen {
			t.Fatalf("padded length = %d, want %d", len(out), targetLen)
		}
		return out
	}
	buildPayload := func(manifest []byte) []byte {
		cfgQuoted, _ := json.Marshal(policyConfig)
		var buf bytes.Buffer
		buf.Grow(len(cfgQuoted) + len(manifest) + 64)
		buf.WriteString(`{"configJSON":`)
		buf.Write(cfgQuoted)
		buf.WriteString(`,"policyManifest":`)
		buf.Write(manifest)
		buf.WriteByte('}')
		return buf.Bytes()
	}

	// 1. Exact MaxPolicyManifestBytes passes bounded zero-copy scan AND succeeds end-to-end via Invoke.
	exactPayload := buildPayload(padManifest(xray.MaxPolicyManifestBytes))
	req, hasManifest, err := decodeRunXrayFromJSONPayload(exactPayload)
	if err != nil || !hasManifest || len(req.PolicyManifest) != xray.MaxPolicyManifestBytes {
		t.Fatalf("exact boundary decode = (has=%v, len=%d, err=%v)", hasManifest, len(req.PolicyManifest), err)
	}
	pStart := uintptr(unsafe.Pointer(&exactPayload[0]))
	pEnd := pStart + uintptr(len(exactPayload))
	mStart := uintptr(unsafe.Pointer(&req.PolicyManifest[0]))
	if mStart < pStart || mStart >= pEnd {
		t.Fatal("exact boundary decode copied policyManifest instead of slicing payload zero-copy")
	}
	exactEnvelope := `{"apiVersion":1,"method":"runXrayFromJson","payload":` + string(exactPayload) + `}`
	var exactResp invokeResponse
	if err := json.Unmarshal([]byte(Invoke(exactEnvelope)), &exactResp); err != nil {
		t.Fatal(err)
	}
	if !exactResp.Success {
		t.Fatalf("exact MaxPolicyManifestBytes Invoke failed: %+v", exactResp)
	}
	if err := xray.StopXray(); err != nil {
		t.Fatal(err)
	}

	// 2. MaxPolicyManifestBytes + 1 is rejected immediately with ErrPolicyManifestOversized.
	overOnePayload := buildPayload(padManifest(xray.MaxPolicyManifestBytes + 1))
	if _, _, err := decodeRunXrayFromJSONPayload(overOnePayload); !stderrors.Is(err, xray.ErrPolicyManifestOversized) {
		t.Fatalf("MaxPolicyManifestBytes+1 decode err = %v, want ErrPolicyManifestOversized", err)
	}
	overOneEnvelope := `{"apiVersion":1,"method":"runXrayFromJson","payload":` + string(overOnePayload) + `}`
	var overOneResp invokeResponse
	if err := json.Unmarshal([]byte(Invoke(overOneEnvelope)), &overOneResp); err != nil {
		t.Fatal(err)
	}
	if overOneResp.Success || !strings.Contains(overOneResp.Err, "policy_manifest_oversized") {
		t.Fatalf("MaxPolicyManifestBytes+1 Invoke = %+v, want policy_manifest_oversized", overOneResp)
	}
	if xray.GetXrayState() || xray.ActivePolicySession() != nil {
		t.Fatal("oversized manifest left running state behind")
	}

	// 3. Multi-MiB policyManifest aborts during bounded scanning without copying the manifest.
	multiMiB := make([]byte, 0, 4*1024*1024+64)
	multiMiB = append(multiMiB, `{"policyManifest":{"version":1,"pad":"`...)
	multiMiB = append(multiMiB, bytes.Repeat([]byte("a"), 4*1024*1024)...)
	multiMiB = append(multiMiB, `"},"configJSON":"{}"}`...)
	if _, _, err := decodeRunXrayFromJSONPayload(multiMiB); !stderrors.Is(err, xray.ErrPolicyManifestOversized) {
		t.Fatalf("multi-MiB decode err = %v, want ErrPolicyManifestOversized", err)
	}
	if allocs := testing.AllocsPerRun(5, func() {
		_, _, _ = decodeRunXrayFromJSONPayload(multiMiB)
	}); allocs > 16 {
		t.Fatalf("multi-MiB oversized manifest triggered %v allocations (expected bounded constant overhead)", allocs)
	}
}

func startInvokeCONNECTResponder(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4096)
				n, err := c.Read(buf)
				if err != nil || n == 0 {
					return
				}
				if strings.HasPrefix(string(buf[:n]), "CONNECT ") {
					_, _ = c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
					n, err = c.Read(buf)
					if err != nil || n == 0 {
						return
					}
					_, _ = c.Write([]byte("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
				}
			}(conn)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func makeInvokeOrderedFallbackFixture(t *testing.T, portA, portB, portPrimary, portBackup int) (string, json.RawMessage) {
	t.Helper()
	cfg := map[string]any{
		"log":          map[string]any{"loglevel": "none"},
		"elarniPolicy": map[string]any{"version": 1, "revision": 1, "blockTag": "elarni-policy-block"},
		"outbounds": []any{
			map[string]any{"tag": "primary-fo", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": portPrimary}},
			map[string]any{"tag": "backup-fo", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": portBackup}},
			map[string]any{"tag": "elarni-policy-block", "protocol": "blackhole", "settings": map[string]any{}},
			map[string]any{"tag": "elarni-policy-fb-a", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": portA}},
			map[string]any{"tag": "elarni-policy-fb-b", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": portB}},
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"balancers": []any{
				map[string]any{"tag": "elarni-failover", "selector": []string{"elarni-exact:primary-fo", "elarni-exact:backup-fo"}},
				map[string]any{"tag": "elarni-policy-fb", "selector": []string{"elarni-exact:elarni-policy-block"}},
			},
			"rules": []any{
				map[string]any{"type": "field", "ruleTag": "elarni-rule-fb", "domain": []string{"full:fallback.test"}, "balancerTag": "elarni-policy-fb"},
				map[string]any{"type": "field", "network": "tcp,udp", "balancerTag": "elarni-failover"},
			},
		},
	}
	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(cfgBytes)
	manifest := map[string]any{
		"version":              1,
		"revision":             1,
		"configDigest":         hex.EncodeToString(sum[:]),
		"blockTag":             "elarni-policy-block",
		"requiresDefaultProxy": true,
		"groups": []any{
			map[string]any{
				"slot": 0, "balancer": "elarni-policy-fb", "strategy": "fallback",
				"members": []any{
					map[string]any{"slot": 0, "tag": "elarni-policy-fb-a", "prepared": true},
					map[string]any{"slot": 1, "tag": "elarni-policy-fb-b", "prepared": true},
				},
			},
		},
		"rules": []any{
			map[string]any{"slot": 0, "tags": []string{"elarni-rule-fb"}, "group": 0},
		},
		"owners": []any{
			map[string]any{"tag": "elarni-policy-fb-a", "group": 0, "member": 0},
			map[string]any{"tag": "elarni-policy-fb-b", "group": 0, "member": 1},
		},
	}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	return string(cfgBytes), manifestBytes
}

func waitInvokePolicyGroupReady(t *testing.T, groupSlot, wantActive int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var last xray.PolicyGroupsSnapshot
	for time.Now().Before(deadline) {
		resp, data := invokePolicyCall(t, "readPolicyGroups", map[string]any{})
		if resp.Success && json.Unmarshal(data, &last) == nil &&
			groupSlot < len(last.Groups) &&
			last.Groups[groupSlot].State == xray.PolicyGroupStateReady &&
			last.Groups[groupSlot].Active != nil &&
			*last.Groups[groupSlot].Active == wantActive {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for Invoke fallback group %d ready on member %d (last=%+v)", groupSlot, wantActive, last)
}

func TestInvokeRunXrayFromJSONActivatesPolicyFallback(t *testing.T) {
	withPolicyReleaseStage(t, "groups")
	t.Cleanup(func() { _ = xray.StopXray() })

	portA := startInvokeCONNECTResponder(t)
	portB := startInvokeCONNECTResponder(t)
	portPrimary := startInvokeCONNECTResponder(t)
	portBackup := startInvokeCONNECTResponder(t)
	cfg, manifest := makeInvokeOrderedFallbackFixture(t, portA, portB, portPrimary, portBackup)

	// 1. Explicit policyFallback activates ordered fallback automatically without a separate StartPolicyFallback call.
	startResp, _ := invokePolicyCall(t, "runXrayFromJson", map[string]any{
		"configJSON":     cfg,
		"policyManifest": manifest,
		"policyFallback": map[string]any{
			"targets": []any{map[string]any{"url": "http://probe.test/generate_204"}},
		},
	})
	if !startResp.Success {
		t.Fatalf("runXrayFromJson with explicit policyFallback failed: %+v", startResp)
	}
	waitInvokePolicyGroupReady(t, 0, 0)
	if err := xray.StopXray(); err != nil {
		t.Fatal(err)
	}

	// 2. Failover-derived targets activate ordered fallback automatically when policyFallback is omitted.
	derivedResp, _ := invokePolicyCall(t, "runXrayFromJson", map[string]any{
		"configJSON":     cfg,
		"policyManifest": manifest,
		"failover": map[string]any{
			"balancer": "elarni-failover",
			"members":  []string{"primary-fo", "backup-fo"},
			"targets":  []any{map[string]any{"url": "http://probe.test/generate_204"}},
		},
	})
	if !derivedResp.Success {
		t.Fatalf("runXrayFromJson with failover-derived fallback failed: %+v", derivedResp)
	}
	waitInvokePolicyGroupReady(t, 0, 0)
	if err := xray.StopXray(); err != nil {
		t.Fatal(err)
	}

	// 3. Invalid explicit policyFallback specs fail cleanly before starting the core (zero leaked core).
	badPayloads := map[string]string{
		"empty targets": fmt.Sprintf(`{"apiVersion":1,"method":"runXrayFromJson","payload":{"configJSON":%q,"policyManifest":%s,"policyFallback":{"targets":[]}}}`, cfg, manifest),
		"bad url":       fmt.Sprintf(`{"apiVersion":1,"method":"runXrayFromJson","payload":{"configJSON":%q,"policyManifest":%s,"policyFallback":{"targets":[{"url":"ftp://bad.test"}]}}}`, cfg, manifest),
		"unknown field": fmt.Sprintf(`{"apiVersion":1,"method":"runXrayFromJson","payload":{"configJSON":%q,"policyManifest":%s,"policyFallback":{"targets":[{"url":"http://probe.test/204"}],"extra":1}}}`, cfg, manifest),
		"explicit null": fmt.Sprintf(`{"apiVersion":1,"method":"runXrayFromJson","payload":{"configJSON":%q,"policyManifest":%s,"policyFallback":null}}`, cfg, manifest),
		"no manifest":   fmt.Sprintf(`{"apiVersion":1,"method":"runXrayFromJson","payload":{"configJSON":%q,"policyFallback":{"targets":[{"url":"http://probe.test/204"}]}}}`, `{"log":{"loglevel":"none"},"outbounds":[{"protocol":"freedom"}]}`),
	}
	for name, raw := range badPayloads {
		resp, _ := invokePolicyCallRaw(t, raw)
		if resp.Success || !strings.Contains(resp.Err, "policy_invalid") {
			t.Fatalf("invalid policyFallback (%s) = %+v, want policy_invalid", name, resp)
		}
		if xray.GetXrayState() || xray.ActivePolicySession() != nil {
			t.Fatalf("invalid policyFallback (%s) leaked running core/session", name)
		}
	}
}

func startInvokeDelayedCONNECTResponder(t *testing.T, delay time.Duration) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4096)
				n, err := c.Read(buf)
				if err != nil || n == 0 {
					return
				}
				if strings.HasPrefix(string(buf[:n]), "CONNECT ") {
					_, _ = c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
					n, err = c.Read(buf)
					if err != nil || n == 0 {
						return
					}
					if delay > 0 {
						time.Sleep(delay)
					}
					_, _ = c.Write([]byte("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
				}
			}(conn)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func makeInvokeURLTestFixture(t *testing.T, portA, portB, portPrimary, portBackup int) (string, json.RawMessage) {
	t.Helper()
	cfg := map[string]any{
		"log":          map[string]any{"loglevel": "none"},
		"elarniPolicy": map[string]any{"version": 1, "revision": 1, "blockTag": "elarni-policy-block"},
		"outbounds": []any{
			map[string]any{"tag": "primary-fo", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": portPrimary}},
			map[string]any{"tag": "backup-fo", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": portBackup}},
			map[string]any{"tag": "elarni-policy-block", "protocol": "blackhole", "settings": map[string]any{}},
			map[string]any{"tag": "elarni-policy-ut-a", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": portA}},
			map[string]any{"tag": "elarni-policy-ut-b", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": portB}},
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"balancers": []any{
				map[string]any{"tag": "elarni-failover", "selector": []string{"elarni-exact:primary-fo", "elarni-exact:backup-fo"}},
				map[string]any{"tag": "elarni-policy-ut", "selector": []string{"elarni-exact:elarni-policy-block"}},
			},
			"rules": []any{
				map[string]any{"type": "field", "ruleTag": "elarni-rule-ut", "domain": []string{"full:latency.test"}, "balancerTag": "elarni-policy-ut"},
				map[string]any{"type": "field", "network": "tcp,udp", "balancerTag": "elarni-failover"},
			},
		},
	}
	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(cfgBytes)
	manifest := map[string]any{
		"version":              1,
		"revision":             1,
		"configDigest":         hex.EncodeToString(sum[:]),
		"blockTag":             "elarni-policy-block",
		"requiresDefaultProxy": true,
		"groups": []any{
			map[string]any{
				"slot": 0, "balancer": "elarni-policy-ut", "strategy": "url-test",
				"members": []any{
					map[string]any{"slot": 0, "tag": "elarni-policy-ut-a", "prepared": true},
					map[string]any{"slot": 1, "tag": "elarni-policy-ut-b", "prepared": true},
				},
			},
		},
		"rules": []any{
			map[string]any{"slot": 0, "tags": []string{"elarni-rule-ut"}, "group": 0},
		},
		"owners": []any{
			map[string]any{"tag": "elarni-policy-ut-a", "group": 0, "member": 0},
			map[string]any{"tag": "elarni-policy-ut-b", "group": 0, "member": 1},
		},
	}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	return string(cfgBytes), manifestBytes
}

func TestInvokeRunXrayFromJSONActivatesPolicyLatency(t *testing.T) {
	withPolicyReleaseStage(t, "groups")
	t.Cleanup(func() { _ = xray.StopXray() })

	// Slot 0 is deliberately slower (80 ms) than slot 1 (0 ms) so url-test MUST pick slot 1!
	portSlowA := startInvokeDelayedCONNECTResponder(t, 80*time.Millisecond)
	portFastB := startInvokeCONNECTResponder(t)
	portPrimary := startInvokeCONNECTResponder(t)
	portBackup := startInvokeCONNECTResponder(t)
	cfg, manifest := makeInvokeURLTestFixture(t, portSlowA, portFastB, portPrimary, portBackup)

	// 1. Explicit policyLatency activates url-test automatically and picks faster slot 1.
	startResp, _ := invokePolicyCall(t, "runXrayFromJson", map[string]any{
		"configJSON":     cfg,
		"policyManifest": manifest,
		"policyLatency": map[string]any{
			"targets": []any{map[string]any{"url": "http://probe.test/generate_204"}},
		},
	})
	if !startResp.Success {
		t.Fatalf("runXrayFromJson with explicit policyLatency failed: %+v", startResp)
	}
	waitInvokePolicyGroupReady(t, 0, 1)
	if err := xray.StopXray(); err != nil {
		t.Fatal(err)
	}

	// 2. PolicyFallback-derived targets activate url-test automatically when policyLatency is omitted.
	fbDerivedResp, _ := invokePolicyCall(t, "runXrayFromJson", map[string]any{
		"configJSON":     cfg,
		"policyManifest": manifest,
		"policyFallback": map[string]any{
			"targets": []any{map[string]any{"url": "http://probe.test/generate_204"}},
		},
	})
	if !fbDerivedResp.Success {
		t.Fatalf("runXrayFromJson with policyFallback-derived latency failed: %+v", fbDerivedResp)
	}
	waitInvokePolicyGroupReady(t, 0, 1)
	if err := xray.StopXray(); err != nil {
		t.Fatal(err)
	}

	// 3. Failover-derived targets activate url-test automatically when both policyLatency and policyFallback are omitted.
	foDerivedResp, _ := invokePolicyCall(t, "runXrayFromJson", map[string]any{
		"configJSON":     cfg,
		"policyManifest": manifest,
		"failover": map[string]any{
			"balancer": "elarni-failover",
			"members":  []string{"primary-fo", "backup-fo"},
			"targets":  []any{map[string]any{"url": "http://probe.test/generate_204"}},
		},
	})
	if !foDerivedResp.Success {
		t.Fatalf("runXrayFromJson with failover-derived latency failed: %+v", foDerivedResp)
	}
	waitInvokePolicyGroupReady(t, 0, 1)
	if err := xray.StopXray(); err != nil {
		t.Fatal(err)
	}

	// 4. Without probe targets, url-test stays safely blocked on blackhole (PR 13/14 invariant).
	noProbeResp, _ := invokePolicyCall(t, "runXrayFromJson", map[string]any{
		"configJSON":     cfg,
		"policyManifest": manifest,
	})
	if !noProbeResp.Success {
		t.Fatalf("runXrayFromJson without probe targets failed: %+v", noProbeResp)
	}
	readResp, readData := invokePolicyCall(t, "readPolicyGroups", map[string]any{})
	var snap xray.PolicyGroupsSnapshot
	if !readResp.Success || json.Unmarshal(readData, &snap) != nil {
		t.Fatalf("readPolicyGroups failed: %+v", readResp)
	}
	if snap.Groups[0].State != xray.PolicyGroupStateBlocked || snap.Groups[0].Active != nil || snap.Groups[0].Reason != "unselected" {
		t.Fatalf("url-test without probe targets = %+v, want blocked/unselected", snap.Groups[0])
	}
	if err := xray.StopXray(); err != nil {
		t.Fatal(err)
	}

	// 5. Invalid explicit policyLatency specs fail cleanly before starting the core (zero leaked core).
	badPayloads := map[string]string{
		"empty targets": fmt.Sprintf(`{"apiVersion":1,"method":"runXrayFromJson","payload":{"configJSON":%q,"policyManifest":%s,"policyLatency":{"targets":[]}}}`, cfg, manifest),
		"bad url":       fmt.Sprintf(`{"apiVersion":1,"method":"runXrayFromJson","payload":{"configJSON":%q,"policyManifest":%s,"policyLatency":{"targets":[{"url":"ftp://bad.test"}]}}}`, cfg, manifest),
		"unknown field": fmt.Sprintf(`{"apiVersion":1,"method":"runXrayFromJson","payload":{"configJSON":%q,"policyManifest":%s,"policyLatency":{"targets":[{"url":"http://probe.test/204"}],"extra":1}}}`, cfg, manifest),
		"explicit null": fmt.Sprintf(`{"apiVersion":1,"method":"runXrayFromJson","payload":{"configJSON":%q,"policyManifest":%s,"policyLatency":null}}`, cfg, manifest),
		"no manifest":   fmt.Sprintf(`{"apiVersion":1,"method":"runXrayFromJson","payload":{"configJSON":%q,"policyLatency":{"targets":[{"url":"http://probe.test/204"}]}}}`, `{"log":{"loglevel":"none"},"outbounds":[{"protocol":"freedom"}]}`),
	}
	for name, raw := range badPayloads {
		resp, _ := invokePolicyCallRaw(t, raw)
		if resp.Success || !strings.Contains(resp.Err, "policy_invalid") {
			t.Fatalf("invalid policyLatency (%s) = %+v, want policy_invalid", name, resp)
		}
		if xray.GetXrayState() || xray.ActivePolicySession() != nil {
			t.Fatalf("invalid policyLatency (%s) leaked running core/session", name)
		}
	}
}

func TestInvokeImportClientProfilesCapabilityGatingAndConsent(t *testing.T) {
	// Base core capability vector keeps ClashGroupImport=0 and unset production stage fails closed to all zeros.
	if caps := xray.CurrentPolicyCapabilities(); caps.ClashGroupImport != 0 {
		t.Fatalf("CurrentPolicyCapabilities().ClashGroupImport = %d, want 0", caps.ClashGroupImport)
	}
	capResp, capData := invokePolicyCall(t, "policyCapabilities", map[string]any{})
	var caps xray.PolicyCapabilities
	if !capResp.Success || json.Unmarshal(capData, &caps) != nil || caps != (xray.PolicyCapabilities{}) {
		t.Fatalf("unset default policyCapabilities = %+v (%s), want all-zero legacy vector", capResp, capData)
	}

	callImport := func(payload map[string]any) (invokeResponse, json.RawMessage) {
		t.Helper()
		rawReq, err := json.Marshal(map[string]any{
			"apiVersion": 1,
			"method":     "importClientProfiles",
			"payload":    payload,
		})
		if err != nil {
			t.Fatal(err)
		}
		return invokePolicyCallRaw(t, string(rawReq))
	}

	const clashAuto = `proxies:
  - {name: one, type: socks5, server: 127.0.0.1, port: 1080}
  - {name: two, type: http, server: 127.0.0.1, port: 8080}
proxy-groups:
  - {name: AUTO, type: url-test, proxies: [one, two], interval: 300, tolerance: 50}
  - {name: FB, type: fallback, proxies: [one, two], interval: 120}
  - {name: PROXY, type: select, proxies: [AUTO, FB, DIRECT, REJECT]}
rules:
  - MATCH,PROXY
`
	const clashAutoWithURL = `proxies:
  - {name: one, type: socks5, server: 127.0.0.1, port: 1080}
  - {name: two, type: http, server: 127.0.0.1, port: 8080}
proxy-groups:
  - {name: AUTO, type: url-test, proxies: [one, two], url: "https://custom.probe.invalid/generate_204", interval: 300, tolerance: 50}
rules:
  - MATCH,AUTO
`
	const clashSelect = `proxies:
  - {name: one, type: socks5, server: 127.0.0.1, port: 1080}
proxy-groups:
  - {name: PROXY, type: select, proxies: [one, DIRECT]}
rules:
  - MATCH,PROXY
`
	const rawAutoJSON = `{"outbounds":[{"tag":"one","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":1080}]}},{"tag":"AUTO","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"AUTO","type":"url-test","options":["one"],"intervalSeconds":300,"toleranceMs":50}]}`

	// 1. Default (omitted) and explicit 0 reject automatic Clash groups and raw JSON automatic groups,
	//    while forged capability headers never escalate import capability.
	for name, payload := range map[string]map[string]any{
		"default omitted": {"text": clashAuto},
		"explicit zero":   {"text": clashAuto, "policyGroupImportVersion": 0},
		"forged headers": {
			"text": clashAuto,
			"headers": map[string]string{
				"policy-group-import-version":      "1",
				"x-policy-group-import-version":    "1",
				"clash-group-import":               "1",
				"allow-builtin-probe-substitution": "true",
			},
		},
		"raw json disabled": {"text": rawAutoJSON},
	} {
		resp, _ := callImport(payload)
		if resp.Success {
			t.Fatalf("disabled case %q unexpectedly succeeded: %+v", name, resp)
		}
	}
	// Existing select import still works identically when disabled (forged headers ignored cleanly).
	if resp, _ := callImport(map[string]any{
		"text":    clashSelect,
		"headers": map[string]string{"policy-group-import-version": "1", "profile-title": "Feed"},
	}); !resp.Success {
		t.Fatalf("select import with disabled gate failed: %+v", resp)
	}

	// 2. Unknown, negative, out-of-range, non-integer, null, duplicate, or miscased trusted options are rejected.
	for name, raw := range map[string]string{
		"negative":          `{"apiVersion":1,"method":"importClientProfiles","payload":{"text":"socks://127.0.0.1:1080","policyGroupImportVersion":-1}}`,
		"out of range":      `{"apiVersion":1,"method":"importClientProfiles","payload":{"text":"socks://127.0.0.1:1080","policyGroupImportVersion":2}}`,
		"float":             `{"apiVersion":1,"method":"importClientProfiles","payload":{"text":"socks://127.0.0.1:1080","policyGroupImportVersion":1.0}}`,
		"string":            `{"apiVersion":1,"method":"importClientProfiles","payload":{"text":"socks://127.0.0.1:1080","policyGroupImportVersion":"1"}}`,
		"null version":      `{"apiVersion":1,"method":"importClientProfiles","payload":{"text":"socks://127.0.0.1:1080","policyGroupImportVersion":null}}`,
		"duplicate version": `{"apiVersion":1,"method":"importClientProfiles","payload":{"text":"socks://127.0.0.1:1080","policyGroupImportVersion":0,"policyGroupImportVersion":1}}`,
		"miscased version":  `{"apiVersion":1,"method":"importClientProfiles","payload":{"text":"socks://127.0.0.1:1080","PolicyGroupImportVersion":1}}`,
		"unknown field":     `{"apiVersion":1,"method":"importClientProfiles","payload":{"text":"socks://127.0.0.1:1080","clashGroupImport":1}}`,
		"non-bool consent":  `{"apiVersion":1,"method":"importClientProfiles","payload":{"text":"socks://127.0.0.1:1080","policyGroupImportVersion":1,"allowBuiltinProbeSubstitution":"true"}}`,
		"null consent":      `{"apiVersion":1,"method":"importClientProfiles","payload":{"text":"socks://127.0.0.1:1080","policyGroupImportVersion":1,"allowBuiltinProbeSubstitution":null}}`,
	} {
		resp, _ := invokePolicyCallRaw(t, raw)
		if resp.Success {
			t.Fatalf("invalid payload %q unexpectedly succeeded: %+v", name, resp)
		}
	}

	// Default unset/legacy stage rejects explicit policyGroupImportVersion=1 fail-closed.
	if resp, _ := callImport(map[string]any{"text": clashAuto, "policyGroupImportVersion": 1}); resp.Success {
		t.Fatalf("unset default stage unexpectedly accepted policyGroupImportVersion=1: %+v", resp)
	}

	// 3. Groups build stage with enabled (1) accepts supported automatic Clash YAML and raw JSON DTOs.
	withPolicyReleaseStage(t, "groups")
	resp, data := callImport(map[string]any{"text": clashAuto, "policyGroupImportVersion": 1})
	if !resp.Success {
		t.Fatalf("enabled Clash auto import failed: %+v", resp)
	}
	var imported struct {
		Profiles                []share.ClientProfile `json:"profiles"`
		BuiltinProbeSubstituted bool                  `json:"builtinProbeSubstituted"`
		Provider                *share.ProviderReply  `json:"provider"`
	}
	if err := json.Unmarshal(data, &imported); err != nil || len(imported.Profiles) != 1 || imported.BuiltinProbeSubstituted {
		t.Fatalf("unexpected enabled import data: %s (%v)", data, err)
	}
	if resp, _ := callImport(map[string]any{"text": rawAutoJSON, "policyGroupImportVersion": 1}); !resp.Success {
		t.Fatalf("enabled raw JSON auto import failed: %+v", resp)
	}

	// 4. Custom probe URL requires explicit trusted consent (headers cannot grant consent).
	for name, payload := range map[string]map[string]any{
		"no consent": {"text": clashAutoWithURL, "policyGroupImportVersion": 1},
		"forged consent header": {
			"text":                     clashAutoWithURL,
			"policyGroupImportVersion": 1,
			"headers":                  map[string]string{"allow-builtin-probe-substitution": "1"},
		},
	} {
		resp, _ := callImport(payload)
		if resp.Success || !strings.Contains(resp.Err, "clash_probe_url_consent_required") || strings.Contains(resp.Err, "custom.probe.invalid") {
			t.Fatalf("%s = %+v, want clash_probe_url_consent_required without leaking URL", name, resp)
		}
	}

	// With explicit trusted consent, provider URL is stripped completely and reported via notice.
	resp, data = callImport(map[string]any{
		"text":                          clashAutoWithURL,
		"policyGroupImportVersion":      1,
		"allowBuiltinProbeSubstitution": true,
		"headers":                       map[string]string{"profile-title": "Sub"},
	})
	if !resp.Success {
		t.Fatalf("consented custom probe URL import failed: %+v", resp)
	}
	if strings.Contains(string(data), "custom.probe.invalid") {
		t.Fatalf("provider custom probe URL leaked into imported config: %s", data)
	}
	imported = struct {
		Profiles                []share.ClientProfile `json:"profiles"`
		BuiltinProbeSubstituted bool                  `json:"builtinProbeSubstituted"`
		Provider                *share.ProviderReply  `json:"provider"`
	}{}
	if err := json.Unmarshal(data, &imported); err != nil || !imported.BuiltinProbeSubstituted ||
		imported.Provider == nil || !slices.Contains(imported.Provider.Notices, "builtin_probe_substituted") {
		t.Fatalf("expected builtinProbeSubstituted notice, got %s (%v)", data, err)
	}

	// 5. Forged capabilities inside YAML or raw JSON are rejected even when version=1.
	for name, text := range map[string]string{
		"yaml top-level cap":  "policyGroupImportVersion: 1\n" + clashSelect,
		"yaml consent field":  "allowBuiltinProbeSubstitution: true\n" + clashSelect,
		"json cap field":      `{"policyGroupImportVersion":1,"outbounds":[{"tag":"p","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":1080}]}}]}`,
		"json consent field":  `{"allowBuiltinProbeSubstitution":true,"outbounds":[{"tag":"p","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":1080}]}}]}`,
		"json clashCap field": `{"clashGroupImport":1,"outbounds":[{"tag":"p","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":1080}]}}]}`,
	} {
		for _, ver := range []int{0, 1} {
			if resp, _ := callImport(map[string]any{"text": text, "policyGroupImportVersion": ver}); resp.Success {
				t.Fatalf("forged %s (v=%d) unexpectedly succeeded: %+v", name, ver, resp)
			}
		}
	}
}

func TestInvokeImportClientProfilesRejectsDuplicateAndAmbiguousOuterEnvelope(t *testing.T) {
	const clashAutoWithURL = "proxies:\n  - {name: one, type: socks5, server: 127.0.0.1, port: 1080}\nproxy-groups:\n  - {name: AUTO, type: url-test, proxies: [one], url: \"https://custom.probe.invalid/204\", interval: 300}\nrules:\n  - MATCH,AUTO\n"
	textJSON, err := json.Marshal(clashAutoWithURL)
	if err != nil {
		t.Fatal(err)
	}
	lowPayload := `{"text":` + string(textJSON) + `,"policyGroupImportVersion":0,"allowBuiltinProbeSubstitution":false}`
	highPayload := `{"text":` + string(textJSON) + `,"policyGroupImportVersion":1,"allowBuiltinProbeSubstitution":true}`

	// Finding 3A: duplicate/case-folded/ambiguous outer envelope keys on importClientProfiles must be rejected.
	for name, raw := range map[string]string{
		"duplicate payload":        `{"apiVersion":1,"method":"importClientProfiles","payload":` + lowPayload + `,"payload":` + highPayload + `}`,
		"case-folded Payload":      `{"apiVersion":1,"method":"importClientProfiles","payload":` + lowPayload + `,"Payload":` + highPayload + `}`,
		"escaped method dup":       `{"apiVersion":1,"method":"\u0069mportClientProfiles","payload":` + lowPayload + `,"Payload":` + highPayload + `}`,
		"duplicate method":         `{"apiVersion":1,"method":"getFreePorts","method":"importClientProfiles","payload":` + highPayload + `}`,
		"case-folded Method":       `{"apiVersion":1,"Method":"importClientProfiles","payload":` + highPayload + `}`,
		"duplicate apiVersion":     `{"apiVersion":1,"apiVersion":1,"method":"importClientProfiles","payload":` + highPayload + `}`,
		"unknown outer key":        `{"apiVersion":1,"method":"importClientProfiles","extra":true,"payload":` + highPayload + `}`,
		"trailing envelope tokens": `{"apiVersion":1,"method":"importClientProfiles","payload":` + highPayload + `} {}`,
		"non-int apiVersion":       `{"apiVersion":1.0,"method":"importClientProfiles","payload":` + highPayload + `}`,
	} {
		resp, _ := invokePolicyCallRaw(t, raw)
		if resp.Success {
			t.Fatalf("outer envelope case %q unexpectedly succeeded: %+v", name, resp)
		}
	}

	// Positive controls: omitted apiVersion and apiVersion=1 still work; apiVersion=2 reports unsupported apiVersion.
	validText := `{"text":"socks://127.0.0.1:1080"}`
	if resp, _ := invokePolicyCallRaw(t, `{"method":"importClientProfiles","payload":`+validText+`}`); !resp.Success {
		t.Fatalf("importClientProfiles without apiVersion failed: %+v", resp)
	}
	if resp, _ := invokePolicyCallRaw(t, `{"apiVersion":1,"method":"importClientProfiles","payload":`+validText+`}`); !resp.Success {
		t.Fatalf("importClientProfiles with apiVersion=1 failed: %+v", resp)
	}
	if resp, _ := invokePolicyCallRaw(t, `{"apiVersion":2,"method":"importClientProfiles","payload":`+validText+`}`); resp.Success || !strings.Contains(resp.Err, "unsupported apiVersion") {
		t.Fatalf("importClientProfiles with apiVersion=2 = %+v, want unsupported apiVersion", resp)
	}
}

func TestInvokeCatalogBackupV2ContractAndHardening(t *testing.T) {
	// Hard invariant: ClashGroupImport stays 0.
	if caps := xray.CurrentPolicyCapabilities(); caps.ClashGroupImport != 0 {
		t.Fatalf("ClashGroupImport = %d, want 0", caps.ClashGroupImport)
	}
	fixtureBytes, err := os.ReadFile(filepath.Join("..", "..", "native", "elarni-domain", "tests", "fixtures", "policy_backup.json"))
	if err != nil {
		t.Fatalf("read policy_backup.json: %v", err)
	}
	var fixture struct {
		ExportInput        json.RawMessage             `json:"exportInput"`
		ForbiddenSentinels []string                    `json:"forbiddenSentinels"`
		ExpectedExcluded   share.BackupExclusionCounts `json:"expectedExcluded"`
	}
	if err := json.Unmarshal(fixtureBytes, &fixture); err != nil {
		t.Fatal(err)
	}
	const password = "invoke-secret-backup-pass-123"
	callBackup := func(method LibXrayMethod, payload map[string]any) (invokeResponse, json.RawMessage) {
		raw, _ := json.Marshal(map[string]any{"apiVersion": 1, "method": method, "payload": payload})
		return invokePolicyCallRaw(t, string(raw))
	}

	// 1. sanitizeCatalogBackupV2 returns normalized catalog + local exclusion counts.
	resp, data := callBackup(LibXrayMethodSanitizeCatalogBackupV2, map[string]any{"catalog": fixture.ExportInput})
	if !resp.Success {
		t.Fatalf("sanitizeCatalogBackupV2 failed: %+v", resp)
	}
	var sanReply struct {
		Version  int                         `json:"version"`
		Catalog  json.RawMessage             `json:"catalog"`
		Excluded share.BackupExclusionCounts `json:"excluded"`
	}
	if err := json.Unmarshal(data, &sanReply); err != nil || sanReply.Version != 2 || sanReply.Excluded != fixture.ExpectedExcluded {
		t.Fatalf("sanitizeCatalogBackupV2 unexpected reply: %s (%v)", data, err)
	}
	for _, s := range fixture.ForbiddenSentinels {
		if strings.Contains(string(sanReply.Catalog), s) {
			t.Fatalf("sanitizeCatalogBackupV2 catalog leaked %q", s)
		}
	}

	// 2. sealCatalogBackupV2 ALWAYS enforces source eligibility sanitization (no sanitize bypass flag).
	resp, data = callBackup(LibXrayMethodSealCatalogBackupV2, map[string]any{"catalog": fixture.ExportInput, "password": password})
	if !resp.Success {
		t.Fatalf("sealCatalogBackupV2 failed: %+v", resp)
	}
	var sealed share.SealedCatalogBackupV2
	if err := json.Unmarshal(data, &sealed); err != nil || sealed.Version != 2 || sealed.Excluded == nil || *sealed.Excluded != fixture.ExpectedExcluded {
		t.Fatalf("sealCatalogBackupV2 unexpected reply: %s (%v)", data, err)
	}
	// Passing sanitize:false (or any sanitize flag) must be rejected; unconfirmed remote sub must always be excluded.
	if bypassResp, _ := callBackup(LibXrayMethodSealCatalogBackupV2, map[string]any{"catalog": fixture.ExportInput, "password": password, "sanitize": false}); bypassResp.Success {
		t.Fatalf("sealCatalogBackupV2 accepted sanitize:false bypass: %+v", bypassResp)
	}
	unconfirmedCat := json.RawMessage(`{"version":2,"subscriptions":[{"id":"sub-unc","name":"Unc","url":"https://unconfirmed-invoke.invalid/tok","nodes":[]}],"routes":[],"assignments":{},"policyGroups":[]}`)
	uncResp, uncData := callBackup(LibXrayMethodSealCatalogBackupV2, map[string]any{"catalog": unconfirmedCat, "password": password})
	var uncSealed share.SealedCatalogBackupV2
	if !uncResp.Success || json.Unmarshal(uncData, &uncSealed) != nil || uncSealed.Excluded == nil || uncSealed.Excluded.UnconfirmedSources != 1 {
		t.Fatalf("sealCatalogBackupV2 did not exclude unconfirmed source by default: %+v %s", uncResp, uncData)
	}
	openedUnc, err := share.OpenCatalogBackupV2(uncSealed.Text, password, share.BackupOptions{})
	if err != nil || len(openedUnc.Subscriptions) != 0 {
		t.Fatalf("unconfirmed source survived default sealCatalogBackupV2: %+v %v", openedUnc, err)
	}
	// Legacy v1 openCatalogBackup rejects v2 ciphertext without leaking secrets.
	if v1Resp, _ := callBackup("openCatalogBackup", map[string]any{"text": sealed.Text, "password": password}); v1Resp.Success || strings.Contains(v1Resp.Err, password) {
		t.Fatalf("v1 openCatalogBackup unexpectedly accepted v2 or leaked password: %+v", v1Resp)
	}
	// v2 openCatalogBackupV2 with remapIds=true allocates fresh IDs and reports repair summary.
	resp, data = callBackup(LibXrayMethodOpenCatalogBackupV2, map[string]any{"text": sealed.Text, "password": password, "remapIds": true})
	if !resp.Success {
		t.Fatalf("openCatalogBackupV2(remapIds=true) failed: %+v", resp)
	}
	var restored struct {
		Version int                       `json:"version"`
		Catalog share.CatalogBackupV2     `json:"catalog"`
		Remap   share.BackupIDRemap       `json:"remap"`
		Repair  share.BackupRepairSummary `json:"repair"`
	}
	if err := json.Unmarshal(data, &restored); err != nil || restored.Version != 2 ||
		restored.Repair != (share.BackupRepairSummary{UnavailableTargets: 2, BlockedManualGroups: 1, EmptyGroups: 1}) ||
		restored.Remap.Subscriptions["sub-eligible"] == "sub-eligible" || restored.Remap.Subscriptions["sub-eligible"] == "" {
		t.Fatalf("openCatalogBackupV2 remap unexpected: %s (%v)", data, err)
	}
	// validateCatalogBackupV2 with already-normalized catalog succeeds with & without remapIds.
	if resp, _ := callBackup(LibXrayMethodValidateCatalogBackupV2, map[string]any{"catalog": sanReply.Catalog, "remapIds": true}); !resp.Success {
		t.Fatalf("validateCatalogBackupV2(remapIds=true) failed: %+v", resp)
	}

	// 3. v1 backward compatibility: sealCatalogBackup -> openCatalogBackupV2 opens v1, rejects remapIds on v1.
	const v1Raw = `{"version":1,"subscriptions":[{"id":"s1","name":"V1","nodes":[]}],"routes":[],"assignments":{}}`
	v1SealResp, v1SealData := callBackup("sealCatalogBackup", map[string]any{"catalog": json.RawMessage(v1Raw), "password": password})
	if !v1SealResp.Success {
		t.Fatalf("v1 sealCatalogBackup failed: %+v", v1SealResp)
	}
	var v1Sealed struct{ Text string }
	_ = json.Unmarshal(v1SealData, &v1Sealed)
	if resp, data := callBackup(LibXrayMethodOpenCatalogBackupV2, map[string]any{"text": v1Sealed.Text, "password": password}); !resp.Success || !strings.Contains(string(data), `"version":1`) {
		t.Fatalf("openCatalogBackupV2 failed on v1: %+v %s", resp, data)
	}
	if resp, _ := callBackup(LibXrayMethodOpenCatalogBackupV2, map[string]any{"text": v1Sealed.Text, "password": password, "remapIds": true}); resp.Success {
		t.Fatalf("openCatalogBackupV2 accepted remapIds on v1: %+v", resp)
	}

	// 4. F7 capability gating & error redaction (never leak password/secret URL in errors).
	autoCat := json.RawMessage(`{"version":2,"subscriptions":[{"id":"s1","name":"S","nodes":[{"id":"n1","name":"N","format":"xrayProfile","config":{"outbounds":[{"tag":"one","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":1080}]}},{"tag":"AUTO","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"AUTO","type":"url-test","options":["one"],"intervalSeconds":300,"toleranceMs":50}]}}]}],"routes":[],"assignments":{},"policyGroups":[]}`)
	if resp, _ := callBackup(LibXrayMethodValidateCatalogBackupV2, map[string]any{"catalog": autoCat}); resp.Success || !strings.Contains(resp.Err, "elarniGroups") {
		t.Fatalf("auto elarniGroups v=0 via Invoke: %+v", resp)
	}
	if resp, _ := callBackup(LibXrayMethodValidateCatalogBackupV2, map[string]any{"catalog": autoCat, "policyGroupImportVersion": 1}); resp.Success {
		t.Fatalf("unset default stage unexpectedly accepted auto elarniGroups v=1: %+v", resp)
	}
	withPolicyReleaseStage(t, "groups")
	if resp, _ := callBackup(LibXrayMethodValidateCatalogBackupV2, map[string]any{"catalog": autoCat, "policyGroupImportVersion": 1}); !resp.Success {
		t.Fatalf("auto elarniGroups v=1 via Invoke failed: %+v", resp)
	}
	if resp, _ := callBackup(LibXrayMethodValidateCatalogBackupV2, map[string]any{"catalog": autoCat, "policyGroupImportVersion": 2}); resp.Success || !strings.Contains(resp.Err, "unsupported policyGroupImportVersion") {
		t.Fatalf("bad policyGroupImportVersion=2 via Invoke: %+v", resp)
	}
	if resp, _ := callBackup(LibXrayMethodOpenCatalogBackupV2, map[string]any{"text": sealed.Text, "password": "wrong-super-secret-pass"}); resp.Success || strings.Contains(resp.Err, "wrong-super-secret-pass") {
		t.Fatalf("wrong password accepted or leaked: %+v", resp)
	}

	// 5. Strict outer & inner duplicate/case-folded/Unicode-folded keys and unsupported apiVersion rejected.
	minimalV2 := `{"version":2,"subscriptions":[],"routes":[],"assignments":{},"policyGroups":[]}`
	for name, raw := range map[string]string{
		"outer dup payload":  `{"apiVersion":1,"method":"validateCatalogBackupV2","payload":{"catalog":` + minimalV2 + `},"Payload":{"catalog":` + minimalV2 + `}}`,
		"inner dup catalog":  `{"apiVersion":1,"method":"validateCatalogBackupV2","payload":{"catalog":` + minimalV2 + `,"Catalog":` + minimalV2 + `}}`,
		"inner unicode fold": `{"apiVersion":1,"method":"validateCatalogBackupV2","payload":{"catalog":` + minimalV2 + `,"remapId\u017f":true}}`,
		"unknown field":      `{"apiVersion":1,"method":"validateCatalogBackupV2","payload":{"catalog":` + minimalV2 + `,"extra":1}}`,
		"apiVersion 2":       `{"apiVersion":2,"method":"validateCatalogBackupV2","payload":{"catalog":` + minimalV2 + `}}`,
	} {
		if resp, _ := invokePolicyCallRaw(t, raw); resp.Success {
			t.Fatalf("strict envelope case %q unexpectedly succeeded: %+v", name, resp)
		}
	}

	// 6. Oversized >8 MiB catalog rejected cleanly via zero-copy scanner.
	hugeReq := `{"apiVersion":1,"method":"validateCatalogBackupV2","payload":{"catalog":{"version":2,"subscriptions":[{"id":"s1","name":"` + strings.Repeat("a", 8*1024*1024+16) + `","nodes":[]}],"routes":[],"assignments":{},"policyGroups":[]}}}`
	if resp, _ := invokePolicyCallRaw(t, hugeReq); resp.Success {
		t.Fatalf("oversized >8 MiB catalog accepted: %+v", resp)
	}
}

func TestInvokeRunXrayFromJSONQualifiesFailoverBeforePolicyControllers(t *testing.T) {
	withPolicyReleaseStage(t, "groups")
	t.Cleanup(func() { _ = xray.StopXray() })

	var policyProbes atomic.Int32
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			policyProbes.Add(1)
			_ = conn.Close()
		}
	}()
	probePort := ln.Addr().(*net.TCPAddr).Port

	// Both reserve failover members are closed blackholes (Missing), so StartFailover fails
	// immediately with ErrFailoverNoServer before PolicyFallback / PolicyLatency may start.
	cfg := map[string]any{
		"log":          map[string]any{"loglevel": "none"},
		"elarniPolicy": map[string]any{"version": 1, "revision": 1, "blockTag": "elarni-policy-block"},
		"outbounds": []any{
			map[string]any{"tag": "primary-fo", "protocol": "blackhole", "settings": map[string]any{}},
			map[string]any{"tag": "backup-fo", "protocol": "blackhole", "settings": map[string]any{}},
			map[string]any{"tag": "elarni-policy-block", "protocol": "blackhole", "settings": map[string]any{}},
			map[string]any{"tag": "elarni-policy-fb-a", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": probePort}},
			map[string]any{"tag": "elarni-policy-ut-a", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": probePort}},
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"balancers": []any{
				map[string]any{"tag": "elarni-failover", "selector": []string{"elarni-exact:primary-fo", "elarni-exact:backup-fo"}},
				map[string]any{"tag": "elarni-policy-fb", "selector": []string{"elarni-exact:elarni-policy-block"}},
				map[string]any{"tag": "elarni-policy-ut", "selector": []string{"elarni-exact:elarni-policy-block"}},
			},
			"rules": []any{
				map[string]any{"type": "field", "ruleTag": "elarni-rule-fb", "domain": []string{"full:fb.test"}, "balancerTag": "elarni-policy-fb"},
				map[string]any{"type": "field", "ruleTag": "elarni-rule-ut", "domain": []string{"full:ut.test"}, "balancerTag": "elarni-policy-ut"},
				map[string]any{"type": "field", "network": "tcp,udp", "balancerTag": "elarni-failover"},
			},
		},
	}
	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(cfgBytes)
	manifest := map[string]any{
		"version":              1,
		"revision":             1,
		"configDigest":         hex.EncodeToString(sum[:]),
		"blockTag":             "elarni-policy-block",
		"requiresDefaultProxy": true,
		"groups": []any{
			map[string]any{
				"slot": 0, "balancer": "elarni-policy-fb", "strategy": "fallback",
				"members": []any{map[string]any{"slot": 0, "tag": "elarni-policy-fb-a", "prepared": true}},
			},
			map[string]any{
				"slot": 1, "balancer": "elarni-policy-ut", "strategy": "url-test",
				"members": []any{map[string]any{"slot": 0, "tag": "elarni-policy-ut-a", "prepared": true}},
			},
		},
		"rules": []any{
			map[string]any{"slot": 0, "tags": []string{"elarni-rule-fb"}, "group": 0},
			map[string]any{"slot": 1, "tags": []string{"elarni-rule-ut"}, "group": 1},
		},
		"owners": []any{
			map[string]any{"tag": "elarni-policy-fb-a", "group": 0, "member": 0},
			map[string]any{"tag": "elarni-policy-ut-a", "group": 1, "member": 0},
		},
	}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}

	resp, _ := invokePolicyCall(t, "runXrayFromJson", map[string]any{
		"configJSON":     string(cfgBytes),
		"policyManifest": json.RawMessage(manifestBytes),
		"failover": map[string]any{
			"balancer":  "elarni-failover",
			"members":   []string{"primary-fo", "backup-fo"},
			"reserve":   []string{"backup-fo"},
			"missing":   []string{"primary-fo", "backup-fo"},
			"targets":   []any{map[string]any{"url": "https://probe.test/204", "expectedStatus": 204}},
			"transfers": []any{map[string]any{"url": "https://probe.test/big"}},
		},
		"policyFallback": map[string]any{
			"targets": []any{map[string]any{"url": "http://probe.test/204"}},
		},
		"policyLatency": map[string]any{
			"targets": []any{map[string]any{"url": "http://probe.test/204"}},
		},
	})
	if resp.Success || resp.Err != "connection_failed" {
		t.Fatalf("runXrayFromJson with missing reserve failover = %+v, want connection_failed", resp)
	}
	if xray.GetXrayState() {
		t.Fatal("core remained running after failed reserve failover start")
	}
	if got := policyProbes.Load(); got != 0 {
		t.Fatalf("policy controllers emitted %d probe(s) despite failed reserve failover startup, want 0", got)
	}
}
