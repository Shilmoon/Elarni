package libXray

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/libxray/xray"
)

// A lowest-latency round measured each server with three probes, three handshakes to it within
// a second. With samples the probe times its requests over one connection after a warm-up
// request and gives their median.
func TestPingSamplesTimeOneConnection(t *testing.T) {
	hold := []time.Duration{0, 70 * time.Millisecond, 10 * time.Millisecond, 40 * time.Millisecond}
	var requests, connections atomic.Int32
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if n := int(requests.Add(1)); n <= len(hold) {
			time.Sleep(hold[n-1])
		}
		w.WriteHeader(http.StatusNoContent)
	}), ConnState: func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}}
	go server.Serve(listener)
	defer server.Close()
	reserved, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	socks := reserved.Addr().(*net.TCPAddr).Port
	_ = reserved.Close()
	freedom := `{"protocol":"freedom","settings":{"finalRules":[{"action":"allow","ip":["127.0.0.1/32"]}]}}`
	type reply struct {
		Success bool                       `json:"success"`
		Error   string                     `json:"error"`
		Data    map[string]json.RawMessage `json:"data"`
	}
	ping := func(extra map[string]any) reply {
		t.Helper()
		requests.Store(0)
		connections.Store(0)
		request := map[string]any{"configJSON": fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"socks"}],"outbounds":[%s]}`, socks, freedom),
			"proxy": fmt.Sprintf("socks5://127.0.0.1:%d", socks), "url": "http://" + listener.Addr().String() + "/", "timeout": 5,
			"method": "GET", "mode": "default", "expectedStatus": 204, "expectedBody": ""}
		for key, value := range extra {
			if value == nil {
				delete(request, key)
			} else {
				request[key] = value
			}
		}
		payload, _ := json.Marshal(request)
		var response reply
		if err := json.Unmarshal([]byte(invokePing(payload)), &response); err != nil {
			t.Fatal(err)
		}
		return response
	}
	keys := func(data map[string]json.RawMessage) []string {
		names := make([]string, 0, len(data))
		for name := range data {
			names = append(names, name)
		}
		slices.Sort(names)
		return names
	}
	sampled := func(path string, response reply) {
		t.Helper()
		if !response.Success {
			t.Fatalf("%s: three samples failed: %q", path, response.Error)
		}
		if n := connections.Load(); n != 1 {
			t.Errorf("%s: three samples opened %d connections to the target, want 1", path, n)
		}
		if n := requests.Load(); n != 4 {
			t.Errorf("%s: three samples sent %d requests, want a warm-up and 3", path, n)
		}
		var delay int64
		var delays []int64
		if json.Unmarshal(response.Data["delay"], &delay) != nil || json.Unmarshal(response.Data["delays"], &delays) != nil || len(delays) != 3 {
			t.Fatalf("%s: reply %v has no delay and three delays", path, keys(response.Data))
		}
		for i, d := range delays {
			if d < hold[i+1].Milliseconds() {
				t.Errorf("%s: sample %d took %d ms, its request was held %v: delays %v out of order", path, i+1, d, hold[i+1], delays)
			}
		}
		sorted := slices.Clone(delays)
		slices.Sort(sorted)
		if delay != sorted[1] {
			t.Errorf("%s: delay %d of samples %v, want their median %d", path, delay, delays, sorted[1])
		}
	}

	sampled("probe core", ping(map[string]any{"samples": 3}))
	for _, samples := range []int{6, -1} {
		if response := ping(map[string]any{"samples": samples}); response.Success || response.Error != "invalid_response_contract" {
			t.Errorf("samples %d: %+v", samples, response)
		}
	}
	// Without samples the probe and its reply stay as they were: one request, no delays.
	for _, samples := range []any{nil, 0} {
		response := ping(map[string]any{"samples": samples})
		if names := keys(response.Data); !response.Success || !slices.Equal(names, []string{"delay", "diagnostics"}) || requests.Load() != 1 {
			t.Errorf("samples %v: %v %q, reply %v, %d requests", samples, response.Success, response.Error, names, requests.Load())
		}
	}

	if err := xray.RunXrayFromJSON(`{"outbounds":[` + freedom + `]}`); err != nil {
		t.Fatal(err)
	}
	defer xray.StopXray()
	running := map[string]any{"runningCore": true, "configJSON": nil, "proxy": nil, "mode": nil}
	sampled("running core", ping(map[string]any{"runningCore": true, "configJSON": nil, "proxy": nil, "mode": nil, "samples": 3}))
	response := ping(running)
	if names := keys(response.Data); !response.Success || !slices.Equal(names, []string{"delay"}) || requests.Load() != 1 {
		t.Errorf("running core without samples: %v %q, reply %v, %d requests", response.Success, response.Error, names, requests.Load())
	}
}

// Three probes of a server gave each request its own timeout. One sampled probe makes a warm-up
// and n timed requests: each keeps the timeout, and the whole probe, a temporary core's start
// included, gets timeout times n+1, so a slow server that answers every request in time passes.
func TestPingSamplesKeepTheTimeoutForEachRequest(t *testing.T) {
	var hold atomic.Int64
	var requests atomic.Int32
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	slow := 400 * time.Millisecond
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := requests.Add(1)
		delay := slow
		if int64(n) == hold.Load() {
			delay = 1500 * time.Millisecond // past the 1 s timeout of one request
		}
		time.Sleep(delay)
		w.WriteHeader(http.StatusNoContent)
	})}
	go server.Serve(listener)
	defer server.Close()
	freedom := `{"protocol":"freedom","settings":{"finalRules":[{"action":"allow","ip":["127.0.0.1/32"]}]}}`
	type reply struct {
		Success bool                       `json:"success"`
		Error   string                     `json:"error"`
		Data    map[string]json.RawMessage `json:"data"`
	}
	probeCore := func() map[string]any {
		reserved, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		socks := reserved.Addr().(*net.TCPAddr).Port
		_ = reserved.Close()
		return map[string]any{"configJSON": fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"socks"}],"outbounds":[%s]}`, socks, freedom),
			"proxy": fmt.Sprintf("socks5://127.0.0.1:%d", socks)}
	}
	ping := func(path map[string]any, operation string) reply {
		t.Helper()
		requests.Store(0)
		request := map[string]any{"url": "http://" + listener.Addr().String() + "/", "timeout": 1, "samples": 3,
			"method": "GET", "mode": "default", "expectedStatus": 204, "expectedBody": ""}
		for key, value := range path {
			request[key] = value
		}
		if operation != "" {
			request["operationId"] = operation
			prepared, _ := json.Marshal(request)
			var admitted reply
			if json.Unmarshal([]byte(invokeProbeOperation(LibXrayMethodPrepareProbe, prepared)), &admitted) != nil || !admitted.Success {
				t.Fatalf("prepareProbe refused a sampled probe: %+v", admitted)
			}
			defer invokeProbeOperation(LibXrayMethodReleaseProbe, prepared)
		}
		payload, _ := json.Marshal(request)
		var response reply
		if err := json.Unmarshal([]byte(invokePing(payload)), &response); err != nil {
			t.Fatal(err)
		}
		return response
	}
	passed := func(name string, response reply) {
		t.Helper()
		var delays []int64
		if !response.Success || json.Unmarshal(response.Data["delays"], &delays) != nil || len(delays) != 3 {
			t.Errorf("%s: a server answering each request in %v failed a 1 s sampled probe: %q, %d requests", name, slow, response.Error, requests.Load())
		}
	}

	passed("probe core", ping(probeCore(), ""))
	passed("prepared probe core", ping(probeCore(), "00000000-0000-4000-8000-00000000a001"))
	passed("packet path", ping(map[string]any{"packetPath": true}, ""))
	passed("prepared packet path", ping(map[string]any{"packetPath": true}, "00000000-0000-4000-8000-00000000a002"))
	// One request past its own timeout still fails the probe.
	hold.Store(3)
	if response := ping(probeCore(), ""); response.Success {
		t.Errorf("a sample held past the timeout passed: %+v", response)
	}
	hold.Store(0)

	if err := xray.RunXrayFromJSON(`{"outbounds":[` + freedom + `]}`); err != nil {
		t.Fatal(err)
	}
	defer xray.StopXray()
	passed("running core", ping(map[string]any{"runningCore": true, "mode": nil}, ""))
}

// A transfer check takes no samples: both the operation and the request refuse them, and a
// prepared transfer keeps its own deadline, the timeout and the start margin.
func TestTransferChecksTakeNoSamples(t *testing.T) {
	type reply struct {
		Success bool   `json:"success"`
		Error   string `json:"error"`
	}
	call := func(invoke func(json.RawMessage) string, request map[string]any) reply {
		t.Helper()
		payload, _ := json.Marshal(request)
		var response reply
		if err := json.Unmarshal([]byte(invoke(payload)), &response); err != nil {
			t.Fatal(err)
		}
		return response
	}
	prepare := func(payload json.RawMessage) string { return invokeProbeOperation(LibXrayMethodPrepareProbe, payload) }
	release := func(id string) {
		payload, _ := json.Marshal(map[string]any{"operationId": id})
		invokeProbeOperation(LibXrayMethodReleaseProbe, payload)
	}
	sampled := "00000000-0000-4000-8000-00000000b001"
	if response := call(prepare, map[string]any{"operationId": sampled, "timeout": 2, "transfer": true, "samples": 3}); response.Success {
		release(sampled)
		t.Errorf("a transfer operation took samples")
	}
	if response := call(invokePing, map[string]any{"url": "http://127.0.0.1:1/", "method": "GET", "timeout": 2,
		"transfer": true, "samples": 3, "packetPath": true}); response.Success || response.Error != "invalid_transfer_check" {
		t.Errorf("a transfer check with samples: %+v", response)
	}
	plain := "00000000-0000-4000-8000-00000000b002"
	if response := call(prepare, map[string]any{"operationId": plain, "timeout": 2, "transfer": true}); !response.Success {
		t.Fatalf("a transfer operation was refused: %+v", response)
	}
	defer release(plain)
	probeOperations.Lock()
	deadline, ok := probeOperations.items[plain].ctx.Deadline()
	probeOperations.Unlock()
	if limit := 2*time.Second + transferStartMargin; !ok || time.Until(deadline) > limit {
		t.Errorf("a transfer operation's deadline is %v away, want at most %v", time.Until(deadline), limit)
	}
}
