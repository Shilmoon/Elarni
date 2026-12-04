package libXray

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/libxray/update"
)

func TestRoutingResourceFFIPinsPolicyAndPreservesLargeBinaryBody(t *testing.T) {
	body := bytes.Repeat([]byte{0, 255, 128, 7}, 13*1024*1024/4)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write(body)
	}))
	defer server.Close()
	invoke := func(method string, payload map[string]any) map[string]any {
		request, _ := json.Marshal(map[string]any{"apiVersion": 1, "method": method, "payload": payload})
		var result map[string]any
		if err := json.Unmarshal([]byte(Invoke(string(request))), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	// A geofile streams to the file the app names (Elarni), never through this JSON.
	for _, destination := range []any{nil, "", "geosite.dat"} {
		request := map[string]any{"operationId": "00000000-0000-4000-8000-000000000003", "url": server.URL, "resourceKind": "geofile"}
		if destination != nil {
			request["destination"] = destination
		}
		invoke("prepareFetch", request)
		if result := invoke("fetchResource", request); result["success"] != false || result["error"] != "invalid_fetch_options" {
			t.Fatalf("destination %v: %v", destination, result)
		}
		invoke("releaseFetch", request)
	}
	destination := filepath.Join(t.TempDir(), "geosite.dat")
	request := map[string]any{"operationId": "00000000-0000-4000-8000-000000000004", "url": server.URL, "resourceKind": "geofile", "destination": destination}
	invoke("prepareFetch", request)
	result := invoke("fetchResource", request)
	if result["success"] != true {
		t.Fatalf("resource method failed: %v", result["error"])
	}
	warning := result["data"].(map[string]any)["warning"].(map[string]any)
	if calls.Load() != 0 {
		t.Fatal("unapproved resource reached private server")
	}
	request["approvedChain"] = warning["chain"]
	request["operationId"] = "00000000-0000-4000-8000-000000000005"
	invoke("prepareFetch", request)
	result = invoke("fetchResource", request)
	if result["success"] != true {
		t.Fatalf("binary resource failed: %v", result["error"])
	}
	data := result["data"].(map[string]any)
	saved, err := os.ReadFile(destination)
	if err != nil || !bytes.Equal(saved, body) || data["bytes"] != float64(len(body)) || data["body"] != nil || calls.Load() != 1 {
		t.Fatal("resource FFI lost binary bytes or fetched more than once")
	}
	request["resourceKind"] = "domains"
	delete(request, "destination")
	request["operationId"] = "00000000-0000-4000-8000-000000000006"
	invoke("prepareFetch", request)
	if invoke("fetchResource", request)["success"] != false {
		t.Fatal("managed domains exceeded their 4 MiB limit")
	}
	request["operationId"] = "00000000-0000-4000-8000-000000000007"
	before := calls.Load()
	invoke("prepareFetch", request)
	invoke("cancelFetch", request)
	if invoke("fetchResource", request)["success"] != false || calls.Load() != before {
		t.Fatal("cancelled resource started")
	}
	invoke("releaseFetch", request)
}

func TestSubscriptionFetchCancellationBeforeAndDuringDispatch(t *testing.T) {
	var calls atomic.Int32
	entered := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		entered <- struct{}{}
		<-r.Context().Done()
	}))
	defer server.Close()
	invoke := func(method LibXrayMethod, payload map[string]any) map[string]any {
		bytes, _ := json.Marshal(payload)
		var result map[string]any
		if err := json.Unmarshal([]byte(invokeFetch(method, bytes)), &result); err != nil {
			t.Error(err)
		}
		return result
	}
	request := map[string]any{"operationId": "00000000-0000-4000-8000-000000000001", "url": server.URL}
	invoke(LibXrayMethodPrepareFetch, request)
	invoke(LibXrayMethodCancelFetch, request)
	if invoke(LibXrayMethodFetchSubscription, request)["success"] != false || calls.Load() != 0 {
		t.Fatal("cancelled fetch started")
	}
	invoke(LibXrayMethodReleaseFetch, request)
	request["operationId"] = "00000000-0000-4000-8000-000000000002"
	invoke(LibXrayMethodPrepareFetch, request)
	result := invoke(LibXrayMethodFetchSubscription, request)
	request["approvedChain"] = result["data"].(map[string]any)["warning"].(map[string]any)["chain"]
	request["operationId"] = "00000000-0000-4000-8000-000000000003"
	invoke(LibXrayMethodPrepareFetch, request)
	done := make(chan map[string]any, 1)
	go func() { done <- invoke(LibXrayMethodFetchSubscription, request) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("fetch did not start")
	}
	invoke(LibXrayMethodCancelFetch, request)
	select {
	case result := <-done:
		if result["success"] != false {
			t.Fatal("cancelled fetch succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("active fetch did not cancel")
	}
	invoke(LibXrayMethodReleaseFetch, request)
}

// Every platform shows the device ID through this method.
func TestSubscriptionDeviceIDMethod(t *testing.T) {
	invoke := func(payload map[string]any) map[string]any {
		request, _ := json.Marshal(map[string]any{"apiVersion": 1, "method": "subscriptionDeviceID", "payload": payload})
		var result map[string]any
		if err := json.Unmarshal([]byte(Invoke(string(request))), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	request := map[string]any{"url": "https://provider.example/feed", "installationId": "installation"}
	plain := invoke(request)
	request["deviceSalt"] = "reset"
	reset := invoke(request)
	id := func(result map[string]any) string { return result["data"].(map[string]any)["deviceId"].(string) }
	if plain["success"] != true || reset["success"] != true || len(id(plain)) != 64 || id(plain) == id(reset) {
		t.Fatal(plain, reset)
	}
	if invoke(map[string]any{"url": "provider.example"})["success"] != false {
		t.Fatal("an invalid URL got a device ID")
	}
}

func TestCheckUpdateRequiresPreparedFetchOperation(t *testing.T) {
	invoke := func(method string, payload map[string]any) map[string]any {
		request, _ := json.Marshal(map[string]any{"apiVersion": 1, "method": method, "payload": payload})
		var result map[string]any
		if err := json.Unmarshal([]byte(Invoke(string(request))), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	// Missing or malformed operationId fails before reaching checkUpdate.
	if result := invoke("checkUpdate", map[string]any{"url": "https://127.0.0.1:9/feed.json"}); result["success"] != false || result["error"] != "invalid_fetch_operation" {
		t.Fatalf("missing operationId: %v", result)
	}
	// Unprepared checkUpdate is refused as cancelled.
	unprepared := map[string]any{"operationId": "00000000-0000-4000-8000-000000000010", "url": "https://127.0.0.1:9/feed.json"}
	if result := invoke("checkUpdate", unprepared); result["success"] != false || result["error"] != "fetch_cancelled" {
		t.Fatalf("unprepared checkUpdate: %v", result)
	}
	// Cancelled before dispatch never starts.
	cancelled := map[string]any{"operationId": "00000000-0000-4000-8000-000000000011", "url": "https://127.0.0.1:9/feed.json"}
	invoke("prepareFetch", cancelled)
	invoke("cancelFetch", cancelled)
	if result := invoke("checkUpdate", cancelled); result["success"] != false || result["error"] != "fetch_cancelled" {
		t.Fatalf("cancelled checkUpdate: %v", result)
	}
	invoke("releaseFetch", cancelled)
	// A prepared checkUpdate reaches share.CheckUpdate and enforces https and private-IP rules.
	preparedHTTP := map[string]any{"operationId": "00000000-0000-4000-8000-000000000012", "url": "http://127.0.0.1:9/feed.json"}
	invoke("prepareFetch", preparedHTTP)
	if result := invoke("checkUpdate", preparedHTTP); result["success"] != false || result["error"] != "update_invalid" || result["data"] != nil {
		t.Fatalf("http checkUpdate: %v", result)
	}
	// Reusing the finished operation ID fails.
	if result := invoke("checkUpdate", preparedHTTP); result["success"] != false || result["error"] != "fetch_cancelled" {
		t.Fatalf("reused checkUpdate operation: %v", result)
	}
	preparedLoopback := map[string]any{"operationId": "00000000-0000-4000-8000-000000000013", "url": "https://127.0.0.1:9/feed.json", "held": "0.7.0"}
	invoke("prepareFetch", preparedLoopback)
	if result := invoke("checkUpdate", preparedLoopback); result["success"] != false || result["error"] != "approval_required" || result["data"] != nil {
		t.Fatalf("loopback checkUpdate: %v", result)
	}
}

func TestDownloadUpdateReportsPermanentRefusalsAndKeepsTransientErrors(t *testing.T) {
	invoke := func(method string, payload map[string]any) map[string]any {
		request, _ := json.Marshal(map[string]any{"apiVersion": 1, "method": method, "payload": payload})
		var result map[string]any
		if err := json.Unmarshal([]byte(Invoke(string(request))), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	nextID := 0x20
	callDownload := func(payload map[string]any) map[string]any {
		nextID++
		id := fmt.Sprintf("00000000-0000-4000-8000-%012x", nextID)
		copyPayload := make(map[string]any, len(payload)+1)
		for k, v := range payload {
			copyPayload[k] = v
		}
		copyPayload["operationId"] = id
		invoke("prepareFetch", copyPayload)
		result := invoke("downloadUpdate", copyPayload)
		invoke("releaseFetch", map[string]any{"operationId": id})
		return result
	}
	destination := filepath.Join(t.TempDir(), "update")

	// Missing resourceKind or relative destination stays an invocation error.
	if result := callDownload(map[string]any{"resourceKind": "other", "destination": destination}); result["success"] != false || result["error"] != "invalid_fetch_options" {
		t.Fatalf("bad resourceKind: %v", result)
	}
	if result := callDownload(map[string]any{"resourceKind": "update", "destination": "relative"}); result["success"] != false || result["error"] != "invalid_fetch_options" {
		t.Fatalf("relative destination: %v", result)
	}

	// End-to-end through share.DownloadUpdate: unsigned release and loopback assets return refused.
	unsigned := callDownload(map[string]any{"resourceKind": "update", "destination": destination, "assets": []any{}})
	if unsigned["success"] != true || unsigned["data"].(map[string]any)["refused"] != "update_unsigned" {
		t.Fatalf("unsigned release: %v", unsigned)
	}
	loopbackAssets := []map[string]any{
		{"name": update.SumsName, "url": "https://127.0.0.1:9/SHA256SUMS"},
		{"name": update.SignatureName, "url": "https://127.0.0.1:9/SHA256SUMS.minisig"},
	}
	loopback := callDownload(map[string]any{"resourceKind": "update", "destination": destination, "assets": loopbackAssets})
	if loopback["success"] != true || loopback["data"].(map[string]any)["refused"] != "approval_required" {
		t.Fatalf("loopback assets: %v", loopback)
	}
	// Invalid proxy fails before reaching the feed as a transport error, not a permanent refusal.
	badProxy := callDownload(map[string]any{
		"resourceKind": "update",
		"destination":  destination,
		"proxy":        "socks5://192.0.2.1:1080",
		"assets": []map[string]any{
			{"name": update.SumsName, "url": "https://mirror.example/SHA256SUMS"},
			{"name": update.SignatureName, "url": "https://mirror.example/SHA256SUMS.minisig"},
		},
	})
	if badProxy["success"] != false || badProxy["error"] != "invalid_fetch_options" || badProxy["data"] != nil {
		t.Fatalf("bad proxy: %v", badProxy)
	}

	// Stubbed downloadUpdate verifies every permanent refusal, transient error, and success forwarding.
	saved := downloadUpdate
	t.Cleanup(func() { downloadUpdate = saved })

	for _, code := range []string{
		"update_unsigned",
		"update_signature_invalid",
		"update_invalid",
		"update_package_missing",
		"update_not_newer",
		"update_checksum_mismatch",
		"approval_required",
	} {
		downloadUpdate = func(context.Context, update.Request, string) (any, error) {
			return nil, errors.New(code)
		}
		result := callDownload(map[string]any{"resourceKind": "update", "destination": destination})
		data, _ := result["data"].(map[string]any)
		if result["success"] != true || data["refused"] != code || result["error"] != "" {
			t.Fatalf("permanent %q: %v", code, result)
		}
	}

	for _, code := range []string{"assets_unavailable", "fetch_failed", "provider_unreachable", "fetch_cancelled", "rate_limited", "dns_failed"} {
		downloadUpdate = func(context.Context, update.Request, string) (any, error) {
			return nil, errors.New(code)
		}
		result := callDownload(map[string]any{"resourceKind": "update", "destination": destination})
		if result["success"] != false || result["error"] != code || result["data"] != nil {
			t.Fatalf("transient %q: %v", code, result)
		}
	}

	var gotRequest update.Request
	var gotProxy string
	downloadUpdate = func(_ context.Context, req update.Request, proxy string) (any, error) {
		gotRequest, gotProxy = req, proxy
		return map[string]any{"version": "0.7.0", "name": "Elarni-0.7.0-22-android-arm64.apk"}, nil
	}
	ok := callDownload(map[string]any{
		"resourceKind": "update",
		"destination":  destination,
		"proxy":        "socks5://127.0.0.1:1080",
		"assets":       []map[string]any{{"name": "SHA256SUMS", "url": "https://mirror.example/SHA256SUMS"}},
	})
	data, _ := ok["data"].(map[string]any)
	if ok["success"] != true || data["version"] != "0.7.0" || data["name"] != "Elarni-0.7.0-22-android-arm64.apk" {
		t.Fatalf("success downloadUpdate: %v", ok)
	}
	if gotRequest.Kind != update.APK || gotRequest.Directory != destination || len(gotRequest.Assets) != 1 || gotProxy != "socks5://127.0.0.1:1080" {
		t.Fatalf("forwarded request=%+v proxy=%q", gotRequest, gotProxy)
	}
}
