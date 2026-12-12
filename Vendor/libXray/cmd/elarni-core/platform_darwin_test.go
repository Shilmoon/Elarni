//go:build darwin

package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestDarwinOneShotXrayVersionAndDiagnosticsStatus(t *testing.T) {
	reply := dispatch(`{"apiVersion":1,"method":"xrayVersion","payload":{}}`)
	var version struct {
		Success bool
		Data    struct{ Version string }
	}
	if json.Unmarshal([]byte(reply.text), &version) != nil || !version.Success || version.Data.Version == "" {
		t.Fatalf("xrayVersion reply: %s", reply.text)
	}

	diag := dispatch(`{"apiVersion":1,"method":"diagnostics","payload":{"action":"status"}}`)
	var status struct {
		Success bool
		Data    map[string]any
	}
	if json.Unmarshal([]byte(diag.text), &status) != nil || !status.Success {
		t.Fatalf("diagnostics status reply: %s", diag.text)
	}
	if _, hasEnabled := status.Data["enabled"].(bool); !hasEnabled {
		t.Fatalf("diagnostics status missing enabled bool: %s", diag.text)
	}

	dir := t.TempDir()
	t.Setenv("ELARNI_DIAGNOSTICS_DIR", dir)
	if dirs := recordingDirectories(); len(dirs) != 1 || dirs[0] != dir {
		t.Fatalf("recordingDirectories = %v, want [%s]", dirs, dir)
	}
	t.Setenv("ELARNI_DIAGNOSTICS_DIR", "relative/path")
	if dirs := recordingDirectories(); len(dirs) != 1 || dirs[0] == "relative/path" {
		t.Fatalf("relative ELARNI_DIAGNOSTICS_DIR accepted: %v", dirs)
	}
}

func TestDarwinFetchResourceAndRetireAssets(t *testing.T) {
	payloadBytes := []byte{0, 255, 128, 7, 1, 2, 3, 4}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payloadBytes)
	}))
	defer server.Close()

	// Domains resource requires loopback approval first, then returns base64 body.
	rawReq, _ := json.Marshal(map[string]any{
		"apiVersion": 1,
		"method":     "fetchResource",
		"payload": map[string]any{
			"url":          server.URL,
			"resourceKind": "domains",
		},
	})
	first := dispatch(string(rawReq))
	var warnReply struct {
		Success bool
		Data    struct {
			Warning struct {
				Chain []string `json:"chain"`
			} `json:"warning"`
		} `json:"data"`
	}
	if json.Unmarshal([]byte(first.text), &warnReply) != nil || !warnReply.Success || len(warnReply.Data.Warning.Chain) == 0 {
		t.Fatalf("expected loopback warning for fetchResource: %s", first.text)
	}

	approvedReq, _ := json.Marshal(map[string]any{
		"apiVersion": 1,
		"method":     "fetchResource",
		"payload": map[string]any{
			"url":           server.URL,
			"resourceKind":  "domains",
			"approvedChain": warnReply.Data.Warning.Chain,
		},
	})
	second := dispatch(string(approvedReq))
	var bodyReply struct {
		Success bool
		Data    struct {
			Body string `json:"body"`
		} `json:"data"`
	}
	if json.Unmarshal([]byte(second.text), &bodyReply) != nil || !bodyReply.Success {
		t.Fatalf("approved fetchResource domains failed: %s", second.text)
	}
	decoded, err := base64.StdEncoding.DecodeString(bodyReply.Data.Body)
	if err != nil || string(decoded) != string(payloadBytes) {
		t.Fatalf("fetchResource body mismatch: %v %x", err, decoded)
	}

	// Geofile streams to an absolute destination file.
	dest := filepath.Join(t.TempDir(), "geo.dat")
	geoReq, _ := json.Marshal(map[string]any{
		"apiVersion": 1,
		"method":     "fetchResource",
		"payload": map[string]any{
			"url":           server.URL,
			"resourceKind":  "geofile",
			"destination":   dest,
			"approvedChain": warnReply.Data.Warning.Chain,
		},
	})
	geoReply := dispatch(string(geoReq))
	if !strings.Contains(geoReply.text, `"success":true`) {
		t.Fatalf("approved fetchResource geofile failed: %s", geoReply.text)
	}
	written, err := os.ReadFile(dest)
	if err != nil || string(written) != string(payloadBytes) {
		t.Fatalf("geofile bytes mismatch: %v %x", err, written)
	}

	// Reject invalid resource kind and relative geofile path.
	for _, bad := range []string{
		`{"apiVersion":1,"method":"fetchResource","payload":{"url":"https://example.com","resourceKind":"other"}}`,
		`{"apiVersion":1,"method":"fetchResource","payload":{"url":"https://example.com","resourceKind":"geofile","destination":"relative.dat"}}`,
	} {
		if r := dispatch(bad); !strings.Contains(r.text, `"success":false`) {
			t.Fatalf("invalid fetchResource accepted: %s -> %s", bad, r.text)
		}
	}

	// retireRoutingAssets removes unreferenced 64-hex revision directories and keeps referenced ones.
	root := t.TempDir()
	keepRev := strings.Repeat("a", 64)
	dropRev := strings.Repeat("b", 64)
	if err := os.Mkdir(filepath.Join(root, keepRev), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, dropRev), 0o700); err != nil {
		t.Fatal(err)
	}
	retireReq, _ := json.Marshal(map[string]any{
		"apiVersion": 1,
		"method":     "retireRoutingAssets",
		"payload": map[string]any{
			"root":       root,
			"keep":       []string{keepRev},
			"legacyUUID": true,
		},
	})
	if r := dispatch(string(retireReq)); !strings.Contains(r.text, `"success":true`) {
		t.Fatalf("retireRoutingAssets failed: %s", r.text)
	}
	if _, err := os.Stat(filepath.Join(root, keepRev)); err != nil {
		t.Fatalf("kept asset revision disappeared: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, dropRev)); !os.IsNotExist(err) {
		t.Fatalf("retired asset revision still exists: %v", err)
	}
}

// One batch launch gives each import and share request the reply it gets on its own, in order, and keeps the
// fixed refusal codes, Clash and WireGuard categories included.
func TestDarwinBatchMatchesSingleRequests(t *testing.T) {
	socks := `{"outbounds":[{"protocol":"socks","tag":"Batch","settings":{"servers":[{"address":"127.0.0.1","port":1080}]}}]}`
	type item struct {
		Method  string `json:"method"`
		Payload any    `json:"payload"`
	}
	items := []item{
		{"importClientProfiles", map[string]string{"text": "socks://127.0.0.1:1080#One", "sourceURL": ""}},
		{"importClientProfiles", map[string]string{"text": "proxies:\n  - {name: a, type: ss, server: 127.0.0.1, port: 1, cipher: aes-128-gcm, password: x}\nmode: weird\n"}},
		{"importClientProfiles", map[string]string{"text": "[Interface]\nPrivateKey = invalid\n[Peer]\n"}},
		{"importClientProfiles", map[string]string{"text": "vless://00000000-0000-4000-8000-000000000001@8.8.8.8:443?encryption=none&type=tcp&security=none#Plain\n"}},
		{"importClientProfiles", map[string]string{"text": "not a configuration"}},
		{"convertXrayJsonToShareLinks", map[string]string{"xrayJson": socks}},
		{"convertXrayJsonToShareLinks", map[string]string{"xrayJson": "{"}},
	}
	raw, _ := json.Marshal(map[string]any{"apiVersion": 1, "method": "batch", "payload": map[string]any{"requests": items}})
	var batch struct {
		Success bool
		Data    struct{ Replies []json.RawMessage }
	}
	if reply := dispatch(string(raw)); json.Unmarshal([]byte(reply.text), &batch) != nil || !batch.Success ||
		len(batch.Data.Replies) != len(items) {
		t.Fatalf("batch reply: %s", reply.text)
	}
	for index, request := range items {
		single, _ := json.Marshal(map[string]any{"apiVersion": 1, "method": request.Method, "payload": request.Payload})
		want := dispatch(string(single)).text
		var got, expected any
		if json.Unmarshal(batch.Data.Replies[index], &got) != nil || json.Unmarshal([]byte(want), &expected) != nil ||
			!reflect.DeepEqual(got, expected) {
			t.Fatalf("request %d: batch %s, alone %s", index, batch.Data.Replies[index], want)
		}
	}
	for index, want := range map[int]string{
		1: `{"success":false,"error":"unsupported_profile","category":"clash"}`,
		2: `{"success":false,"error":"unsupported_profile","category":"wireguard"}`,
		3: `{"success":false,"error":"unencrypted_server"}`,
		4: `{"success":false,"error":"unsupported_profile"}`,
		6: `{"success":false,"error":"sharing_failed"}`,
	} {
		if string(batch.Data.Replies[index]) != want {
			t.Fatalf("request %d: %s, want %s", index, batch.Data.Replies[index], want)
		}
	}
	if !strings.Contains(string(batch.Data.Replies[0]), `"profiles"`) ||
		!strings.Contains(string(batch.Data.Replies[5]), `socks://`) {
		t.Fatalf("batch lost a reply's data: %s", raw)
	}

	tooMany := make([]item, maxBatchRequests+1)
	for index := range tooMany {
		tooMany[index] = items[0]
	}
	for _, requests := range [][]item{
		nil,
		{{"ping", map[string]any{}}},
		{{"batch", map[string]any{"requests": items}}},
		{items[0], {"runXrayFromJson", map[string]any{}}},
		tooMany,
	} {
		raw, _ := json.Marshal(map[string]any{"apiVersion": 1, "method": "batch", "payload": map[string]any{"requests": requests}})
		var refused struct {
			Success bool
			Error   string
		}
		if reply := dispatch(string(raw)); json.Unmarshal([]byte(reply.text), &refused) != nil || refused.Success ||
			refused.Error != "invalid_request" || reply.run || reply.hold {
			t.Fatalf("batch of %d requests accepted: %s", len(requests), reply.text)
		}
	}
}

func TestDarwinBatchPreservesLargeLiteralComment(t *testing.T) {
	// Foundation sends literal ampersands. HTML escaping them would exceed maxMessage.
	item := `{"method":"importClientProfiles","payload":{"text":"#` + strings.Repeat("&", 3<<20) + `\nsocks://127.0.0.1:1080#One"}}`
	single := dispatch(`{"apiVersion":1,` + item[1:]).text
	batch := dispatch(`{"apiVersion":1,"method":"batch","payload":{"requests":[` + item + `]}}`).text
	var got struct {
		Data struct{ Replies []json.RawMessage }
	}
	if !strings.Contains(single, `"profiles"`) || json.Unmarshal([]byte(batch), &got) != nil ||
		len(got.Data.Replies) != 1 || string(got.Data.Replies[0]) != single {
		t.Fatal("batch and single imports must both accept the same large comment")
	}
}
