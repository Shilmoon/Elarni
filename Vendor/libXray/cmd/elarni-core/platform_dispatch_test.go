package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/platform/filesystem"
	"google.golang.org/protobuf/proto"
)

func restoreAssetReader(t *testing.T) {
	t.Helper()
	previous := filesystem.NewAssetReader
	t.Cleanup(func() { filesystem.NewAssetReader = previous })
}

func makeMockDesktopPlatform(t *testing.T, withICMP bool) (desktopPlatform, *[]string) {
	t.Helper()
	assetRoot := filepath.Join(t.TempDir(), "assets")
	catalogRoot := filepath.Join(t.TempDir(), "catalog")
	var calls []string
	record := func(name string) { calls = append(calls, name) }

	p := desktopPlatform{
		assetRoot:   func() (string, error) { return assetRoot, nil },
		catalogRoot: func() (string, error) { return catalogRoot, nil },
		runVPN: func(payload json.RawMessage) (any, error) {
			record("runVPN:" + string(payload))
			return map[string]any{"started": true}, nil
		},
		reloadVPN: func(payload json.RawMessage) (any, error) {
			record("reloadVPN:" + string(payload))
			return map[string]any{"reloaded": true}, nil
		},
		switchVPN: func(payload json.RawMessage) (any, error) {
			record("switchVPN:" + string(payload))
			return map[string]any{"switched": true}, nil
		},
		stopVPN: func(payload json.RawMessage) (any, error) {
			record("stopVPN:" + string(payload))
			return map[string]any{"stopped": true}, nil
		},
		otherVPNNames: func() []string {
			record("otherVPNNames")
			return []string{"Tailscale", "WireGuard"}
		},
		otherVPNs: func() []otherVPN {
			record("otherVPNs")
			return []otherVPN{{Name: "Tailscale", Full: true}, {Name: "Corp", Full: false}}
		},
		staleVPNGuard: func() bool {
			record("staleVPNGuard")
			return true
		},
		guardOwnerEnds: func() bool {
			record("guardOwnerEnds")
			return true
		},
		clearVPNGuard: func(payload json.RawMessage) (any, error) {
			record("clearVPNGuard:" + string(payload))
			return map[string]any{"cleared": true}, nil
		},
		vpnServiceStatus: func() any {
			record("vpnServiceStatus")
			return map[string]any{"installed": true, "running": false}
		},
		setVPNService: func(payload json.RawMessage) (any, error) {
			record("setVPNService:" + string(payload))
			return map[string]any{"enabled": true}, nil
		},
		pingEndpoint: func(payload json.RawMessage) (any, error) {
			req, err := parsePingEndpointRequest(payload)
			if err != nil {
				return nil, err
			}
			record("pingEndpoint:" + req.address.String())
			return map[string]any{"delay": int64(12), "port": req.port, "raw": string(payload)}, nil
		},
		acquireCatalog: func(root string) error {
			record("acquireCatalog:" + root)
			return nil
		},
		catalogOperation: func(root, method string, payload json.RawMessage) (any, error) {
			record(method + ":" + root + ":" + string(payload))
			return map[string]any{"method": method, "root": root}, nil
		},
	}
	if withICMP {
		p.pingICMP = func(payload json.RawMessage) (any, error) {
			record("pingICMP:" + string(payload))
			return map[string]any{"milliseconds": int64(7)}, nil
		}
	}
	return p, &calls
}

func TestDispatchDesktopRequestAllSharedMethodsAndAvailability(t *testing.T) {
	win, winCalls := makeMockDesktopPlatform(t, false)
	linux, linuxCalls := makeMockDesktopPlatform(t, true)

	// Shared methods work identically on both Windows-shaped and Linux-shaped hooks.
	for _, tc := range []struct {
		method   string
		payload  string
		wantData any
	}{
		{"runVPN", `{"reuseSession":true}`, map[string]any{"started": true}},
		{"reloadVPN", `{"config":"ok"}`, map[string]any{"reloaded": true}},
		{"switchVPN", `{"config":"ok"}`, map[string]any{"switched": true}},
		{"stopVPN", `{}`, map[string]any{"stopped": true}},
		{"otherVPNNames", `{}`, map[string]any{"names": []string{"Tailscale", "WireGuard"}}},
		{"otherVPNs", `{}`, map[string]any{"vpns": []otherVPN{{Name: "Tailscale", Full: true}, {Name: "Corp", Full: false}}}},
		{"staleVPNGuard", `{}`, map[string]any{"stale": true}},
		{"staleVPNGuard", `{"quit":true}`, map[string]any{"wait": true, "stale": true}},
		{"clearVPNGuard", `{"force":true}`, map[string]any{"cleared": true}},
		{"vpnServiceStatus", `{}`, map[string]any{"installed": true, "running": false}},
		{"setVPNService", `{"enabled":true}`, map[string]any{"enabled": true}},
		{
			"pingEndpoint",
			`{"address":"127.0.0.1","port":443,"timeout":5}`,
			map[string]any{"delay": int64(12), "port": 443, "raw": `{"address":"127.0.0.1","port":443,"timeout":5}`},
		},
	} {
		for name, p := range map[string]desktopPlatform{"windows": win, "linux": linux} {
			data, err, handled := dispatchDesktopRequest(p, tc.method, json.RawMessage(tc.payload))
			if !handled || err != nil || !reflect.DeepEqual(data, tc.wantData) {
				t.Fatalf("%s %s: got (%#v, %v, %v), want (%#v, nil, true)", name, tc.method, data, err, handled, tc.wantData)
			}
		}
	}

	// pingICMP is available on Linux-shaped hooks and unhandled on Windows-shaped hooks.
	icmpPayload := json.RawMessage(`{"address":"127.0.0.1","timeout":2}`)
	if data, err, handled := dispatchDesktopRequest(win, "pingICMP", icmpPayload); handled || data != nil || err != nil {
		t.Fatalf("windows pingICMP: got (%#v, %v, %v), want (nil, nil, false)", data, err, handled)
	}
	if data, err, handled := dispatchDesktopRequest(linux, "pingICMP", icmpPayload); !handled || err != nil || !reflect.DeepEqual(data, map[string]any{"milliseconds": int64(7)}) {
		t.Fatalf("linux pingICMP: got (%#v, %v, %v)", data, err, handled)
	}

	// Unknown or non-desktop methods pass through unhandled.
	for _, unknown := range []string{"", "unknownMethod", "batch", "fetchResource", "xrayVersion"} {
		for name, p := range map[string]desktopPlatform{"windows": win, "linux": linux} {
			if data, err, handled := dispatchDesktopRequest(p, unknown, json.RawMessage(`{}`)); handled || data != nil || err != nil {
				t.Fatalf("%s %q: got (%#v, %v, %v), want (nil, nil, false)", name, unknown, data, err, handled)
			}
		}
	}

	// A zero desktopPlatform leaves optional hook methods unhandled without panicking.
	for _, method := range []string{
		"runVPN", "reloadVPN", "switchVPN", "stopVPN", "otherVPNNames", "otherVPNs",
		"staleVPNGuard", "clearVPNGuard", "vpnServiceStatus", "setVPNService",
		"pingICMP", "pingEndpoint", "acquireCatalog", "loadCatalog", "saveCatalog", "setAsideCatalog",
	} {
		if data, err, handled := dispatchDesktopRequest(desktopPlatform{}, method, json.RawMessage(`{}`)); handled || data != nil || err != nil {
			t.Fatalf("empty platform %s: got (%#v, %v, %v), want (nil, nil, false)", method, data, err, handled)
		}
	}

	// Hook errors propagate unchanged with handled == true.
	failing := win
	failing.runVPN = func(json.RawMessage) (any, error) { return map[string]any{"detail": "x"}, errors.New("vpn_failed") }
	data, err, handled := dispatchDesktopRequest(failing, "runVPN", json.RawMessage(`{}`))
	if !handled || err == nil || err.Error() != "vpn_failed" || !reflect.DeepEqual(data, map[string]any{"detail": "x"}) {
		t.Fatalf("failing runVPN: got (%#v, %v, %v)", data, err, handled)
	}

	if len(*winCalls) == 0 || len(*linuxCalls) != len(*winCalls)+1 {
		t.Fatalf("unexpected call counts: win=%d linux=%d", len(*winCalls), len(*linuxCalls))
	}
}

func TestParsePingEndpointRequestValidation(t *testing.T) {
	for _, tc := range []struct {
		name        string
		payload     string
		wantAddr    netip.Addr
		wantPort    int
		wantTimeout time.Duration
	}{
		{
			name:        "ipv4 min bounds",
			payload:     `{"address":"127.0.0.1","port":1,"timeout":1}`,
			wantAddr:    netip.MustParseAddr("127.0.0.1"),
			wantPort:    1,
			wantTimeout: time.Second,
		},
		{
			name:        "ipv4 max bounds with trailing whitespace",
			payload:     "{\"address\":\"192.0.2.10\",\"port\":65535,\"timeout\":15} \n",
			wantAddr:    netip.MustParseAddr("192.0.2.10"),
			wantPort:    65535,
			wantTimeout: 15 * time.Second,
		},
		{
			name:        "ipv6 loopback",
			payload:     `{"address":"::1","port":443,"timeout":3}`,
			wantAddr:    netip.MustParseAddr("::1"),
			wantPort:    443,
			wantTimeout: 3 * time.Second,
		},
		{
			name:        "ipv6 documentation prefix",
			payload:     `{"address":"2001:db8::1","port":8443,"timeout":5}`,
			wantAddr:    netip.MustParseAddr("2001:db8::1"),
			wantPort:    8443,
			wantTimeout: 5 * time.Second,
		},
	} {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			got, err := parsePingEndpointRequest(json.RawMessage(tc.payload))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.address != tc.wantAddr || got.port != tc.wantPort || got.timeout != tc.wantTimeout {
				t.Fatalf("got %+v, want (%v, %d, %v)", got, tc.wantAddr, tc.wantPort, tc.wantTimeout)
			}
		})
	}

	invalidCases := []struct {
		name    string
		payload string
	}{
		{"malformed json", `{`},
		{"empty payload", ``},
		{"null payload", `null`},
		{"trailing token", `{"address":"127.0.0.1","port":443,"timeout":5}{}`},
		{"unknown field", `{"address":"127.0.0.1","port":443,"timeout":5,"extra":true}`},
		{"port zero", `{"address":"127.0.0.1","port":0,"timeout":5}`},
		{"port negative", `{"address":"127.0.0.1","port":-1,"timeout":5}`},
		{"port above 65535", `{"address":"127.0.0.1","port":65536,"timeout":5}`},
		{"timeout zero", `{"address":"127.0.0.1","port":443,"timeout":0}`},
		{"timeout negative", `{"address":"127.0.0.1","port":443,"timeout":-1}`},
		{"timeout above 15", `{"address":"127.0.0.1","port":443,"timeout":16}`},
		{"empty address", `{"address":"","port":443,"timeout":5}`},
		{"hostname instead of ip", `{"address":"example.com","port":443,"timeout":5}`},
		{"unspecified ipv4", `{"address":"0.0.0.0","port":443,"timeout":5}`},
		{"unspecified ipv6", `{"address":"::","port":443,"timeout":5}`},
		{"multicast ipv4", `{"address":"224.0.0.1","port":443,"timeout":5}`},
		{"multicast ipv6", `{"address":"ff02::1","port":443,"timeout":5}`},
	}

	// Local fallback handler validates via parsePingEndpointRequest -> invalid_request.
	localCalled := false
	localPlatform := desktopPlatform{
		pingEndpoint: func(payload json.RawMessage) (any, error) {
			if _, err := parsePingEndpointRequest(payload); err != nil {
				return nil, err
			}
			localCalled = true
			return map[string]any{"delay": int64(1)}, nil
		},
	}
	for _, tc := range invalidCases {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			if _, err := parsePingEndpointRequest(json.RawMessage(tc.payload)); err == nil || err.Error() != "invalid_request" {
				t.Fatalf("parsePingEndpointRequest(%s): err = %v, want invalid_request", tc.payload, err)
			}
			data, err, handled := dispatchDesktopRequest(localPlatform, "pingEndpoint", json.RawMessage(tc.payload))
			if !handled || data != nil || err == nil || err.Error() != "invalid_request" {
				t.Fatalf("dispatch pingEndpoint(%s): got (%#v, %v, %v), want (nil, invalid_request, true)", tc.payload, data, err, handled)
			}
			if localCalled {
				t.Fatalf("pingEndpoint dial reached for invalid payload %s", tc.payload)
			}
		})
	}

	// Linux broker-first path receives raw payloads before parsePingEndpointRequest so an active
	// VPN supervisor child rejection keeps its ping_failed mapping.
	brokerCalled := false
	brokerPlatform := desktopPlatform{
		pingEndpoint: func(payload json.RawMessage) (any, error) {
			brokerCalled = true
			if _, err := parsePingEndpointRequest(payload); err != nil {
				return nil, errors.New("ping_failed")
			}
			return map[string]any{"delay": int64(1)}, nil
		},
	}
	data, err, handled := dispatchDesktopRequest(brokerPlatform, "pingEndpoint", json.RawMessage(`{"address":"127.0.0.1","port":443,"timeout":16}`))
	if !handled || data != nil || err == nil || err.Error() != "ping_failed" || !brokerCalled {
		t.Fatalf("broker pingEndpoint(timeout=16): got (%#v, %v, %v, called=%v), want (nil, ping_failed, true, called=true)", data, err, handled, brokerCalled)
	}
}

func TestDispatchDesktopRequestInvalidJSONAndUnavailableRoots(t *testing.T) {
	restoreAssetReader(t)

	rootCalled := false
	pingHookCalled := false
	badAssetRoot := desktopPlatform{
		assetRoot: func() (string, error) {
			rootCalled = true
			return "", errors.New("os specific secret path /var/cache")
		},
		onPingLoaded: func(json.RawMessage, bool, map[string][]byte) (any, error, bool) {
			pingHookCalled = true
			return nil, nil, false
		},
	}

	// Invalid JSON payloads fail with invalid_assets before reading assetRoot.
	for _, method := range []string{"retireRoutingAssets", "runXrayFromJson", "ping", "validateConfig", "profileHostMappings"} {
		for _, payload := range []string{`{`, `{"keep":123,"assetRevision":123}`} {
			rootCalled, pingHookCalled = false, false
			data, err, handled := dispatchDesktopRequest(badAssetRoot, method, json.RawMessage(payload))
			if !handled || data != nil || err == nil || err.Error() != "invalid_assets" {
				t.Fatalf("%s(%s): got (%#v, %v, %v), want (nil, invalid_assets, true)", method, payload, data, err, handled)
			}
			if rootCalled || pingHookCalled {
				t.Fatalf("%s(%s): unexpected side effects rootCalled=%v pingHookCalled=%v", method, payload, rootCalled, pingHookCalled)
			}
		}
	}

	// Linux early validation rejects non-string proxy/configJSON on all four asset methods
	// (including packet-path ping) with invalid_assets before reading or installing assets.
	linuxAssetValidator := func(payload json.RawMessage) error {
		var request struct {
			Proxy      string `json:"proxy"`
			ConfigJSON string `json:"configJSON"`
		}
		if json.Unmarshal(payload, &request) != nil {
			return errors.New("invalid_assets")
		}
		return nil
	}
	linuxStrict := desktopPlatform{
		assetRoot: func() (string, error) {
			rootCalled = true
			return t.TempDir(), nil
		},
		validateAssetRequest: linuxAssetValidator,
		onPingLoaded: func(json.RawMessage, bool, map[string][]byte) (any, error, bool) {
			pingHookCalled = true
			return nil, nil, false
		},
	}
	for _, method := range []string{"runXrayFromJson", "ping", "validateConfig", "profileHostMappings"} {
		for _, payload := range []string{`{"configJSON":123}`, `{"packetPath":true,"proxy":123}`} {
			rootCalled, pingHookCalled = false, false
			data, err, handled := dispatchDesktopRequest(linuxStrict, method, json.RawMessage(payload))
			if !handled || data != nil || err == nil || err.Error() != "invalid_assets" {
				t.Fatalf("linux %s(%s): got (%#v, %v, %v), want (nil, invalid_assets, true)", method, payload, data, err, handled)
			}
			if rootCalled || pingHookCalled {
				t.Fatalf("linux %s(%s): unexpected side effects rootCalled=%v pingHookCalled=%v", method, payload, rootCalled, pingHookCalled)
			}
		}
	}
	// Windows omits validateAssetRequest so non-string configJSON/proxy falls through past asset loading.
	windowsPermissive := desktopPlatform{
		assetRoot: func() (string, error) {
			rootCalled = true
			return t.TempDir(), nil
		},
	}
	rootCalled = false
	if _, err, handled := dispatchDesktopRequest(windowsPermissive, "validateConfig", json.RawMessage(`{"configJSON":123}`)); handled || err != nil || !rootCalled {
		t.Fatalf("windows validateConfig({configJSON:123}): got (err=%v, handled=%v, rootCalled=%v), want (nil, false, true)", err, handled, rootCalled)
	}

	// Unavailable assetRoot maps any OS error (or nil/empty root) to fixed assets_unavailable.
	unavailableAssetPlatforms := map[string]desktopPlatform{
		"error": badAssetRoot,
		"nil":   {},
		"empty": {assetRoot: func() (string, error) { return "", nil }},
	}
	for kind, p := range unavailableAssetPlatforms {
		for _, method := range []string{"retireRoutingAssets", "prepareRoutingAssets", "runXrayFromJson", "ping", "validateConfig", "profileHostMappings"} {
			data, err, handled := dispatchDesktopRequest(p, method, json.RawMessage(`{}`))
			if !handled || data != nil || err == nil || err.Error() != "assets_unavailable" {
				t.Fatalf("assetRoot=%s %s: got (%#v, %v, %v), want (nil, assets_unavailable, true)", kind, method, data, err, handled)
			}
		}
	}

	// prepareRoutingAssets with valid root rejects invalid JSON with invalid_assets.
	validRoot := desktopPlatform{assetRoot: func() (string, error) { return t.TempDir(), nil }}
	if data, err, handled := dispatchDesktopRequest(validRoot, "prepareRoutingAssets", json.RawMessage(`{`)); !handled || data != nil || err == nil || err.Error() != "invalid_assets" {
		t.Fatalf("prepareRoutingAssets invalid json: got (%#v, %v, %v), want (nil, invalid_assets, true)", data, err, handled)
	}

	// Unavailable catalogRoot maps any OS error (or nil/empty root) to fixed storage_unavailable.
	acquireCalled := false
	opCalled := false
	unavailableCatalogPlatforms := map[string]desktopPlatform{
		"error": {
			catalogRoot:      func() (string, error) { return "", errors.New("HOME unset") },
			acquireCatalog:   func(string) error { acquireCalled = true; return nil },
			catalogOperation: func(string, string, json.RawMessage) (any, error) { opCalled = true; return nil, nil },
		},
		"nil": {
			acquireCatalog:   func(string) error { acquireCalled = true; return nil },
			catalogOperation: func(string, string, json.RawMessage) (any, error) { opCalled = true; return nil, nil },
		},
		"empty": {
			catalogRoot:      func() (string, error) { return "", nil },
			acquireCatalog:   func(string) error { acquireCalled = true; return nil },
			catalogOperation: func(string, string, json.RawMessage) (any, error) { opCalled = true; return nil, nil },
		},
	}
	for kind, p := range unavailableCatalogPlatforms {
		for _, method := range []string{"acquireCatalog", "loadCatalog", "saveCatalog", "setAsideCatalog"} {
			acquireCalled, opCalled = false, false
			data, err, handled := dispatchDesktopRequest(p, method, json.RawMessage(`{}`))
			if !handled || data != nil || err == nil || err.Error() != "storage_unavailable" {
				t.Fatalf("catalogRoot=%s %s: got (%#v, %v, %v), want (nil, storage_unavailable, true)", kind, method, data, err, handled)
			}
			if acquireCalled || opCalled {
				t.Fatalf("catalogRoot=%s %s invoked hook despite root error", kind, method)
			}
		}
	}
}

func TestDispatchDesktopRequestAssetLoadingAndPingHooks(t *testing.T) {
	restoreAssetReader(t)

	root := t.TempDir()
	revision := strings.Repeat("a", 64)
	revDir := filepath.Join(root, revision)
	if err := os.Mkdir(revDir, 0o700); err != nil {
		t.Fatal(err)
	}
	geoIPBytes, err := proto.Marshal(&geodata.GeoIPList{
		Entry: []*geodata.GeoIP{{Code: "TEST", Cidr: []*geodata.CIDR{{Ip: []byte{192, 0, 2, 0}, Prefix: 24}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(revDir, "geoip.dat"), geoIPBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	type pingHookOutcome struct {
		data    any
		err     error
		handled bool
	}
	var hookCalls int
	var gotPacketPath bool
	var gotAssets map[string][]byte
	var gotPayload json.RawMessage
	var hookResult pingHookOutcome

	p := desktopPlatform{
		assetRoot: func() (string, error) { return root, nil },
		onPingLoaded: func(payload json.RawMessage, packetPath bool, assets map[string][]byte) (any, error, bool) {
			hookCalls++
			gotPayload = payload
			gotPacketPath = packetPath
			gotAssets = assets
			return hookResult.data, hookResult.err, hookResult.handled
		},
	}

	// Non-ping asset methods load assets via useAssets, never invoke onPingLoaded, and pass through.
	revPayload := json.RawMessage(`{"assetRevision":"` + revision + `"}`)
	for _, method := range []string{"runXrayFromJson", "validateConfig", "profileHostMappings"} {
		hookCalls = 0
		beforeGen := filesystem.AssetGeneration.Load()
		data, err, handled := dispatchDesktopRequest(p, method, revPayload)
		if handled || data != nil || err != nil {
			t.Fatalf("%s: got (%#v, %v, %v), want (nil, nil, false)", method, data, err, handled)
		}
		if hookCalls != 0 {
			t.Fatalf("%s unexpectedly called onPingLoaded %d times", method, hookCalls)
		}
		if filesystem.AssetGeneration.Load() <= beforeGen {
			t.Fatalf("%s did not advance AssetGeneration", method)
		}
		reader, err := filesystem.NewAssetReader("geoip.dat")
		if err != nil {
			t.Fatalf("%s did not install geoip.dat: %v", method, err)
		}
		loaded, _ := io.ReadAll(reader)
		reader.Close()
		if string(loaded) != string(geoIPBytes) {
			t.Fatalf("%s installed wrong geoip bytes", method)
		}
	}

	// ping with packetPath: true passes packetPath=true so physical bind/probe can skip and pass through.
	hookCalls = 0
	hookResult = pingHookOutcome{nil, nil, false}
	packetPayload := json.RawMessage(`{"assetRevision":"` + revision + `","packetPath":true}`)
	if data, err, handled := dispatchDesktopRequest(p, "ping", packetPayload); handled || data != nil || err != nil {
		t.Fatalf("ping packetPath=true: got (%#v, %v, %v), want (nil, nil, false)", data, err, handled)
	}
	if hookCalls != 1 || !gotPacketPath || string(gotPayload) != string(packetPayload) || string(gotAssets["geoip.dat"]) != string(geoIPBytes) {
		t.Fatalf("ping packetPath=true hook args: calls=%d packetPath=%v payload=%s assets=%d", hookCalls, gotPacketPath, gotPayload, len(gotAssets))
	}

	// ping with packetPath: false and hook returning handled data (Linux physical probe style).
	hookCalls = 0
	hookResult = pingHookOutcome{map[string]any{"delay": int64(25)}, nil, true}
	physicalPayload := json.RawMessage(`{"assetRevision":"` + revision + `","packetPath":false}`)
	data, err, handled := dispatchDesktopRequest(p, "ping", physicalPayload)
	if !handled || err != nil || !reflect.DeepEqual(data, map[string]any{"delay": int64(25)}) {
		t.Fatalf("ping handled success: got (%#v, %v, %v)", data, err, handled)
	}
	if hookCalls != 1 || gotPacketPath {
		t.Fatalf("ping handled success hook args: calls=%d packetPath=%v", hookCalls, gotPacketPath)
	}

	// ping with packetPath: false and hook returning handled error (Windows bindPhysicalRoutes failure style).
	hookCalls = 0
	hookResult = pingHookOutcome{nil, errors.New("ping_failed"), true}
	data, err, handled = dispatchDesktopRequest(p, "ping", physicalPayload)
	if !handled || data != nil || err == nil || err.Error() != "ping_failed" {
		t.Fatalf("ping handled error: got (%#v, %v, %v), want (nil, ping_failed, true)", data, err, handled)
	}

	// Empty assetRevision clears active assets and still invokes onPingLoaded.
	hookCalls = 0
	hookResult = pingHookOutcome{nil, nil, false}
	if data, err, handled := dispatchDesktopRequest(p, "ping", json.RawMessage(`{}`)); handled || data != nil || err != nil {
		t.Fatalf("ping empty revision: got (%#v, %v, %v), want (nil, nil, false)", data, err, handled)
	}
	if hookCalls != 1 || len(gotAssets) != 0 {
		t.Fatalf("ping empty revision hook: calls=%d assets=%d", hookCalls, len(gotAssets))
	}
	if _, err := filesystem.NewAssetReader("geoip.dat"); err == nil || err.Error() != "asset_unavailable" {
		t.Fatalf("empty revision did not clear prior asset reader: err=%v", err)
	}

	// ping with nil onPingLoaded still installs assets and passes through.
	noHook := desktopPlatform{assetRoot: p.assetRoot}
	if data, err, handled := dispatchDesktopRequest(noHook, "ping", physicalPayload); handled || data != nil || err != nil {
		t.Fatalf("ping nil hook: got (%#v, %v, %v), want (nil, nil, false)", data, err, handled)
	}

	// readAssets failures return handled errors and skip onPingLoaded.
	for _, tc := range []struct {
		payload string
		wantErr string
	}{
		{`{"assetRevision":"not-hex"}`, "invalid_assets"},
		{`{"assetRevision":"` + strings.Repeat("b", 64) + `"}`, "assets_missing"},
	} {
		hookCalls = 0
		data, err, handled := dispatchDesktopRequest(p, "ping", json.RawMessage(tc.payload))
		if !handled || data != nil || err == nil || err.Error() != tc.wantErr {
			t.Fatalf("ping %s: got (%#v, %v, %v), want (nil, %s, true)", tc.payload, data, err, handled, tc.wantErr)
		}
		if hookCalls != 0 {
			t.Fatalf("ping %s invoked onPingLoaded despite readAssets failure", tc.payload)
		}
	}
}

func TestDispatchDesktopRequestPrepareAndRetireRoutingAssets(t *testing.T) {
	derived := filepath.Join(t.TempDir(), "Elarni", "assets")
	evil := t.TempDir()
	evilRev := strings.Repeat("e", 64)
	if err := os.Mkdir(filepath.Join(evil, evilRev), 0o700); err != nil {
		t.Fatal(err)
	}

	p := desktopPlatform{
		assetRoot: func() (string, error) { return derived, nil },
		validateAssetRequest: func(payload json.RawMessage) error {
			var fields struct {
				Proxy      string `json:"proxy"`
				ConfigJSON string `json:"configJSON"`
			}
			return json.Unmarshal(payload, &fields)
		},
	}

	// prepareRoutingAssets creates a revision in derived root and ignores payload root.
	prepPayload, _ := json.Marshal(map[string]any{"root": evil, "files": map[string]string{}})
	prepData, err, handled := dispatchDesktopRequest(p, "prepareRoutingAssets", prepPayload)
	if !handled || err != nil {
		t.Fatalf("prepareRoutingAssets: got (%#v, %v, %v)", prepData, err, handled)
	}
	encoded, _ := json.Marshal(prepData)
	var prepared struct {
		AssetRevision string `json:"assetRevision"`
	}
	if json.Unmarshal(encoded, &prepared) != nil || len(prepared.AssetRevision) != 64 {
		t.Fatalf("unexpected prepared response: %s", encoded)
	}
	if _, err := os.Stat(filepath.Join(derived, prepared.AssetRevision)); err != nil {
		t.Fatalf("prepared revision missing in derived root: %v", err)
	}

	// Add a kept revision and a legacy UUID folder (desktop retire uses legacyUUID=false).
	keepRev := strings.Repeat("1", 64)
	legacyUUID := "11111111-2222-3333-4444-555555555555"
	for _, dir := range []string{keepRev, legacyUUID} {
		if err := os.Mkdir(filepath.Join(derived, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	retPayload, _ := json.Marshal(map[string]any{"root": evil, "keep": []string{keepRev}, "configJSON": 123})
	retData, err, handled := dispatchDesktopRequest(p, "retireRoutingAssets", retPayload)
	if !handled || err != nil || !reflect.DeepEqual(retData, map[string]any{"root": derived}) {
		t.Fatalf("retireRoutingAssets: got (%#v, %v, %v)", retData, err, handled)
	}
	if _, err := os.Stat(filepath.Join(derived, prepared.AssetRevision)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unkept revision was not removed")
	}
	if _, err := os.Stat(filepath.Join(derived, keepRev)); err != nil {
		t.Fatalf("kept revision disappeared: %v", err)
	}
	if _, err := os.Stat(filepath.Join(derived, legacyUUID)); err != nil {
		t.Fatalf("legacy UUID directory should not be retired on desktop: %v", err)
	}
	if _, err := os.Stat(filepath.Join(evil, evilRev)); err != nil {
		t.Fatal("retireRoutingAssets touched payload root")
	}

	// When geo.Retire fails (invalid keep revision), retireRoutingAssets preserves {"root": derived}.
	badKeep := json.RawMessage(`{"keep":["not-a-revision"]}`)
	retData, err, handled = dispatchDesktopRequest(p, "retireRoutingAssets", badKeep)
	if !handled || err == nil || err.Error() != "invalid_assets" || !reflect.DeepEqual(retData, map[string]any{"root": derived}) {
		t.Fatalf("retireRoutingAssets bad keep: got (%#v, %v, %v), want (root map, invalid_assets, true)", retData, err, handled)
	}
}

func TestDispatchDesktopRequestCatalogDispatch(t *testing.T) {
	catalogRoot := filepath.Join(t.TempDir(), "Elarni")

	var acquireErr error
	var gotAcquireRoot string
	var gotOps []string

	p := desktopPlatform{
		catalogRoot: func() (string, error) { return catalogRoot, nil },
		acquireCatalog: func(root string) error {
			gotAcquireRoot = root
			return acquireErr
		},
		catalogOperation: func(root, method string, payload json.RawMessage) (any, error) {
			gotOps = append(gotOps, method+"|"+root+"|"+string(payload))
			switch method {
			case "loadCatalog":
				return map[string]any{"version": 1, "revision": "abc"}, nil
			case "saveCatalog":
				return map[string]any{"revision": "def"}, nil
			case "setAsideCatalog":
				return map[string]any{"setAside": true, "name": "catalog.unreadable"}, nil
			default:
				return nil, errors.New("unexpected")
			}
		},
	}

	// acquireCatalog returns {} on both success and error.
	data, err, handled := dispatchDesktopRequest(p, "acquireCatalog", json.RawMessage(`{}`))
	if !handled || err != nil || !reflect.DeepEqual(data, map[string]any{}) || gotAcquireRoot != catalogRoot {
		t.Fatalf("acquireCatalog success: got (%#v, %v, %v) root=%q", data, err, handled, gotAcquireRoot)
	}

	acquireErr = errors.New("storage_busy")
	data, err, handled = dispatchDesktopRequest(p, "acquireCatalog", json.RawMessage(`{}`))
	if !handled || err == nil || err.Error() != "storage_busy" || !reflect.DeepEqual(data, map[string]any{}) {
		t.Fatalf("acquireCatalog error: got (%#v, %v, %v), want (empty map, storage_busy, true)", data, err, handled)
	}

	for _, tc := range []struct {
		method   string
		payload  string
		wantData map[string]any
	}{
		{"loadCatalog", `{}`, map[string]any{"version": 1, "revision": "abc"}},
		{"saveCatalog", `{"revision":"abc","catalog":{}}`, map[string]any{"revision": "def"}},
		{"setAsideCatalog", `{"revision":"abc"}`, map[string]any{"setAside": true, "name": "catalog.unreadable"}},
	} {
		data, err, handled := dispatchDesktopRequest(p, tc.method, json.RawMessage(tc.payload))
		if !handled || err != nil || !reflect.DeepEqual(data, tc.wantData) {
			t.Fatalf("%s: got (%#v, %v, %v), want (%#v, nil, true)", tc.method, data, err, handled, tc.wantData)
		}
	}

	wantOps := []string{
		"loadCatalog|" + catalogRoot + "|{}",
		"saveCatalog|" + catalogRoot + `|{"revision":"abc","catalog":{}}`,
		"setAsideCatalog|" + catalogRoot + `|{"revision":"abc"}`,
	}
	if !reflect.DeepEqual(gotOps, wantOps) {
		t.Fatalf("catalog operations = %v, want %v", gotOps, wantOps)
	}

	// Catalog operation errors propagate unchanged with handled == true.
	p.catalogOperation = func(string, string, json.RawMessage) (any, error) {
		return nil, errors.New("storage_conflict")
	}
	data, err, handled = dispatchDesktopRequest(p, "saveCatalog", json.RawMessage(`{"revision":"stale"}`))
	if !handled || data != nil || err == nil || err.Error() != "storage_conflict" {
		t.Fatalf("saveCatalog conflict: got (%#v, %v, %v), want (nil, storage_conflict, true)", data, err, handled)
	}
}
