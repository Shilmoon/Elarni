package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/libxray/share"
	"github.com/xtls/libxray/xray"
	xerrors "github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/transport/internet"
)

func TestNativeFailureRetainsTypedProbeDiagnostics(t *testing.T) {
	result := nativeResponse(map[string]any{"delay": 10000, "diagnostics": map[string]any{"stage": "target_request", "code": "connection_refused"}}, errors.New("ping_failed"))
	var response struct {
		Success bool
		Error   string
		Data    struct{ Diagnostics struct{ Stage, Code string } }
	}
	if json.Unmarshal([]byte(result), &response) != nil || response.Success || response.Error != "ping_failed" || response.Data.Diagnostics.Code != "connection_refused" || response.Data.Diagnostics.Stage != "target_request" {
		t.Fatal("native probe failure lost its diagnostics")
	}
}

func TestXrayStartupReportsStageAndCanRetryAfterPortConflict(t *testing.T) {
	if instance, err := xray.StartXrayFromJSON(`{"outbounds":[{"protocol":"invalid-fixture"}]}`); instance != nil || err == nil || !strings.HasPrefix(err.Error(), "xray_config_invalid:") {
		t.Fatalf("invalid configuration did not report its stage: %v", err)
	}
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	config := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":%d}],"outbounds":[{"protocol":"freedom"}]}`, occupied.Addr().(*net.TCPAddr).Port)
	if instance, err := xray.StartXrayFromJSON(config); instance != nil || err == nil || !strings.HasPrefix(err.Error(), "xray_start_failed:") {
		t.Fatalf("port conflict did not report its stage: %v", err)
	}
	occupied.Close()
	instance, err := xray.StartXrayFromJSON(config)
	if err != nil {
		t.Fatalf("retry after port release failed: %v", err)
	}
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestPersistedProfilesCannotEnableLocalFileSideEffects(t *testing.T) {
	config := `{"log":{"loglevel":"none"},"outbounds":[{"protocol":"vless","settings":{"address":"127.0.0.1","port":1,"id":"00000000-0000-4000-8000-000000000001","encryption":"none"},"streamSettings":{"security":"reality","realitySettings":{"fingerprint":"chrome","publicKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","serverName":"example.org","MasterKeyLog":"/never-write/keys.log"}}}]}`
	if instance, err := xray.StartXrayFromJSON(config); err == nil {
		_ = instance.Close()
		t.Error("runtime accepted persisted key logging")
	} else if !strings.Contains(err.Error(), "key logging") {
		t.Errorf("runtime failed for unrelated reason: %v", err)
	}
	payload, _ := json.Marshal(map[string]string{"configJSON": config})
	if _, err, handled := dataRequest("validateConfig", payload); !handled || err == nil {
		t.Error("preflight accepted persisted key logging")
	}
	_, _, _, err := xray.PingJSONWithPreparation(context.Background(), config, 1, "http://127.0.0.1:1", "", "GET", "default", "baseline", 0, nil)
	if err == nil || !strings.Contains(err.Error(), "key logging") {
		t.Errorf("probe did not reject persisted key logging before startup: %v", err)
	}
}

func TestValidateConfigDoesNotStartListenersOrTUN(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	t.Setenv("xray.tun.fd", "-1")
	config, _ := json.Marshal(map[string]any{
		"log": map[string]any{"loglevel": "none"},
		"inbounds": []any{
			map[string]any{"protocol": "socks", "listen": "127.0.0.1", "port": listener.Addr().(*net.TCPAddr).Port},
			map[string]any{"protocol": "tun", "settings": map[string]any{"name": "elarni-preflight-fixture"}},
		},
		"outbounds": []any{map[string]any{"protocol": "freedom"}},
	})
	for _, fixture := range []struct {
		config string
		valid  bool
	}{{string(config), true}, {`{"outbounds":[{"protocol":"private-secret"}]}`, false}} {
		request, _ := json.Marshal(map[string]any{"apiVersion": 1, "method": "validateConfig",
			"payload": map[string]any{"configJSON": fixture.config}})
		result := dispatch(string(request))
		var reply struct {
			Success bool
			Data    struct{ Valid bool }
		}
		if json.Unmarshal([]byte(result.text), &reply) != nil || reply.Success != fixture.valid ||
			reply.Data.Valid != fixture.valid || result.run || xray.GetXrayState() || strings.Contains(result.text, "private-secret") {
			t.Fatalf("preflight response: %s", result.text)
		}
	}
}

func TestDispatchOnlyAcceptsSafeOperationsAndRedactsErrors(t *testing.T) {
	for _, request := range []string{
		`{"apiVersion":1,"method":"runXray","payload":{"configPath":"private-secret"}}`,
		`{"apiVersion":2,"method":"importClientProfiles","payload":{"text":"private-secret"}}`,
		`{"apiVersion":1,"method":"importClientProfiles","payload":{"text":"private-secret"}}`,
		`{"apiVersion":1,"method":"runXrayFromJson","payload":{"configJSON":"private-secret"}}`,
		strings.Repeat("x", maxMessage+1),
	} {
		result := dispatch(request)
		var decoded struct{ Success bool }
		if result.run || json.Unmarshal([]byte(result.text), &decoded) != nil || decoded.Success || strings.Contains(result.text, "private-secret") {
			t.Fatalf("unsafe response: %s", result.text)
		}
	}
}

// An import failure is one fixed code, except the one whose reason the user can act on.
func TestImportFailureNamesAnUnencryptedServer(t *testing.T) {
	for link, code := range map[string]string{
		"vless://00000000-0000-4000-8000-000000000001@8.8.8.8:443?encryption=none&security=none": "unencrypted_server",
		"vless://broken": "unsupported_profile",
	} {
		request, _ := json.Marshal(map[string]any{"apiVersion": 1, "method": "importClientProfiles", "payload": map[string]any{"text": link}})
		if result := dispatch(string(request)); result.text != `{"success":false,"error":"`+code+`"}` {
			t.Fatalf("%s: %s", link, result.text)
		}
	}
}

// A server's share link takes its name from the outbound tag; an outbound with no link is one fixed code.
func TestShareLinkConversionNamesTheServer(t *testing.T) {
	convert := func(protocol string) response {
		xrayJSON := `{"outbounds":[{"protocol":"` + protocol + `","tag":"Named",` +
			`"settings":{"servers":[{"address":"127.0.0.1","port":1080}]}}]}`
		request, _ := json.Marshal(map[string]any{"apiVersion": 1, "method": "convertXrayJsonToShareLinks",
			"payload": map[string]any{"xrayJson": xrayJSON}})
		return dispatch(string(request))
	}
	for protocol, prefix := range map[string]string{
		"socks": "socks://",
		"http":  "http://",
	} {
		result := convert(protocol)
		var reply struct {
			Success bool
			Data    struct{ Links string }
		}
		if json.Unmarshal([]byte(result.text), &reply) != nil || !reply.Success || result.run ||
			!strings.HasPrefix(reply.Data.Links, prefix) || !strings.HasSuffix(reply.Data.Links, "#Named") {
			t.Fatalf("a %s server's link: %s", protocol, result.text)
		}
	}
	// libXray writes no link for WireGuard.
	if result := convert("wireguard"); result.text != `{"success":false,"error":"sharing_failed"}` {
		t.Fatalf("an outbound with no link: %s", result.text)
	}
}

func TestParentEOFDuringStartupDoesNotWaitForStartup(t *testing.T) {
	input, parent := io.Pipe()
	defer input.Close()
	defer parent.Close()
	started, release, stopped := make(chan struct{}), make(chan struct{}), make(chan struct{})
	defer close(release)
	done := make(chan int, 1)
	go func() {
		done <- serve(input, io.Discard, func(string) response {
			close(started)
			<-release
			return response{}
		}, func() error { close(stopped); return nil }, func() bool { return true }, nil)
	}()
	_, _ = io.WriteString(parent, "{}\n")
	<-started
	_ = parent.Close()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit %d", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("EOF waited for startup")
	}
	<-stopped
}

func TestParentEOFAfterReadinessStopsCore(t *testing.T) {
	input, parent := io.Pipe()
	output, child := io.Pipe()
	defer input.Close()
	defer parent.Close()
	defer output.Close()
	defer child.Close()
	stopped := make(chan struct{})
	done := make(chan int, 1)
	go func() {
		done <- serve(input, child, func(string) response {
			return response{text: `{"success":true}`, run: true}
		}, func() error { close(stopped); return nil }, func() bool { return true }, nil)
	}()
	_, _ = io.WriteString(parent, "{}\n")
	line, err := bufio.NewReader(output).ReadString('\n')
	if err != nil || line != "{\"success\":true}\n" {
		t.Fatal("missing readiness response")
	}
	_ = parent.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("core survived parent EOF")
	}
	<-stopped
}

// A running local proxy core takes the outbounds of a reserve policy's missing servers on its
// input, without a reply; any other later line ends it, as a second one-shot command does.
func TestLocalProxyCoreTakesRestoresOnly(t *testing.T) {
	input, parent := io.Pipe()
	output, child := io.Pipe()
	defer input.Close()
	defer parent.Close()
	defer output.Close()
	defer child.Close()
	restored := make(chan string, 1)
	done := make(chan int, 1)
	go func() {
		done <- serve(input, child, func(raw string) response {
			if strings.Contains(raw, "restoreFailover") {
				// The production dispatch takes it to the core, which has no selector here.
				result := dispatch(raw)
				restored <- result.text
				return result
			}
			return response{text: `{"success":true}`, run: true}
		}, func() error { return nil }, func() bool { return true }, nil)
	}()
	_, _ = io.WriteString(parent, `{"method":"runXrayFromJson","payload":{}}`+"\n")
	reader := bufio.NewReader(output)
	if line, err := reader.ReadString('\n'); err != nil || line != "{\"success\":true}\n" {
		t.Fatal("missing readiness response")
	}
	_, _ = io.WriteString(parent, `{"apiVersion":1,"method":"restoreFailover","payload":{"restoreToken":"t","outbounds":[]}}`+"\n")
	select {
	case text := <-restored:
		if text != `{"success":false,"error":"failover_restore_failed"}` {
			t.Fatalf("the restore did not reach the core: %s", text)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the restore was not taken")
	}
	_, _ = io.WriteString(parent, `{"apiVersion":1,"method":"stopXray"}`+"\n")
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("another command did not end the core")
	}
}

type failedWriter struct{}

func (failedWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

func TestOutputFailureStopsCore(t *testing.T) {
	input, parent := io.Pipe()
	defer input.Close()
	defer parent.Close()
	go func() { _, _ = io.WriteString(parent, "{}\n") }()
	stopped := false
	code := serve(input, failedWriter{}, func(string) response {
		return response{text: `{"success":true}`, run: true}
	}, func() error { stopped = true; return nil }, func() bool { return true }, nil)
	if code != 1 || !stopped {
		t.Fatal("output failure did not stop the core")
	}
}

type blockedWriter struct{ started, release chan struct{} }

func (w blockedWriter) Write(data []byte) (int, error) {
	close(w.started)
	<-w.release
	return len(data), nil
}

func TestParentEOFWhileOutputIsBlockedStopsCore(t *testing.T) {
	input, parent := io.Pipe()
	defer input.Close()
	defer parent.Close()
	writer := blockedWriter{make(chan struct{}), make(chan struct{})}
	defer close(writer.release)
	done := make(chan int, 1)
	go func() {
		done <- serve(input, writer, func(string) response {
			return response{text: `{"success":true}`, run: true}
		}, func() error { return nil }, func() bool { return true }, nil)
	}()
	_, _ = io.WriteString(parent, "{}\n")
	<-writer.started
	_ = parent.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("EOF waited for a blocked output pipe")
	}
}

func TestOversizedInputNeverInvokesCore(t *testing.T) {
	called := false
	serve(bytes.NewReader(bytes.Repeat([]byte("x"), maxMessage+1)), io.Discard,
		func(string) response { called = true; return response{} },
		func() error { return nil }, func() bool { return false }, nil)
	if called {
		t.Fatal("oversized input reached the core")
	}
}

func TestVPNSessionReconnectAndOwnerEOF(t *testing.T) {
	input, parent := io.Pipe()
	output, child := io.Pipe()
	defer input.Close()
	defer parent.Close()
	defer output.Close()
	defer child.Close()
	stopped := make(chan struct{})
	done := make(chan int, 1)
	go func() {
		done <- serve(input, child, func(raw string) response {
			var request struct {
				Method string `json:"method"`
			}
			_ = json.Unmarshal([]byte(raw), &request)
			return response{text: `{"success":true}`, run: request.Method == "runVPN", session: request.Method == "runVPN"}
		}, func() error { close(stopped); return nil }, func() bool { return true }, func() bool { return true })
	}()
	reader := bufio.NewReader(output)
	for _, method := range []string{"runVPN", "stopVPN", "runVPN", "stopVPN"} {
		_, _ = io.WriteString(parent, `{"apiVersion":1,"method":"`+method+`","payload":{"reuseSession":true}}`+"\n")
		line, err := reader.ReadString('\n')
		if err != nil || line != "{\"success\":true}\n" {
			t.Fatal("session command failed", method, err)
		}
		select {
		case <-stopped:
			t.Fatal("session owner stopped between tunnels")
		default:
		}
	}
	_ = parent.Close()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit %d", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("idle session survived owner EOF")
	}
	<-stopped
}

// Regression: any failed start or lost tunnel ended the session, so the next
// connect asked for UAC or polkit consent again.
func TestVPNSessionOwnerOutlivesFailedStartsAndLostTunnels(t *testing.T) {
	input, parent := io.Pipe()
	output, child := io.Pipe()
	defer input.Close()
	defer parent.Close()
	defer output.Close()
	defer child.Close()
	var alive, tunnel, refuse, lost atomic.Bool
	alive.Store(true)
	refuse.Store(true)
	up := func() bool {
		if tunnel.Load() {
			return true
		}
		if lost.CompareAndSwap(true, false) {
			// The child's last lines land right before its loss, after this tick read the log.
			xray.AppendLogs([]xray.LogEntry{{Time: 1, Level: "error", Text: "the core stopped"}})
		}
		return false
	}
	done := make(chan int, 1)
	go func() {
		done <- serve(input, child, func(raw string) response {
			var request struct {
				Method string `json:"method"`
			}
			_ = json.Unmarshal([]byte(raw), &request)
			run := request.Method == "runVPN"
			if run && refuse.Load() {
				return response{text: `{"success":false,"error":"vpn_core_failed"}`, session: true}
			}
			tunnel.Store(run)
			return response{text: `{"success":true}`, run: run, session: run}
		}, func() error { return nil }, alive.Load, up)
	}()
	lines := make(chan string, 8)
	go func() {
		reader := bufio.NewReader(output)
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				close(lines)
				return
			}
			lines <- line
		}
	}()
	expect := func(want string) {
		t.Helper()
		select {
		case line := <-lines:
			if line != want+"\n" {
				t.Fatalf("got %q, want %q", line, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("no %s", want)
		}
	}
	command := func(method, want string) {
		t.Helper()
		_, _ = io.WriteString(parent, `{"apiVersion":1,"method":"`+method+`","payload":{"reuseSession":true}}`+"\n")
		expect(want)
	}
	command("runVPN", `{"success":false,"error":"vpn_core_failed"}`)
	refuse.Store(false)
	command("runVPN", `{"success":true}`)
	lost.Store(true)
	tunnel.Store(false) // The tunnel ends by itself; the owner stays.
	select {
	case line := <-lines:
		if !strings.Contains(line, `"event":"logs"`) || !strings.Contains(line, "the core stopped") {
			t.Fatalf("got %q, want the lost tunnel's last lines", line)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the lost tunnel's last lines were dropped")
	}
	expect(`{"event":"stopped"}`)
	refuse.Store(true) // A failed reconnect inside the session keeps the owner too.
	command("runVPN", `{"success":false,"error":"vpn_core_failed"}`)
	refuse.Store(false)
	command("runVPN", `{"success":true}`)
	command("stopVPN", `{"success":true}`)
	alive.Store(false) // An owner that went ends the session.
	select {
	case code := <-done:
		if code != 1 {
			t.Fatalf("exit %d", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the session outlived its owner")
	}
	_ = child.Close()
	for line := range lines {
		t.Fatalf("unexpected output %q", line)
	}
}

// A reload leaves the session as it is: the tunnel stays the active one whether it took the new
// routing or refused it, and with no tunnel the reload is answered without reaching the runtime.
func TestVPNSessionReloadsTheRunningTunnel(t *testing.T) {
	input, parent := io.Pipe()
	output, child := io.Pipe()
	defer input.Close()
	defer parent.Close()
	defer output.Close()
	defer child.Close()
	var reloads atomic.Int32
	done := make(chan int, 1)
	go func() {
		done <- serve(input, child, func(raw string) response {
			var request struct {
				Method string `json:"method"`
			}
			_ = json.Unmarshal([]byte(raw), &request)
			if request.Method == "reloadVPN" {
				// The first is taken, the second refused; neither says "run".
				if reloads.Add(1) == 1 {
					return response{text: `{"success":true}`}
				}
				return response{text: `{"success":false,"error":"vpn_reload_restart"}`}
			}
			return response{text: `{"success":true}`, run: request.Method == "runVPN", session: request.Method == "runVPN"}
		}, func() error { return nil }, func() bool { return true }, func() bool { return true })
	}()
	reader := bufio.NewReader(output)
	for _, step := range [][2]string{
		{"runVPN", `{"success":true}`},
		{"reloadVPN", `{"success":true}`},
		{"reloadVPN", `{"success":false,"error":"vpn_reload_restart"}`},
		// Still the active tunnel: a second start is refused by ending the session, so a stop must work.
		{"stopVPN", `{"success":true}`},
		// No tunnel: answered here.
		{"reloadVPN", `{"success":false,"error":"vpn_reload_restart"}`},
		{"runVPN", `{"success":true}`},
	} {
		_, _ = io.WriteString(parent, `{"apiVersion":1,"method":"`+step[0]+`","payload":{"reuseSession":true}}`+"\n")
		line, err := reader.ReadString('\n')
		if err != nil || line != step[1]+"\n" {
			t.Fatalf("%s answered %q %v", step[0], line, err)
		}
	}
	if reloads.Load() != 2 {
		t.Fatalf("%d reloads reached the runtime", reloads.Load())
	}
	_ = parent.Close()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit %d", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the session survived its owner")
	}
}

func TestVPNSessionRejectsUnrelatedCommandsAndCancelsRestart(t *testing.T) {
	for _, method := range []string{"importClientProfiles", "runVPN"} {
		t.Run(method, func(t *testing.T) {
			requests := make(chan string, 1)
			closed := make(chan struct{})
			requests <- `{"apiVersion":1,"method":"` + method + `"}`
			called := false
			if serveVPNSession(requests, closed, io.Discard, func(string) response { called = true; return response{} }, func() bool { return true }, func() bool { return true }, true, false, 0) != 1 || called {
				t.Fatal("unexpected command reached the runtime")
			}
		})
	}
	requests := make(chan string, 1)
	closed, started, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	defer close(release)
	done := make(chan int, 1)
	requests <- `{"apiVersion":1,"method":"stopVPN"}`
	go func() {
		done <- serveVPNSession(requests, closed, io.Discard, func(string) response { close(started); <-release; return response{} }, func() bool { return true }, func() bool { return true }, true, false, 0)
	}()
	<-started
	close(closed)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("session cancellation waited for command")
	}
}

func TestCatalogLeaseServesStorageUntilOwnerEOF(t *testing.T) {
	input, parent := io.Pipe()
	output, child := io.Pipe()
	defer input.Close()
	defer parent.Close()
	defer output.Close()
	defer child.Close()
	replies := map[string][]string{
		"acquireCatalog": {`{"success":true}`},
		"loadCatalog":    {`{"success":true,"data":{"revision":""}}`},
		// A rejected write is a reply, not the end of the lease.
		"saveCatalog": {`{"success":false,"error":"storage_conflict"}`, `{"success":true,"data":{"revision":"r"}}`},
		// Each Windows connect first checks for a crashed helper's DNS guard.
		"staleVPNGuard": {`{"success":true,"data":{"stale":false}}`},
		// Reset sets an unreadable catalog aside under the same lease.
		"setAsideCatalog": {`{"success":true,"data":{"setAside":true,"name":"catalog.unreadable-20261121T000000Z.dpapi"}}`},
		// The system proxy asks for the names of other VPNs' networks at its start and each check.
		"otherVPNNames": {`{"success":true,"data":{"names":["corp.internal"]}}`},
		// A connection in VPN mode asks for the other VPNs that are up, at its start and each minute.
		"otherVPNs": {`{"success":true,"data":{"vpns":[{"name":"Tailscale","full":false}]}}`},
	}
	var invoked []string
	done := make(chan int, 1)
	go func() {
		code := serve(input, child, func(raw string) response {
			var request struct {
				Method string `json:"method"`
			}
			_ = json.Unmarshal([]byte(raw), &request)
			invoked = append(invoked, request.Method)
			text := replies[request.Method][0]
			replies[request.Method] = replies[request.Method][1:]
			return response{text: text, hold: request.Method == "acquireCatalog"}
		}, func() error { return nil }, func() bool { return false }, nil)
		_ = child.Close() // An early exit fails the read below instead of hanging it.
		done <- code
	}()
	reader := bufio.NewReader(output)
	for _, method := range []string{"acquireCatalog", "loadCatalog", "saveCatalog", "staleVPNGuard", "otherVPNNames", "otherVPNs", "setAsideCatalog", "saveCatalog"} {
		_, _ = io.WriteString(parent, `{"apiVersion":1,"method":"`+method+`","payload":{}}`+"\n")
		line, err := reader.ReadString('\n')
		if err != nil || !strings.HasPrefix(line, `{"success":`) {
			t.Fatal("lease command failed", method, err)
		}
	}
	_ = parent.Close()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit %d", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("lease survived owner EOF")
	}
	if strings.Join(invoked, ",") != "acquireCatalog,loadCatalog,saveCatalog,staleVPNGuard,otherVPNNames,otherVPNs,setAsideCatalog,saveCatalog" {
		t.Fatal("unexpected lease commands", invoked)
	}
}

// On Windows the app sends its storage methods to the lease it holds, and a lease ends on a
// method it does not serve: the app then has no answer and no lease.
func TestCatalogLeaseServesEveryStorageMethodOfTheApp(t *testing.T) {
	source, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "lib", "desktop_proxy_runtime.dart"))
	if err != nil {
		t.Skip("the app's source is not beside this module:", err)
	}
	set := regexp.MustCompile(`(?s)storage = \{(.*?)\}\.contains\(method\)`).FindSubmatch(source)
	if set == nil {
		t.Fatal("the app's storage methods were not found in desktop_proxy_runtime.dart")
	}
	methods := regexp.MustCompile(`'([A-Za-z]+)'`).FindAllSubmatch(set[1], -1)
	if len(methods) < 4 {
		t.Fatalf("%d storage methods read from the app's source", len(methods))
	}
	for _, method := range methods {
		requests := make(chan string, 1)
		requests <- `{"apiVersion":1,"method":"` + string(method[1]) + `","payload":{}}`
		closed := make(chan struct{})
		served := make(chan struct{})
		done := make(chan int, 1)
		go func() {
			done <- serveCatalogLease(requests, closed, io.Discard, func(string) response { close(served); return response{text: `{"success":true}`} })
		}()
		select {
		case <-served:
		case code := <-done:
			t.Errorf("the lease ended with %d on the app's storage method %s", code, method[1])
			continue
		case <-time.After(3 * time.Second):
			t.Errorf("the lease did not serve %s", method[1])
		}
		close(closed)
		<-done
	}
}

func TestCatalogLeaseEndsOnOtherCommands(t *testing.T) {
	for _, raw := range []string{
		`{"apiVersion":1,"method":"acquireCatalog"}`,
		`{"apiVersion":1,"method":"runVPN","payload":{"reuseSession":true}}`,
		`{"apiVersion":1,"method":"importClientProfiles"}`,
		`{"apiVersion":2,"method":"saveCatalog"}`,
		`not json`,
	} {
		requests := make(chan string, 1)
		requests <- raw
		called := false
		if serveCatalogLease(requests, make(chan struct{}), io.Discard, func(string) response { called = true; return response{} }) != 1 || called {
			t.Fatal("lease ran an unrelated command", raw)
		}
	}
}

// The desktop app shows the core's log: each tick sends the lines recorded since
// this core started, already redacted, whether it runs Xray or relays a helper.
func TestCoreStreamsItsNewRedactedLogLines(t *testing.T) {
	defer xray.SetLogLevel("warning")
	for _, payload := range []string{`{"logLevel":"loud"}`, `{"logLevel":7}`} {
		if result := dispatch(`{"apiVersion":1,"method":"runXrayFromJson","payload":` + payload + `}`); result.run || !strings.Contains(result.text, "invalid_request") {
			t.Fatalf("%s: %s", payload, result.text)
		}
	}
	result := dispatch(`{"apiVersion":1,"method":"runXrayFromJson","payload":{"logLevel":"info","configJSON":"{\"outbounds\":[{\"protocol\":\"freedom\"}]}"}}`)
	if !result.run || xray.LogLevel() != "info" {
		t.Fatalf("run %v at %s: %s", result.run, xray.LogLevel(), result.text)
	}
	if err := xray.StopXray(); err != nil {
		t.Fatal(err)
	}
	xerrors.LogWarning(context.Background(), "a line from before this core")
	for _, mode := range []struct {
		method string
		record func()
		want   string
	}{
		{"runXrayFromJson", func() { xerrors.LogWarning(context.Background(), "dial 203.0.113.9:443 failed") }, "dial [ip]:443 failed"},
		{"runVPN", func() { xray.AppendLogs([]xray.LogEntry{{Time: 1, Level: "error", Text: "helper stopped"}}) }, "helper stopped"},
	} {
		input, parent := io.Pipe()
		output, child := io.Pipe()
		done := make(chan int, 1)
		go func() {
			done <- serve(input, child, func(string) response {
				mode.record()
				return response{text: `{"success":true}`, run: true, session: mode.method == "runVPN"}
			}, func() error { return nil }, func() bool { return true }, func() bool { return true })
		}()
		_, _ = io.WriteString(parent, `{"apiVersion":1,"method":"`+mode.method+`","payload":{}}`+"\n")
		lines := make(chan string, 4)
		go func() {
			reader := bufio.NewReader(output)
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					close(lines)
					return
				}
				lines <- line
			}
		}()
		if line := <-lines; line != "{\"success\":true}\n" {
			t.Fatalf("%s: reply %q", mode.method, line)
		}
		var event struct {
			Event string          `json:"event"`
			Data  xray.LogsResult `json:"data"`
		}
		select {
		case line := <-lines:
			if json.Unmarshal([]byte(line), &event) != nil || event.Event != "logs" || len(event.Data.Entries) != 1 ||
				!strings.HasSuffix(event.Data.Entries[0].Text, mode.want) {
				t.Fatalf("%s: event %q", mode.method, line)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("%s: no log event", mode.method)
		}
		_ = parent.Close()
		_ = output.Close()
		<-done
		_ = input.Close()
		_ = child.Close()
	}
}

// readPathEvent reads the core's lines up to its next path report and returns the generation in it.
func readPathEvent(t *testing.T, reader *bufio.Reader) uint64 {
	t.Helper()
	lines := make(chan string, 1)
	for {
		go func() {
			line, err := reader.ReadString('\n')
			if err != nil {
				line = ""
			}
			lines <- line
		}()
		var line string
		select {
		case line = <-lines:
		case <-time.After(5 * time.Second):
			t.Fatal("no path report")
		}
		var event struct {
			Event string `json:"event"`
			Data  struct {
				Generation *uint64 `json:"generation"`
			} `json:"data"`
		}
		if line == "" || json.Unmarshal([]byte(line), &event) != nil {
			t.Fatalf("the core wrote %q", line)
		}
		if event.Event == "path" {
			if event.Data.Generation == nil {
				t.Fatalf("a path report without its generation: %q", line)
			}
			return *event.Data.Generation
		}
	}
}

// R11: the live proxy core (System proxy, or SOCKS and HTTP without the VPN) has no tunnel helper to tell it
// about a network change. It watches the path itself from its start until it stops, and the app hears of
// each change it reported to its connections (R10), first the generation it started on.
func TestProxyCoreHearsAPathChangeUntilItStops(t *testing.T) {
	path := &fakePath{current: testRoute{2, "192.0.2.1", "192.0.2.10"}}
	var watching, stopped atomic.Bool
	previous := proxyPathWatch
	proxyPathWatch = func(moved func()) func() {
		watching.Store(true)
		stop := observePath(pathSource[testRoute]{read: path.read, subscriptions: []pathSubscribe{path.subscription}}, testPathTiming, moved)
		return func() { stop(); stopped.Store(true) }
	}
	defer func() { proxyPathWatch = previous }()
	input, parent := io.Pipe()
	output, child := io.Pipe()
	defer input.Close()
	defer parent.Close()
	defer output.Close()
	defer child.Close()
	done := make(chan int, 1)
	go func() {
		done <- serve(input, child, func(string) response {
			return response{text: `{"success":true}`, run: true}
		}, func() error { return nil }, func() bool { return true }, nil)
	}()
	_, _ = io.WriteString(parent, `{"apiVersion":1,"method":"runXrayFromJson","payload":{"streamMetrics":true}}`+"\n")
	reader := bufio.NewReader(output)
	if line, err := reader.ReadString('\n'); err != nil || line != "{\"success\":true}\n" {
		t.Fatal("missing readiness response", line, err)
	}
	first := readPathEvent(t, reader)
	if !watching.Load() {
		t.Fatal("the proxy core watches no path")
	}
	waitSubscribed(t, path)
	path.set(testRoute{2, "192.0.2.254", "192.0.2.10"})
	path.event(false)
	if next := readPathEvent(t, reader); next <= first {
		t.Fatalf("a gateway change left the path generation at %d (started on %d)", next, first)
	}
	_ = parent.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the core survived its owner")
	}
	if !stopped.Load() {
		t.Fatal("the path observer outlived the core")
	}
}

// The live proxy core hears a network change while its start still waits, as a reserve policy's
// start waits for its first verdict: the verdict of the path before counts for nothing.
func TestProxyCoreHearsAPathChangeDuringItsStart(t *testing.T) {
	path := &fakePath{current: testRoute{2, "192.0.2.1", "192.0.2.10"}}
	previous := proxyPathWatch
	proxyPathWatch = func(moved func()) func() {
		return observePath(pathSource[testRoute]{read: path.read, subscriptions: []pathSubscribe{path.subscription}}, testPathTiming, moved)
	}
	defer func() { proxyPathWatch = previous }()
	input, parent := io.Pipe()
	output, child := io.Pipe()
	defer input.Close()
	defer parent.Close()
	defer output.Close()
	defer child.Close()
	done := make(chan int, 1)
	go func() {
		done <- serve(input, child, func(string) response {
			// The start waits for a verdict while the network changes.
			before := internet.PathGeneration()
			for deadline := time.Now().Add(3 * time.Second); !path.subscribed(); time.Sleep(time.Millisecond) {
				if time.Now().After(deadline) {
					return response{text: `{"success":false,"error":"unwatched"}`}
				}
			}
			path.set(testRoute{2, "192.0.2.254", "192.0.2.10"})
			path.event(false)
			for deadline := time.Now().Add(3 * time.Second); internet.PathGeneration() == before; time.Sleep(5 * time.Millisecond) {
				if time.Now().After(deadline) {
					return response{text: `{"success":false,"error":"unheard"}`}
				}
			}
			return response{text: `{"success":true}`, run: true}
		}, func() error { return nil }, func() bool { return true }, nil)
	}()
	_, _ = io.WriteString(parent, `{"apiVersion":1,"method":"runXrayFromJson","payload":{}}`+"\n")
	if line, err := bufio.NewReader(output).ReadString('\n'); err != nil || line != "{\"success\":true}\n" {
		t.Fatal("the start did not hear the network change", line, err)
	}
	_ = parent.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the core survived its owner")
	}
}

// A tunnel's path observer runs before the selector starts, and is handed back to stop either way.
func TestObserveThenStartObservesFirst(t *testing.T) {
	for _, works := range []bool{true, false} {
		var observing, stopped bool
		observed, stop, started := observeThenStart(func() (int, func()) {
			observing = true
			return 7, func() { stopped = true }
		}, func() bool {
			if !observing {
				t.Error("the selector started before the path observer")
			}
			return works
		})
		stop()
		if observed != 7 || started != works || !stopped {
			t.Fatalf("observed %d, started %v, stopped %v", observed, started, stopped)
		}
	}
}

// R10: in VPN mode the tunnel's helper watches the path; the session passes its generation on to the app.
func TestVPNSessionReportsTheTunnelsPathGeneration(t *testing.T) {
	var generation atomic.Uint64
	generation.Store(7)
	previous := platformPath
	platformPath = func() (uint64, bool) { return generation.Load(), true }
	defer func() { platformPath = previous }()
	input, parent := io.Pipe()
	output, child := io.Pipe()
	defer input.Close()
	defer parent.Close()
	defer output.Close()
	defer child.Close()
	done := make(chan int, 1)
	go func() {
		done <- serve(input, child, func(raw string) response {
			return response{text: `{"success":true}`, run: true, session: true}
		}, func() error { return nil }, func() bool { return true }, func() bool { return true })
	}()
	_, _ = io.WriteString(parent, `{"apiVersion":1,"method":"runVPN","payload":{"reuseSession":true,"streamMetrics":true}}`+"\n")
	reader := bufio.NewReader(output)
	if line, err := reader.ReadString('\n'); err != nil || line != "{\"success\":true}\n" {
		t.Fatal("missing start response", line, err)
	}
	if got := readPathEvent(t, reader); got != 7 {
		t.Fatalf("the session reported generation %d, want 7", got)
	}
	generation.Store(8)
	if got := readPathEvent(t, reader); got != 8 {
		t.Fatalf("the session reported generation %d, want 8", got)
	}
	_ = parent.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the session survived its owner")
	}
}

// readSystemDNSEvent reads the core's lines up to its next System DNS report and returns why it is
// unavailable ("" when it is available).
func readSystemDNSEvent(t *testing.T, reader *bufio.Reader) string {
	t.Helper()
	lines := make(chan string, 1)
	for {
		go func() {
			line, err := reader.ReadString('\n')
			if err != nil {
				line = ""
			}
			lines <- line
		}()
		var line string
		select {
		case line = <-lines:
		case <-time.After(5 * time.Second):
			t.Fatal("no System DNS report")
		}
		var event struct {
			Event string `json:"event"`
			Data  struct {
				Unavailable *string `json:"unavailable"`
			} `json:"data"`
		}
		if line == "" || json.Unmarshal([]byte(line), &event) != nil {
			t.Fatalf("the core wrote %q", line)
		}
		if event.Event == "systemDNS" {
			if event.Data.Unavailable == nil {
				t.Fatalf("a System DNS report without its state: %q", line)
			}
			return *event.Data.Unavailable
		}
	}
}

// In VPN mode the tunnel's helper decides whether System DNS can ask Windows for the listed names
// without sending them in plaintext; the session tells the app first and on each change.
func TestVPNSessionReportsWhySystemDNSIsUnavailable(t *testing.T) {
	var reason atomic.Value
	reason.Store("encrypted_protected")
	previous := platformSystemDNSState
	platformSystemDNSState = func() (string, bool) { return reason.Load().(string), true }
	defer func() { platformSystemDNSState = previous }()
	input, parent := io.Pipe()
	output, child := io.Pipe()
	defer input.Close()
	defer parent.Close()
	defer output.Close()
	defer child.Close()
	done := make(chan int, 1)
	go func() {
		done <- serve(input, child, func(raw string) response {
			return response{text: `{"success":true}`, run: true, session: true}
		}, func() error { return nil }, func() bool { return true }, func() bool { return true })
	}()
	_, _ = io.WriteString(parent, `{"apiVersion":1,"method":"runVPN","payload":{"reuseSession":true,"streamMetrics":true}}`+"\n")
	reader := bufio.NewReader(output)
	if line, err := reader.ReadString('\n'); err != nil || line != "{\"success\":true}\n" {
		t.Fatal("missing start response", line, err)
	}
	if got := readSystemDNSEvent(t, reader); got != "encrypted_protected" {
		t.Fatalf("the session reported %q, want encrypted_protected", got)
	}
	reason.Store("")
	if got := readSystemDNSEvent(t, reader); got != "" {
		t.Fatalf("the session reported %q once System DNS became available", got)
	}
	_ = parent.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the session survived its owner")
	}
}

// An import refusal keeps the unsupported_profile code every app knows and adds only a fixed category for
// Clash and WireGuard, never the core's text, which may name the provider's servers.
func TestImportRefusalCategories(t *testing.T) {
	for text, want := range map[string]string{
		"proxies:\n  - {name: a, type: ss, server: 127.0.0.1, port: 1, cipher: aes-128-gcm, password: x}\nmode: weird\n": `{"success":false,"error":"unsupported_profile","category":"clash"}`,
		"[Interface]\nPrivateKey = invalid\n[Peer]\n":                                                                    `{"success":false,"error":"unsupported_profile","category":"wireguard"}`,
		"not a configuration": `{"success":false,"error":"unsupported_profile"}`,
	} {
		raw, _ := json.Marshal(map[string]any{"apiVersion": 1, "method": "importClientProfiles", "payload": map[string]string{"text": text}})
		if got := dispatch(string(raw)).text; got != want {
			t.Fatalf("%q: %s, want %s", text, got, want)
		}
	}
}

func TestPolicyCapabilitiesAndBackupV2Dispatch(t *testing.T) {
	capsReq := `{"apiVersion":1,"method":"policyCapabilities","payload":{}}`
	capsRes := dispatch(capsReq)
	var capsReply struct {
		Success bool `json:"success"`
		Data    struct {
			Manifest         int `json:"manifest"`
			Selection        int `json:"selection"`
			Reload           int `json:"reload"`
			DNS              int `json:"dns"`
			ClashGroupImport int `json:"clashGroupImport"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(capsRes.text), &capsReply); err != nil || !capsReply.Success {
		t.Fatalf("policyCapabilities dispatch failed: %s", capsRes.text)
	}
	if capsReply.Data.Manifest != 0 || capsReply.Data.Selection != 0 || capsReply.Data.Reload != 0 || capsReply.Data.DNS != 0 || capsReply.Data.ClashGroupImport != 0 {
		t.Fatalf("unset default policyCapabilities must fail closed to all zeros: %+v", capsReply.Data)
	}
	xray.SetPolicyReleaseStageProvider(func() string { return "fixed" })
	t.Cleanup(func() { xray.SetPolicyReleaseStageProvider(func() string { return "" }) })
	fixedRes := dispatch(capsReq)
	if err := json.Unmarshal([]byte(fixedRes.text), &capsReply); err != nil || !capsReply.Success ||
		capsReply.Data.Manifest != 1 || capsReply.Data.Selection != 0 || capsReply.Data.ClashGroupImport != 0 {
		t.Fatalf("fixed policyCapabilities vector unexpected: %s", fixedRes.text)
	}
	badCaps := dispatch(`{"apiVersion":1,"method":"policyCapabilities","payload":{"extra":true}}`)
	if badCaps.text != `{"success":false,"error":"policy_runtime_unsupported"}` {
		t.Fatalf("unexpected invalid policyCapabilities reply: %s", badCaps.text)
	}

	catalog := map[string]any{
		"version":        2,
		"selectedNodeId": "n1",
		"subscriptions": []any{
			map[string]any{
				"id":   "s1",
				"name": "Local",
				"nodes": []any{
					map[string]any{
						"id":     "n1",
						"name":   "One",
						"format": "xrayProfile",
						"config": map[string]any{
							"outbounds": []any{
								map[string]any{
									"tag":      "proxy",
									"protocol": "vless",
									"settings": map[string]any{
										"vnext": []any{
											map[string]any{
												"address": "example.org",
												"port":    443,
												"users":   []any{map[string]any{"id": "11111111-1111-1111-1111-111111111111", "encryption": "none"}},
											},
										},
									},
									"streamSettings": map[string]any{"network": "tcp", "security": "tls"},
								},
							},
						},
					},
				},
			},
			map[string]any{
				"id":            "s2",
				"name":          "Restricted",
				"url":           "https://restricted.example/sub",
				"hideURL":       true,
				"sharingStatus": "sharing_disabled",
				"confirmed":     false,
				"nodes": []any{
					map[string]any{
						"id":      "n2",
						"name":    "Hidden",
						"format":  "xrayProfile",
						"hideURL": true,
						"config": map[string]any{
							"outbounds": []any{
								map[string]any{
									"tag":      "proxy",
									"protocol": "vless",
									"settings": map[string]any{
										"vnext": []any{
											map[string]any{
												"address": "restricted.example",
												"port":    443,
												"users":   []any{map[string]any{"id": "22222222-2222-2222-2222-222222222222", "encryption": "none"}},
											},
										},
									},
									"streamSettings": map[string]any{"network": "tcp", "security": "tls"},
								},
							},
						},
					},
				},
			},
			map[string]any{
				"id":            "s3",
				"name":          "EligibleRemote",
				"url":           "https://eligible.example/sub",
				"sharingStatus": "eligible",
				"confirmed":     true,
				"nodes": []any{
					map[string]any{
						"id":     "n3",
						"name":   "Remote",
						"format": "xrayProfile",
						"config": map[string]any{
							"outbounds": []any{
								map[string]any{
									"tag":      "proxy",
									"protocol": "vless",
									"settings": map[string]any{
										"vnext": []any{
											map[string]any{
												"address": "eligible.example",
												"port":    443,
												"users":   []any{map[string]any{"id": "33333333-3333-3333-3333-333333333333", "encryption": "none"}},
											},
										},
									},
									"streamSettings": map[string]any{"network": "tcp", "security": "tls"},
								},
							},
						},
					},
				},
			},
		},
		"routes": []any{
			map[string]any{
				"id":      "r1",
				"profile": map[string]any{"Name": "Work", "GlobalProxy": "true", "RouteOrder": "block-proxy-direct"},
				"enabled": true,
				"edited":  true,
				"policy": map[string]any{
					"version": 1,
					"rules": []any{
						map[string]any{"kind": "builtin", "action": "block"},
						map[string]any{
							"kind":    "custom",
							"id":      "c1",
							"domains": []any{"domain:work.example"},
							"ips":     []any{},
							"target": map[string]any{
								"kind":   "server",
								"server": map[string]any{"subscriptionId": "s2", "nodeId": "n2"},
							},
						},
						map[string]any{"kind": "builtin", "action": "proxy"},
						map[string]any{"kind": "builtin", "action": "direct"},
					},
				},
			},
		},
		"assignments":  map[string]any{"s1": "r1"},
		"policyGroups": []any{},
	}

	sanReq, _ := json.Marshal(map[string]any{
		"apiVersion": 1,
		"method":     "sanitizeCatalogBackupV2",
		"payload":    map[string]any{"catalog": catalog, "policyGroupImportVersion": 0},
	})
	var sanReply struct {
		Success bool `json:"success"`
		Data    struct {
			Version  int            `json:"version"`
			Catalog  map[string]any `json:"catalog"`
			Excluded struct {
				SharingDisabledSources int `json:"sharingDisabledSources"`
			} `json:"excluded"`
		} `json:"data"`
	}
	sanRes := dispatch(string(sanReq))
	if err := json.Unmarshal([]byte(sanRes.text), &sanReply); err != nil || !sanReply.Success || sanReply.Data.Version != 2 {
		t.Fatalf("sanitizeCatalogBackupV2 failed: %s", sanRes.text)
	}
	if sanReply.Data.Excluded.SharingDisabledSources != 1 {
		t.Fatalf("expected 1 sharingDisabledSources, got %+v", sanReply.Data.Excluded)
	}

	shortPwReq, _ := json.Marshal(map[string]any{
		"apiVersion": 1,
		"method":     "sealCatalogBackupV2",
		"payload":    map[string]any{"catalog": sanReply.Data.Catalog, "password": "short", "policyGroupImportVersion": 0},
	})
	if got := dispatch(string(shortPwReq)).text; got != `{"success":false,"error":"invalid_backup_password"}` {
		t.Fatalf("expected invalid_backup_password, got %s", got)
	}

	// Mirror desktop_proxy_commands.dart exportCatalogBackup v2: mark surviving
	// remote subscriptions eligible+confirmed before sealing so Go keeps them
	// and strips the transient flags before encrypting.
	sealCatalog := map[string]any{}
	for k, v := range sanReply.Data.Catalog {
		sealCatalog[k] = v
	}
	if rawSubs, ok := sealCatalog["subscriptions"].([]any); ok {
		marked := make([]any, 0, len(rawSubs))
		for _, item := range rawSubs {
			sub := map[string]any{}
			for k, v := range item.(map[string]any) {
				sub[k] = v
			}
			if sub["url"] != nil {
				sub["sharingStatus"] = "eligible"
				sub["confirmed"] = true
			}
			marked = append(marked, sub)
		}
		sealCatalog["subscriptions"] = marked
	}

	sealReq, _ := json.Marshal(map[string]any{
		"apiVersion": 1,
		"method":     "sealCatalogBackupV2",
		"payload":    map[string]any{"catalog": sealCatalog, "password": "correct-horse-battery", "policyGroupImportVersion": 0},
	})
	var sealReply struct {
		Success bool `json:"success"`
		Data    struct {
			Version int    `json:"version"`
			Text    string `json:"text"`
		} `json:"data"`
	}
	sealRes := dispatch(string(sealReq))
	if err := json.Unmarshal([]byte(sealRes.text), &sealReply); err != nil || !sealReply.Success || sealReply.Data.Version != 2 || sealReply.Data.Text == "" {
		t.Fatalf("sealCatalogBackupV2 failed: %s", sealRes.text)
	}

	openReq, _ := json.Marshal(map[string]any{
		"apiVersion": 1,
		"method":     "openCatalogBackupV2",
		"payload":    map[string]any{"text": sealReply.Data.Text, "password": "correct-horse-battery", "policyGroupImportVersion": 0, "remapIds": true},
	})
	var openReply struct {
		Success bool `json:"success"`
		Data    struct {
			Version int            `json:"version"`
			Catalog map[string]any `json:"catalog"`
			Remap   map[string]any `json:"remap"`
			Repair  map[string]any `json:"repair"`
		} `json:"data"`
	}
	openRes := dispatch(string(openReq))
	if err := json.Unmarshal([]byte(openRes.text), &openReply); err != nil || !openReply.Success || openReply.Data.Version != 2 || openReply.Data.Remap == nil {
		t.Fatalf("openCatalogBackupV2 failed: %s", openRes.text)
	}
	if subs, ok := openReply.Data.Catalog["subscriptions"].([]any); !ok || len(subs) != 2 {
		t.Fatalf("expected local + eligible remote subscriptions to survive sealing, got %s", openRes.text)
	}
	if strings.Contains(openRes.text, "sharingStatus") || strings.Contains(openRes.text, "confirmed") {
		t.Fatalf("sealed backup leaked transient eligibility markers: %s", openRes.text)
	}

	valReq, _ := json.Marshal(map[string]any{
		"apiVersion": 1,
		"method":     "validateCatalogBackupV2",
		"payload":    map[string]any{"catalog": openReply.Data.Catalog, "policyGroupImportVersion": 0},
	})
	var valReply struct {
		Success bool `json:"success"`
		Data    struct {
			Version int `json:"version"`
		} `json:"data"`
	}
	valRes := dispatch(string(valReq))
	if err := json.Unmarshal([]byte(valRes.text), &valReply); err != nil || !valReply.Success || valReply.Data.Version != 2 {
		t.Fatalf("validateCatalogBackupV2 failed: %s", valRes.text)
	}
}

func makeTestPolicyBundle(t *testing.T, rev uint64, sni string) (string, json.RawMessage) {
	t.Helper()
	memberOutbound := func(tag string) map[string]any {
		return map[string]any{
			"tag":      tag,
			"protocol": "vless",
			"settings": map[string]any{
				"vnext": []any{map[string]any{
					"address": "192.0.2.10",
					"port":    443,
					"users":   []any{map[string]any{"id": "00000000-0000-4000-8000-000000000001", "encryption": "none"}},
				}},
			},
			"streamSettings": map[string]any{
				"network":     "tcp",
				"security":    "tls",
				"tlsSettings": map[string]any{"serverName": sni},
			},
		}
	}
	cfg := map[string]any{
		"log": map[string]any{"loglevel": "none"},
		"outbounds": []any{
			memberOutbound("proxy"),
			memberOutbound("elarni-policy-s0"),
			memberOutbound("elarni-policy-s1"),
			map[string]any{"tag": "elarni-policy-block", "protocol": "blackhole", "settings": map[string]any{"response": map[string]any{"type": "none"}}},
		},
		"routing": map[string]any{
			"balancers": []any{map[string]any{
				"tag":      "elarni-policy-g0",
				"selector": []string{"elarni-exact:elarni-policy-block"},
			}},
			"rules": []any{map[string]any{
				"type":        "field",
				"domain":      []string{"full:policy.example"},
				"balancerTag": "elarni-policy-g0",
				"ruleTag":     "elarni-policy-r0",
			}},
		},
		"elarniPolicy": map[string]any{"version": 1, "revision": rev, "blockTag": "elarni-policy-block"},
	}
	rawCfg, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(rawCfg)
	manifest, err := json.Marshal(map[string]any{
		"version":              1,
		"revision":             rev,
		"configDigest":         hex.EncodeToString(sum[:]),
		"blockTag":             "elarni-policy-block",
		"requiresDefaultProxy": true,
		"groups": []any{map[string]any{
			"slot":     0,
			"balancer": "elarni-policy-g0",
			"strategy": "select",
			"selected": 0,
			"members": []any{
				map[string]any{"slot": 0, "tag": "elarni-policy-s0", "prepared": true},
				map[string]any{"slot": 1, "tag": "elarni-policy-s1", "prepared": true},
			},
		}},
		"rules": []any{map[string]any{"slot": 0, "tags": []string{"elarni-policy-r0"}, "group": 0}},
		"owners": []any{
			map[string]any{"tag": "elarni-policy-s0", "group": 0, "member": 0},
			map[string]any{"tag": "elarni-policy-s1", "group": 0, "member": 1},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(rawCfg), manifest
}

func TestLongLivedProxyPolicyIPCAndReload(t *testing.T) {
	xray.SetPolicyReleaseStageProvider(func() string { return "groups" })
	t.Cleanup(func() { xray.SetPolicyReleaseStageProvider(func() string { return "" }) })
	defer xray.StopXray()
	cfg1, manifest1 := makeTestPolicyBundle(t, 1, "shared-sni.example")

	// 1. validateConfig requires matching policyManifest for elarniPolicy configs.
	valNoManifest, _ := json.Marshal(map[string]any{"apiVersion": 1, "method": "validateConfig", "payload": map[string]any{"configJSON": cfg1}})
	if res := dispatch(string(valNoManifest)); !strings.Contains(res.text, `"success":false`) {
		t.Fatalf("validateConfig accepted elarniPolicy without manifest: %s", res.text)
	}
	valWithManifest, _ := json.Marshal(map[string]any{"apiVersion": 1, "method": "validateConfig", "payload": map[string]any{"configJSON": cfg1, "policyManifest": manifest1}})
	if res := dispatch(string(valWithManifest)); !strings.Contains(res.text, `"valid":true`) {
		t.Fatalf("validateConfig rejected valid policy manifest: %s", res.text)
	}

	// 2. Fresh process without running session rejects selectPolicyMember and manifest-less policy start.
	freshSel := dispatch(`{"apiVersion":1,"method":"selectPolicyMember","payload":{"session":"forged","revision":1,"expectedGroupGeneration":1,"requestId":"req-0","group":0,"member":1}}`)
	if !strings.Contains(freshSel.text, `"policy_session_changed"`) {
		t.Fatalf("fresh selectPolicyMember = %s, want policy_session_changed", freshSel.text)
	}
	noManRun, _ := json.Marshal(map[string]any{"apiVersion": 1, "method": "runXrayFromJson", "payload": map[string]any{"configJSON": cfg1}})
	if res := dispatch(string(noManRun)); res.run || !strings.Contains(res.text, `"policy_invalid"`) {
		t.Fatalf("runXrayFromJson without policyManifest = %s", res.text)
	}

	// 3. Long-lived proxy session over stdin/stdout pipe.
	input, parent := io.Pipe()
	output, child := io.Pipe()
	defer input.Close()
	defer parent.Close()
	defer output.Close()
	defer child.Close()
	done := make(chan int, 1)
	go func() {
		done <- serve(input, child, dispatch, xray.StopXray, xray.GetXrayState, nil)
	}()
	reader := bufio.NewReader(output)
	call := func(method string, payload any) map[string]any {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"apiVersion": 1, "method": method, "payload": payload})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(parent, string(raw)+"\n"); err != nil {
			t.Fatal(err)
		}
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				t.Fatalf("%s read failed: %v", method, err)
			}
			var msg map[string]any
			if err := json.Unmarshal([]byte(line), &msg); err != nil {
				t.Fatalf("%s invalid json %q: %v", method, line, err)
			}
			if _, isEvent := msg["event"]; isEvent {
				continue
			}
			return msg
		}
	}

	startRes := call("runXrayFromJson", map[string]any{"configJSON": cfg1, "policyManifest": manifest1})
	if startRes["success"] != true {
		t.Fatalf("runXrayFromJson with manifest failed: %v", startRes)
	}
	startData := startRes["data"].(map[string]any)
	sessionID := startData["session"].(string)
	netGen := uint64(startData["networkGeneration"].(float64))
	if sessionID == "" {
		t.Fatal("missing session ID in runXrayFromJson reply")
	}

	// readPolicyGroups
	snapRes := call("readPolicyGroups", map[string]any{})
	if snapRes["success"] != true {
		t.Fatalf("readPolicyGroups failed: %v", snapRes)
	}
	groups := snapRes["data"].(map[string]any)["groups"].([]any)
	g0 := groups[0].(map[string]any)
	gen0 := uint64(g0["generation"].(float64))
	if uint64(g0["active"].(float64)) != 0 {
		t.Fatalf("initial active = %v, want 0", g0["active"])
	}

	// selectPolicyMember: switch 0 -> 1, idempotent replay, payload mismatch, stale generation.
	selReq := map[string]any{
		"session": sessionID, "revision": 1, "expectedGroupGeneration": gen0,
		"requestId": "req-switch-1", "group": 0, "member": 1,
	}
	if res := call("selectPolicyMember", selReq); res["success"] != true || uint64(res["data"].(map[string]any)["groups"].([]any)[0].(map[string]any)["active"].(float64)) != 1 {
		t.Fatalf("selectPolicyMember failed: %v", res)
	}
	if res := call("selectPolicyMember", selReq); res["success"] != true || uint64(res["data"].(map[string]any)["groups"].([]any)[0].(map[string]any)["active"].(float64)) != 1 {
		t.Fatalf("idempotent selectPolicyMember replay failed: %v", res)
	}
	if res := call("selectPolicyMember", map[string]any{
		"session": sessionID, "revision": 1, "expectedGroupGeneration": gen0,
		"requestId": "req-switch-1", "group": 0, "member": 0,
	}); res["success"] != false || res["error"] != "policy_invalid" {
		t.Fatalf("requestId payload mismatch = %v, want policy_invalid", res)
	}
	if res := call("selectPolicyMember", map[string]any{
		"session": sessionID, "revision": 1, "expectedGroupGeneration": gen0,
		"requestId": "req-stale-gen", "group": 0, "member": 0,
	}); res["success"] != false || res["error"] != "policy_revision_conflict" {
		t.Fatalf("stale generation = %v, want policy_revision_conflict", res)
	}

	// checkPolicyGroup on a select group -> policy_strategy_unsupported.
	if res := call("checkPolicyGroup", map[string]any{"session": sessionID, "revision": 1, "group": 0}); res["success"] != false || res["error"] != "policy_strategy_unsupported" {
		t.Fatalf("checkPolicyGroup on select = %v, want policy_strategy_unsupported", res)
	}

	// reloadRoutingWithPolicy preserves live choice (member 1); legacy config-only reloadRouting fails closed.
	cfg2, manifest2 := makeTestPolicyBundle(t, 2, "shared-sni.example")
	if res := call("reloadRouting", map[string]any{"configJSON": cfg2}); res["success"] != false || res["error"] != "policy_invalid" {
		t.Fatalf("config-only reloadRouting on policy session = %v, want policy_invalid", res)
	}
	reloadRes := call("reloadRoutingWithPolicy", map[string]any{
		"configJSON": cfg2, "policyManifest": manifest2, "session": sessionID, "expectedRevision": 1,
	})
	if reloadRes["success"] != true {
		t.Fatalf("reloadRoutingWithPolicy failed: %v", reloadRes)
	}
	reloadData := reloadRes["data"].(map[string]any)
	if uint64(reloadData["revision"].(float64)) != 2 || uint64(reloadData["groups"].([]any)[0].(map[string]any)["active"].(float64)) != 1 {
		t.Fatalf("reloadRoutingWithPolicy lost live choice or revision: %v", reloadData)
	}
	// Stale revision reload fails cleanly without disrupting the running session.
	if res := call("reloadRoutingWithPolicy", map[string]any{
		"configJSON": cfg2, "policyManifest": manifest2, "session": sessionID, "expectedRevision": 1,
	}); res["success"] != false || res["error"] != "policy_revision_conflict" {
		t.Fatalf("stale revision reload = %v, want policy_revision_conflict", res)
	}

	// Shared SNI pacing via reserveProbeStart / releaseProbeStart (max 2 per overlapping key).
	reserve := func(member int, waitMs int) map[string]any {
		return call("reserveProbeStart", map[string]any{
			"session": sessionID, "networkGeneration": netGen,
			"target":   map[string]any{"group": 0, "member": member},
			"priority": "normal", "ttlMs": 10000, "maxQueueWaitMs": waitMs,
		})
	}
	p1 := reserve(0, 650)
	p2 := reserve(1, 650)
	if p1["success"] != true || p2["success"] != true {
		t.Fatalf("first two shared-SNI permits failed: p1=%v p2=%v", p1, p2)
	}
	p3 := reserve(0, 650)
	if p3["success"] != false || p3["error"] != "probe_queue_timeout" {
		t.Fatalf("3rd overlapping SNI permit = %v, want probe_queue_timeout", p3)
	}
	// Forged outbound tag or probe URL in keys must fail closed.
	if forged := call("reserveProbeStart", map[string]any{
		"session": sessionID, "networkGeneration": netGen,
		"target": map[string]any{"outboundTag": "forged-nonexistent"},
	}); forged["success"] != false || forged["error"] != "policy_invalid" {
		t.Fatalf("forged target tag = %v, want policy_invalid", forged)
	}
	if badURL := call("reserveProbeStart", map[string]any{
		"session": sessionID, "networkGeneration": netGen,
		"target": map[string]any{"outboundTag": "elarni-policy-block"},
		"keys":   []string{"https://evil.example/probe"},
	}); badURL["success"] != false || badURL["error"] != "policy_invalid" {
		t.Fatalf("probe URL key = %v, want policy_invalid", badURL)
	}
	pid1 := p1["data"].(map[string]any)["permitId"].(string)
	pid2 := p2["data"].(map[string]any)["permitId"].(string)
	if rel := call("releaseProbeStart", map[string]any{"session": sessionID, "permitId": pid1}); rel["success"] != true {
		t.Fatalf("releaseProbeStart failed: %v", rel)
	}
	p3Retry := reserve(0, 600)
	if p3Retry["success"] != true {
		t.Fatalf("3rd permit after release failed: %v", p3Retry)
	}
	_ = call("releaseProbeStart", map[string]any{"session": sessionID, "permitId": pid2})
	_ = call("releaseProbeStart", map[string]any{"session": sessionID, "permitId": p3Retry["data"].(map[string]any)["permitId"].(string)})

	// readConnections & readFailover work on live proxy session.
	if res := call("readConnections", map[string]any{}); res["success"] != true {
		t.Fatalf("readConnections failed: %v", res)
	}
	if res := call("readFailover", map[string]any{}); res["success"] != true {
		t.Fatalf("readFailover failed: %v", res)
	}

	// Disallowed command on proxy session terminates cleanly with exit 1.
	_, _ = io.WriteString(parent, `{"apiVersion":1,"method":"importClientProfiles","payload":{}}`+"\n")
	select {
	case code := <-done:
		if code != 1 {
			t.Fatalf("disallowed proxy session command exit = %d, want 1", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("proxy session did not terminate on disallowed command")
	}
}

func TestVPNSessionControlMethodsAndInactiveReplies(t *testing.T) {
	input, parent := io.Pipe()
	output, child := io.Pipe()
	defer input.Close()
	defer parent.Close()
	defer output.Close()
	defer child.Close()
	var active atomic.Bool
	active.Store(false)
	done := make(chan int, 1)
	go func() {
		done <- serve(input, child, func(raw string) response {
			var req struct {
				Method string `json:"method"`
			}
			_ = json.Unmarshal([]byte(raw), &req)
			switch req.Method {
			case "runVPN":
				active.Store(true)
				return response{text: `{"success":true,"data":{"adapter":"elarni-test","session":"sess-1"}}`, run: true, session: true}
			case "stopVPN":
				active.Store(false)
				return response{text: `{"success":true,"data":{}}`, run: false, session: true}
			case "readPolicyGroups":
				return response{text: `{"success":true,"data":{"session":"sess-1","revision":1,"groups":[]}}`}
			default:
				return response{text: `{"success":false,"error":"invalid_request"}`}
			}
		}, func() error { return nil }, func() bool { return true }, active.Load)
	}()
	reader := bufio.NewReader(output)
	send := func(method string, payload string) string {
		t.Helper()
		_, _ = io.WriteString(parent, fmt.Sprintf(`{"apiVersion":1,"method":%q,"payload":%s}`+"\n", method, payload))
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				t.Fatalf("%s read: %v", method, err)
			}
			if strings.Contains(line, `"event":`) {
				continue
			}
			return line
		}
	}
	if line := send("runVPN", `{"reuseSession":true}`); !strings.Contains(line, `"success":true`) {
		t.Fatalf("runVPN: %s", line)
	}
	if line := send("readPolicyGroups", `{}`); !strings.Contains(line, `"session":"sess-1"`) {
		t.Fatalf("active readPolicyGroups: %s", line)
	}
	// Request correlation IDs are echoed on active and inactive VPN session control replies.
	_, _ = io.WriteString(parent, `{"apiVersion":1,"id":"req-active","method":"readPolicyGroups","payload":{}}`+"\n")
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read correlated active reply: %v", err)
		}
		if strings.Contains(line, `"event":`) {
			continue
		}
		if !strings.Contains(line, `"id":"req-active"`) || !strings.Contains(line, `"session":"sess-1"`) {
			t.Fatalf("correlated active reply = %s", line)
		}
		break
	}
	if line := send("stopVPN", `{}`); !strings.Contains(line, `"success":true`) {
		t.Fatalf("stopVPN: %s", line)
	}
	// Inactive VPN session answers control methods cleanly without killing the reusable owner.
	if line := send("readPolicyGroups", `{}`); !strings.Contains(line, `"policy_session_changed"`) {
		t.Fatalf("inactive readPolicyGroups: %s", line)
	}
	_, _ = io.WriteString(parent, `{"apiVersion":1,"id":"req-inactive","method":"readPolicyGroups","payload":{}}`+"\n")
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read correlated inactive reply: %v", err)
		}
		if strings.Contains(line, `"event":`) {
			continue
		}
		if !strings.Contains(line, `"id":"req-inactive"`) || !strings.Contains(line, `"policy_session_changed"`) {
			t.Fatalf("correlated inactive reply = %s", line)
		}
		break
	}
	if line := send("readConnections", `{}`); !strings.Contains(line, `"success":true`) {
		t.Fatalf("inactive readConnections: %s", line)
	}
	_ = parent.Close()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit = %d, want 0", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("serveVPNSession hung on EOF")
	}
}

func TestPrepareTunnelConfigWithPolicyRebindsDigestAndBudgetError(t *testing.T) {
	cfg, manifest := makeTestPolicyBundle(t, 1, "rebind.example")
	rewritten, rebound, err := prepareTunnelConfigWithPolicy(cfg, manifest, func(raw []byte) ([]byte, error) {
		var parsed map[string]any
		if err := json.Unmarshal(raw, &parsed); err != nil {
			return nil, err
		}
		outbounds := parsed["outbounds"].([]any)
		outbounds = append(outbounds, map[string]any{"tag": "elarni-windows-dns", "protocol": "dns"})
		parsed["outbounds"] = outbounds
		return json.Marshal(parsed)
	})
	if err != nil {
		t.Fatalf("prepareTunnelConfigWithPolicy failed: %v", err)
	}
	decoded, err := xray.DecodePolicyManifest(rebound)
	if err != nil {
		t.Fatalf("DecodePolicyManifest(rebound): %v", err)
	}
	if err := xray.ValidatePolicyManifestConfig(string(rewritten), decoded); err != nil {
		t.Fatalf("rebound manifest failed validation: %v", err)
	}
	// Missing manifest on policy-marked config fails closed.
	if _, _, err := prepareTunnelConfigWithPolicy(cfg, nil, func(raw []byte) ([]byte, error) { return raw, nil }); !errors.Is(err, xray.ErrPolicyManifestRequired) {
		t.Fatalf("missing manifest err = %v, want ErrPolicyManifestRequired", err)
	}
	// Post-TUN-DNS budget error maps to policy_budget_exceeded.
	_, _, budgetErr := prepareTunnelConfigWithPolicy(cfg, manifest, func([]byte) ([]byte, error) { return nil, share.ErrTunnelBudgetExceeded })
	if tunnelConfigErrorCode(budgetErr) != "policy_budget_exceeded" {
		t.Fatalf("budget error code = %q, want policy_budget_exceeded", tunnelConfigErrorCode(budgetErr))
	}
}
