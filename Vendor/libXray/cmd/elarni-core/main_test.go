package main

import (
	"bufio"
	"bytes"
	"context"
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

	"github.com/xtls/libxray/xray"
	xerrors "github.com/xtls/xray-core/common/errors"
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
	if capsReply.Data.Manifest != 1 || capsReply.Data.ClashGroupImport != 0 {
		t.Fatalf("unexpected policyCapabilities vector: %+v", capsReply.Data)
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
