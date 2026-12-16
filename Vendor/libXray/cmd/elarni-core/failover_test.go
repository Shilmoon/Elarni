package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/xtls/libxray/xray"
)

// failoverEvents reads the failover events a tunnel session writes.
func failoverEvents(t *testing.T) (events <-chan xray.FailoverStatus, stop func()) {
	t.Helper()
	tick := sessionTick
	sessionTick = 10 * time.Millisecond
	t.Cleanup(func() { sessionTick = tick })
	output, child := io.Pipe()
	requests := make(chan string)
	closed := make(chan struct{})
	done := make(chan int, 1)
	go func() {
		done <- serveVPNSession(requests, closed, child, func(string) response { return response{} },
			func() bool { return true }, func() bool { return true }, true, false, xray.LastLogSeq())
	}()
	statuses := make(chan xray.FailoverStatus, 4)
	go func() {
		scanner := bufio.NewScanner(output)
		for scanner.Scan() {
			var event struct {
				Event string              `json:"event"`
				Data  xray.FailoverStatus `json:"data"`
			}
			if json.Unmarshal(scanner.Bytes(), &event) == nil && event.Event == "failover" {
				statuses <- event.Data
			}
		}
	}()
	return statuses, func() {
		close(closed)
		<-done
		_ = output.Close()
	}
}

// A tunnel's elevated owner sends its selector's status in frames; the app gets each new one as
// an event of the tunnel session, once, whether or not it asked for metrics.
func TestRelayedFailoverStatusRidesTheTunnelSession(t *testing.T) {
	relayFailover(nil)
	t.Cleanup(func() { relayFailover(nil) })
	first := xray.FailoverStatus{Seq: 1, Active: "a", Since: 1000, Members: []xray.FailoverMember{{Tag: "a", State: "active"}, {Tag: "b", State: "standby"}}}
	relayFailover(&first)
	events, stop := failoverEvents(t)
	defer stop()
	next := func(what string) xray.FailoverStatus {
		t.Helper()
		select {
		case status := <-events:
			return status
		case <-time.After(5 * time.Second):
			t.Fatalf("no failover event %s", what)
			return xray.FailoverStatus{}
		}
	}
	if status := next("at the start"); status.Seq != 1 || status.Active != "a" || len(status.Members) != 2 {
		t.Fatalf("at the start: %+v", status)
	}
	// Past many of the session's ticks.
	select {
	case status := <-events:
		t.Fatalf("the same status came twice: %+v", status)
	case <-time.After(30 * sessionTick):
	}
	second := xray.FailoverStatus{Seq: 2, Active: "b", Since: 2000, Switches: 1,
		Members: []xray.FailoverMember{{Tag: "a", State: "failed", Reason: "silent", FailedAt: 1900}, {Tag: "b", State: "active"}}}
	relayFailover(&second)
	if status := next("after a switch"); status.Seq != 2 || status.Active != "b" || status.Members[0].Reason != "silent" {
		t.Fatalf("after a switch: %+v", status)
	}
	// Another tunnel's selector counts from one again.
	third := xray.FailoverStatus{Seq: 2, Active: "a", Since: 3000}
	relayFailover(&third)
	if status := next("of the next tunnel"); status.Since != 3000 {
		t.Fatalf("of the next tunnel: %+v", status)
	}
}

// A core this process runs itself (the local proxy without a tunnel) starts the selector it is
// given, and its status goes out as the same event. A selector the core cannot take costs the
// proxy nothing: it runs without one, and a line says so.
func TestLocalProxyStartsTheFailoverItIsGiven(t *testing.T) {
	relayFailover(nil)
	page := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(http.StatusNoContent) }))
	defer page.Close()
	config := `{"log":{"loglevel":"warning"},"outbounds":[{"tag":"a","protocol":"freedom"},{"tag":"b","protocol":"freedom"}],` +
		`"routing":{"balancers":[{"tag":"elarni-failover","selector":["elarni-exact:a"]}],` +
		`"rules":[{"type":"field","network":"tcp,udp","balancerTag":"elarni-failover"}]}}`
	run := func(balancer string) response {
		payload, err := json.Marshal(map[string]any{"configJSON": config, "failover": map[string]any{
			"balancer": balancer, "members": []string{"a", "b"}, "targets": []map[string]string{{"url": page.URL}}}})
		if err != nil {
			t.Fatal(err)
		}
		return dispatch(fmt.Sprintf(`{"apiVersion":1,"method":"runXrayFromJson","payload":%s}`, payload))
	}
	started := xray.LastLogSeq()
	if result := run("elarni-failover"); !result.run {
		t.Fatal(result.text)
	}
	status, running := xray.ReadFailover()
	if !running || status.Active != "a" || len(status.Members) != 2 {
		t.Fatalf("running %v: %+v", running, status)
	}
	// Started once: the request that starts the core starts its selector (libXray's invoke).
	for _, entry := range xray.ReadLogs(started).Entries {
		if strings.Contains(entry.Text, "does not change servers by itself") {
			t.Fatalf("a selector that runs was started again: %s", entry.Text)
		}
	}
	var cursor failoverCursor
	event, _ := json.Marshal(failoverEvent(&cursor))
	if !strings.Contains(string(event), `"event":"failover"`) || !strings.Contains(string(event), `"active":"a"`) {
		t.Fatalf("event %s", event)
	}
	if err := xray.StopXray(); err != nil {
		t.Fatal(err)
	}
	if _, running := xray.ReadFailover(); running {
		t.Fatal("the selector outlived its core")
	}
	if event := failoverEvent(&cursor); event != nil {
		t.Fatalf("an event without a selector: %+v", event)
	}
	cursor = failoverCursor{}
	logs := xray.LastLogSeq()
	if result := run("missing"); !result.run || !xray.GetXrayState() {
		t.Fatalf("a selector the core cannot take kept the proxy from starting: %s", result.text)
	}
	defer xray.StopXray()
	if _, running := xray.ReadFailover(); running {
		t.Fatal("a refused selector runs")
	}
	told := false
	for _, entry := range xray.ReadLogs(logs).Entries {
		told = told || strings.Contains(entry.Text, "failover_invalid")
	}
	if !told {
		t.Fatal("no line says the failover did not start")
	}
}

// A reload whose restored servers were looked up for another path or selector tells the app so.
func TestReloadCodeOfAStaleRestore(t *testing.T) {
	if code := reloadCode(xray.ErrRestoreStale); code != "vpn_reload_stale" {
		t.Fatalf("code %q", code)
	}
}

// Closing the control channel during a reserve policy's pending qualification aborts startFailoverUntil
// promptly and stops the selector instead of blocking for the full verdict budget.
func TestStartFailoverUntilCancelsPendingQualificationOnClose(t *testing.T) {
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	go func() {
		for {
			conn, err := silent.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
		}
	}()
	host, port, err := net.SplitHostPort(silent.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	config := fmt.Sprintf(
		`{"log":{"loglevel":"warning"},"outbounds":[{"tag":"a","protocol":"socks","settings":{"servers":[{"address":%q,"port":%s}]}},`+
			`{"tag":"r","protocol":"socks","settings":{"servers":[{"address":%q,"port":%s}]}}],`+
			`"routing":{"balancers":[{"tag":"elarni-failover","selector":["elarni-exact:a"]}],`+
			`"rules":[{"type":"field","network":"tcp,udp","balancerTag":"elarni-failover"}]}}`,
		host, port, host, port,
	)
	if err := xray.RunXrayFromJSON(config); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = xray.StopXray() }()

	spec := &xray.FailoverSpec{
		Balancer:  "elarni-failover",
		Members:   []string{"a", "r"},
		Reserve:   []string{"r"},
		Targets:   []xray.FailoverTarget{{URL: "https://127.0.0.1:" + port + "/204", ExpectedStatus: 204}},
		Transfers: []xray.FailoverTarget{{URL: "https://127.0.0.1:" + port + "/big"}},
	}
	closed := make(chan struct{})
	time.AfterFunc(40*time.Millisecond, func() { close(closed) })
	began := time.Now()
	ok, cancelled := startFailoverUntil(context.Background(), closed, spec)
	if ok || !cancelled {
		t.Fatalf("startFailoverUntil returned ok=%v cancelled=%v, want false/true", ok, cancelled)
	}
	if took := time.Since(began); took > 2*time.Second {
		t.Fatalf("startFailoverUntil waited %v after close", took)
	}
	if _, running := xray.ReadFailover(); running {
		t.Fatal("selector still running after cancelled startup")
	}
}
