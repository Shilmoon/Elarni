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
)

type pooledReply struct {
	ID      string `json:"id"`
	Success bool   `json:"success"`
	Error   string `json:"error"`
	Data    struct {
		Delay       int64 `json:"delay"`
		Diagnostics struct {
			Code string `json:"code"`
		} `json:"diagnostics"`
	} `json:"data"`
}

// startPingPool serves with dispatch's answer to "servePings": tests that ping runs.
func startPingPool(t *testing.T, ping pingServer) (send func(string), next func() pooledReply, end func() int) {
	t.Helper()
	input, parent, output, child := corePipes(t)
	done := make(chan int, 1)
	go func() {
		done <- serve(input, child, func(string) response {
			return response{text: `{"success":true,"data":{}}`, pings: ping}
		}, func() error { return nil }, func() bool { return false }, nil)
	}()
	lines := make(chan string, 200)
	go func() {
		reader := bufio.NewReader(output)
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			lines <- line
		}
	}()
	send = func(line string) {
		t.Helper()
		if _, err := io.WriteString(parent, line+"\n"); err != nil {
			t.Fatal(err)
		}
	}
	next = func() (reply pooledReply) {
		t.Helper()
		select {
		case line := <-lines:
			if err := json.Unmarshal([]byte(line), &reply); err != nil {
				t.Fatalf("%q: %v", line, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("no reply")
		}
		return
	}
	end = func() int {
		t.Helper()
		parent.Close()
		select {
		case code := <-done:
			return code
		case <-time.After(10 * time.Second):
			t.Fatal("the process outlived its input")
			return -1
		}
	}
	send(`{"apiVersion":1,"method":"servePings","payload":{}}`)
	if reply := next(); !reply.Success || reply.ID != "" {
		t.Fatalf("start = %+v", reply)
	}
	return
}

func pingLine(id string, payload any) string {
	line, _ := json.Marshal(map[string]any{"apiVersion": 1, "method": "ping", "id": id, "payload": payload})
	return string(line)
}

func cancelLine(id string) string {
	return fmt.Sprintf(`{"apiVersion":1,"method":"cancelPing","id":%q}`, id)
}

func TestPooledPingsRunSideBySideAndEndAlone(t *testing.T) {
	ended := make(chan string, maxPooledPings)
	send, next, end := startPingPool(t, func(ctx context.Context, payload json.RawMessage) string {
		var what string
		_ = json.Unmarshal(payload, &what)
		switch what {
		case "panic":
			panic("a core that fails")
		case "wait":
			<-ctx.Done()
			ended <- what
			return `{"success":false,"error":"ping_failed"}`
		}
		return `{"success":true,"data":{"delay":7}}`
	})
	send(pingLine("a", "wait"))
	send(pingLine("b", "wait"))
	send(pingLine("c", "panic"))
	if reply := next(); reply.ID != "c" || reply.Success || reply.Error != "core_failed" {
		t.Fatalf("a panicking test = %+v", reply)
	}
	send(pingLine("d", ""))
	if reply := next(); reply.ID != "d" || !reply.Success || reply.Data.Delay != 7 {
		t.Fatalf("a test beside waiting ones = %+v", reply)
	}
	send(cancelLine("a"))
	send(cancelLine("d")) // It has ended: nothing to do, and nothing answers.
	if reply := next(); reply.ID != "a" || reply.Success {
		t.Fatalf("the cancelled test = %+v", reply)
	}
	for i := range maxPooledPings - 1 {
		send(pingLine(fmt.Sprint("w", i), "wait"))
	}
	send(pingLine("over", ""))
	if reply := next(); reply.ID != "over" || reply.Data.Diagnostics.Code != "probe_busy" {
		t.Fatalf("a test without room = %+v", reply)
	}
	<-ended
	if code := end(); code != 0 {
		t.Fatalf("exit %d", code)
	}
	for range maxPooledPings {
		select {
		case <-ended:
		case <-time.After(10 * time.Second):
			t.Fatal("a test outlived the end of the input")
		}
	}
}

func TestPooledPingsRefuseOtherRequests(t *testing.T) {
	for _, line := range []string{
		`{"apiVersion":1,"method":"runVPN","id":"x","payload":{}}`,
		`{"apiVersion":1,"method":"ping","payload":{}}`,
		`{"apiVersion":2,"method":"ping","id":"x","payload":{}}`,
		`not json`,
	} {
		input, parent, output, child := corePipes(t)
		go func() { _, _ = io.Copy(io.Discard, output) }()
		done := make(chan int, 1)
		go func() {
			done <- serve(input, child, func(string) response {
				return response{text: `{"success":true}`, pings: func(context.Context, json.RawMessage) string { return "{}" }}
			}, func() error { return nil }, func() bool { return false }, nil)
		}()
		_, _ = io.WriteString(parent, `{"apiVersion":1,"method":"servePings","payload":{}}`+"\n"+line+"\n")
		select {
		case code := <-done:
			if code != 1 {
				t.Fatalf("%s: exit %d", line, code)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s kept the process", line)
		}
	}
}

// Real cores in one process: a live server passes beside one that never answers, and cancelling that one closes its listener.
func TestPooledPingsRunRealCores(t *testing.T) {
	restoreAssetReader(t)
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	defer page.Close()
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	data, err, handled := dispatchDesktopRequest(desktopPlatform{assetRoot: func() (string, error) { return t.TempDir(), nil }}, "servePings", json.RawMessage(`{}`))
	pings, ok := data.(pingServer)
	if err != nil || !handled || !ok {
		t.Fatalf("servePings = %T, %v, %v", data, err, handled)
	}
	send, next, end := startPingPool(t, pings)
	request := func(outbound string) (payload map[string]any, port int) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port = listener.Addr().(*net.TCPAddr).Port
		listener.Close()
		config := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"socks","settings":{"udp":false}}],"outbounds":[%s]}`, port, outbound)
		return map[string]any{"configJSON": config, "proxy": fmt.Sprintf("socks5://127.0.0.1:%d", port), "url": page.URL,
			"method": "GET", "mode": "default", "timeout": 15, "expectedStatus": 204, "expectedBody": ""}, port
	}
	dead, port := request(fmt.Sprintf(`{"protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":%d}]}}`, silent.Addr().(*net.TCPAddr).Port))
	send(pingLine("dead", dead))
	waitingFor := time.Now().Add(10 * time.Second)
	for {
		conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			conn.Close()
			break
		}
		if time.Now().After(waitingFor) {
			t.Fatal("the test's core did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	for i := range 3 {
		live, _ := request(`{"protocol":"freedom"}`)
		send(pingLine(fmt.Sprint("live", i), live))
		if reply := next(); !reply.Success || !strings.HasPrefix(reply.ID, "live") {
			t.Fatalf("a live server = %+v", reply)
		}
	}
	cancelled := time.Now()
	send(cancelLine("dead"))
	if reply := next(); reply.ID != "dead" || reply.Success || time.Since(cancelled) > 3*time.Second {
		t.Fatalf("the cancelled server = %+v after %v", reply, time.Since(cancelled))
	}
	if conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
		conn.Close()
		t.Fatal("the cancelled test kept its listener")
	}
	if code := end(); code != 0 {
		t.Fatalf("exit %d", code)
	}
}
