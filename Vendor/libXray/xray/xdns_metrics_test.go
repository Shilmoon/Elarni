package xray

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport/internet/finalmask/xdns"
)

// silentResolver is a loopback UDP socket that counts the datagrams it gets and answers none.
func silentResolver(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socket.Close() })
	var received atomic.Int32
	go func() {
		packet := make([]byte, 4096)
		for {
			if _, _, err := socket.ReadFrom(packet); err != nil {
				return
			}
			received.Add(1)
		}
	}()
	return socket.LocalAddr().String(), &received
}

// xdnsCore starts a core whose one outbound, tagged xdns, is VLESS over mKCP in XDNS questions to resolver.
// Client policy refuses such a profile, so the test builds the core itself.
func xdnsCore(t *testing.T, resolver string) (*core.Instance, *core.Config) {
	t.Helper()
	config, err := core.LoadConfig("json", strings.NewReader(fmt.Sprintf(`{"log":{"loglevel":"none"},"outbounds":[{"tag":"xdns",
		"protocol":"vless","settings":{"vnext":[{"address":"vpn.invalid","port":443,"users":[{"id":"00000000-0000-4000-8000-000000000001","encryption":"none"}]}]},
		"streamSettings":{"network":"kcp","finalmask":{"udp":[{"type":"xdns","settings":{"domains":[{"names":["t.example.com"],"types":[16],"edns0":1232}],
		"resolvers":[{"addrs":["udp://%s"]}]}}]}}}]}`, resolver)))
	if err != nil {
		t.Fatal(err)
	}
	server, err := core.New(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	return server, config
}

// ask opens a connection through the core's outbound and writes to it, so that the outbound dials.
func ask(t *testing.T, server *core.Instance) {
	t.Helper()
	conn, err := core.Dial(context.Background(), server, xnet.TCPDestination(xnet.LocalHostIP, 9))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
}

func waitUntil(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !done(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal(what)
		}
	}
}

// The runtime metrics add up the XDNS transport counts of the running core's own handlers: not those of
// another core of the process, nor of a handler the core no longer has. They hold numbers only, and a core
// without XDNS reports as before.
func TestRuntimeMetricsCountOnlyTheRunningCoresXDNSHandlers(t *testing.T) {
	if err := RunXrayFromJSON(`{"outbounds":[{"protocol":"freedom"}]}`); err != nil {
		t.Fatal(err)
	}
	metrics, err := GetRuntimeMetrics()
	encoded, _ := json.Marshal(metrics)
	if err := StopXray(); err != nil {
		t.Fatal(err)
	}
	if err != nil || strings.Contains(string(encoded), "xdns") {
		t.Fatalf("a core without XDNS: %s, %v", encoded, err)
	}

	// room for the clients of the mKCP connections of earlier runs, which close for up to 8 s
	limits := xdns.DefaultLimits(false)
	limits.Clients = 64
	if err := xdns.SetLimits(limits); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = xdns.SetLimits(xdns.DefaultLimits(false)) })
	resolver, questions := silentResolver(t)
	otherResolver, otherQuestions := silentResolver(t)
	running, config := xdnsCore(t, resolver)
	other, _ := xdnsCore(t, otherResolver)
	coreServerMu.Lock()
	coreServer = running
	coreServerMu.Unlock()
	t.Cleanup(func() {
		coreServerMu.Lock()
		coreServer = nil
		coreServerMu.Unlock()
	})
	counters := func() xdns.Counters {
		metrics, err := GetRuntimeMetrics()
		if err != nil {
			t.Fatal(err)
		}
		return metrics.XDNS
	}
	ask(t, other)
	waitUntil(t, "the other core sent no question", func() bool { return otherQuestions.Load() > 0 })
	if got := counters(); got != (xdns.Counters{Handlers: 1}) {
		t.Fatalf("the running core counts %+v while only another core sent questions", got)
	}

	var snapshots sync.WaitGroup
	for range 4 {
		snapshots.Go(func() {
			for range 50 {
				_, _ = GetRuntimeMetrics()
			}
		})
	}
	ask(t, running)
	snapshots.Wait()
	waitUntil(t, "the running core counted no question sent", func() bool { return counters().Sent > 0 && questions.Load() > 0 })
	metrics, _ = GetRuntimeMetrics()
	encoded, _ = json.Marshal(metrics)
	var shape struct{ XDNS map[string]any }
	if err := json.Unmarshal(encoded, &shape); err != nil || len(shape.XDNS) == 0 {
		t.Fatalf("metrics %s: %v", encoded, err)
	}
	for key, value := range shape.XDNS {
		if _, ok := value.(float64); !ok {
			t.Fatalf("XDNS metric %q is %v, not a number", key, value)
		}
	}
	for _, private := range []string{"127.0.0.1", "example", "vpn.invalid", resolver} {
		if strings.Contains(string(encoded), private) {
			t.Fatalf("the metrics name %q: %s", private, encoded)
		}
	}

	manager := running.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if err := manager.RemoveHandler(context.Background(), "xdns"); err != nil {
		t.Fatal(err)
	}
	if got := counters(); got != (xdns.Counters{}) {
		t.Fatalf("a removed handler still counts: %+v", got)
	}
	if err := core.AddOutboundHandler(running, config.Outbound[0]); err != nil {
		t.Fatal(err)
	}
	if got := counters(); got != (xdns.Counters{Handlers: 1}) {
		t.Fatalf("the handler that replaced it starts with %+v", got)
	}
}
