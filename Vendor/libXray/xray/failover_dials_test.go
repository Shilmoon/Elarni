package xray

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net"
	"testing"
	"time"

	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
)

// A server that fails while a UDP flow waits for its VLESS+REALITY handshake: once the traffic
// moved, the flow ends within the stall limit, whatever the selector holds against the server,
// and the app's next datagram is answered through the server in use. After a refusal the selector
// keeps the server's connections ("dial"); one that still waits for its handshake is no working
// connection, and it waited for the handshake's own limit, 16 s.
func TestFailoverEndsTheFlowsThatWaitForAServerItLeft(t *testing.T) {
	for _, fault := range []string{"refusal", "silence", "refusal then silence"} {
		t.Run(fault, func(t *testing.T) {
			c, server := startRealityFailoverCore(t)
			timings := testFailoverTimings()
			held := c.hold("direct.test")
			// The account is kept from now on, before the selector starts: the fault comes first.
			server.GetFeature(outbound.ManagerType()).(outbound.Manager).GetHandler("a").(*proxyman.Handler).Health()
			// The answer to one datagram, "" for a flow that ended without one.
			flow := func() <-chan string {
				connection, err := core.Dial(context.Background(), server, xnet.UDPDestination(xnet.LocalHostIP, 5202))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = connection.Close() })
				if _, err := connection.Write([]byte("ping")); err != nil {
					t.Fatal(err)
				}
				answered := make(chan string, 1)
				go func() {
					answer := make([]byte, 16)
					n, _ := connection.Read(answer)
					answered <- string(answer[:n])
				}()
				return answered
			}
			if fault != "silence" {
				c.a.refuse()
			}
			if fault == "refusal then silence" {
				if answer, ended := awaitAnswer(flow(), 2*time.Second); !ended || answer != "" {
					t.Fatalf("the flow a refused: %q, ended %v", answer, ended)
				}
				c.a.accept(t)
			}
			accepted := c.a.accepted.Load()
			waiting := flow()
			for deadline := time.Now().Add(5 * time.Second); fault != "refusal" && c.a.accepted.Load() == accepted; time.Sleep(time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("the flow did not reach a")
				}
			}
			c.start(timings, false)
			waitFailover(t, "the move", func(status FailoverStatus) bool { return status.Active == "b" })
			moved := time.Now()
			if answer, ended := awaitAnswer(waiting, timings.stall+10*timings.tick); !ended || answer != "" {
				t.Fatalf("the flow that waited for a, %v after the move: %q, ended %v", time.Since(moved), answer, ended)
			}
			if answer, _ := awaitAnswer(flow(), 2*time.Second); answer != "ping" {
				t.Fatalf("a new datagram was answered with %q", answer)
			}
			if !held.echoes() {
				t.Fatal("a connection through another server was ended")
			}
		})
	}
}

func awaitAnswer(answered <-chan string, limit time.Duration) (answer string, ended bool) {
	select {
	case answer := <-answered:
		return answer, true
	case <-time.After(limit):
		return "", false
	}
}

// startRealityFailoverCore runs the failover core with a as a VLESS+REALITY server, which takes
// connections and never answers a handshake, and with b's address answering datagrams, which
// the outbound b redirects there, with the same bytes.
func startRealityFailoverCore(t *testing.T) (*failoverCore, *core.Instance) {
	t.Helper()
	c := &failoverCore{t: t, port: freePort(t), a: newFailoverServer(t, "a"), side: newFailoverServer(t, "side")}
	var echo net.PacketConn
	for range 10 {
		c.b = newFailoverServer(t, "b")
		if listener, err := net.ListenPacket("udp", c.b.address); err == nil {
			echo = listener
			break
		}
	}
	if echo == nil {
		t.Fatal("no address takes both TCP and UDP")
	}
	t.Cleanup(func() { _ = echo.Close() })
	go func() {
		buffer := make([]byte, 1500)
		for {
			n, from, err := echo.ReadFrom(buffer)
			if err != nil {
				return
			}
			_, _ = echo.WriteTo(buffer[:n], from)
		}
	}()
	var config map[string]any
	if err := json.Unmarshal([]byte(c.config("")), &config); err != nil {
		t.Fatal(err)
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	config["outbounds"].([]any)[0] = map[string]any{"tag": "a", "protocol": "vless",
		"settings": map[string]any{"address": "127.0.0.1", "port": c.a.listener.Addr().(*net.TCPAddr).Port,
			"id": "00000000-0000-4000-8000-000000000001", "encryption": "none"},
		"streamSettings": map[string]any{"network": "tcp", "security": "reality", "realitySettings": map[string]any{
			"fingerprint": "chrome", "publicKey": base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()),
			"serverName": "reality.test", "shortId": "00"}}}
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := RunXrayFromJSON(string(raw)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = StopXray() })
	return c, runningCore().(*core.Instance)
}
