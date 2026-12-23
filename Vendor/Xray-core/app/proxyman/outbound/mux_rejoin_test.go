package outbound_test

import (
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	stdnet "net"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

func startCore(t *testing.T, config string) *core.Instance {
	t.Helper()
	parsed, err := serial.LoadJSONConfig(strings.NewReader(config))
	if err != nil {
		t.Fatal(err)
	}
	instance, err := core.New(parsed)
	if err != nil {
		t.Fatal(err)
	}
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { instance.Close() })
	return instance
}

// freePort picks a port below the ephemeral ranges: one that the system handed out could go to another process
// before the core listens on it.
func freePort(t *testing.T) int {
	t.Helper()
	for range 64 {
		port := 20000 + rand.IntN(12000)
		if listener, err := stdnet.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
			listener.Close()
			return port
		}
	}
	t.Fatal("no free port")
	return 0
}

// relay passes TCP connections on to a server and hands over each one, for the test to end it.
func relay(t *testing.T, server string) (port int, conns chan stdnet.Conn) {
	t.Helper()
	listener, err := stdnet.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	conns = make(chan stdnet.Conn, 8)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			out, err := stdnet.Dial("tcp4", server)
			if err != nil {
				conn.Close()
				continue
			}
			conns <- conn
			go func() { io.Copy(out, conn); out.Close() }()
			go func() { io.Copy(conn, out); conn.Close() }()
		}
	}()
	return listener.Addr().(*stdnet.TCPAddr).Port, conns
}

// An app's UDP socket keeps its port at the server when the connection that carried it is lost: the server joins the
// flow to the socket it had, also when the core replaced the flow's target (FakeDNS, a sniffed name).
func TestAUDPFlowKeepsItsPortWhenItsMuxConnectionIsLost(t *testing.T) {
	peer, err := stdnet.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	const user = `"id":"00000000-0000-4000-8000-000000000001"`
	port := freePort(t)
	startCore(t, fmt.Sprintf(`{"log":{"loglevel":"none"},
		"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"clients":[{%s}],"decryption":"none"}}],
		"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow"}]}}]}`, port, user))
	carrier, conns := relay(t, fmt.Sprintf("127.0.0.1:%d", port))
	client := startCore(t, fmt.Sprintf(`{"log":{"loglevel":"none"},"outbounds":[{"tag":"out","protocol":"vless",
		"settings":{"vnext":[{"address":"127.0.0.1","port":%d,"users":[{%s,"encryption":"none"}]}]},
		"mux":{"enabled":true,"concurrency":8,"xudpConcurrency":8}}]}`, carrier, user))
	handler := client.GetFeature(outbound.ManagerType()).(outbound.Manager).GetHandler("out")

	at := net.DestinationFromAddr(peer.LocalAddr())
	for i, original := range []net.Address{at.Address, net.ParseAddress("198.18.0.1")} {
		// sees sends a datagram as a new flow of the app's socket. It returns the address that the peer sees, and
		// ends the flow's connection and waits for the flow to end.
		sees := func() string {
			t.Helper()
			ctx := session.ContextWithOutbounds(context.WithValue(context.Background(), "cone", true), []*session.Outbound{{
				OriginalTarget: net.UDPDestination(original, at.Port), Target: at,
			}})
			ctx = session.ContextWithInbound(ctx, &session.Inbound{Name: "tun", Source: net.UDPDestination(net.LocalHostIP, net.Port(1000+i))})
			uplink, upload := pipe.New()
			answers, reply := pipe.New()
			datagram, to := buf.FromBytes([]byte("datagram")), net.UDPDestination(original, at.Port)
			datagram.UDP = &to
			if err := upload.WriteMultiBuffer(buf.MultiBuffer{datagram}); err != nil {
				t.Fatal(err)
			}
			go handler.Dispatch(ctx, &transport.Link{Reader: uplink, Writer: reply})
			peer.SetReadDeadline(time.Now().Add(10 * time.Second))
			_, from, err := peer.ReadFrom(make([]byte, 100))
			if err != nil {
				t.Fatal(err)
			}
			(<-conns).Close()
			if _, err := answers.ReadMultiBufferTimeout(10 * time.Second); err == nil || err == buf.ErrReadTimeout {
				t.Fatalf("the flow outlives its connection: %v", err)
			}
			return from.String()
		}
		first := sees()
		if second := sees(); second != first {
			t.Errorf("the app's socket sent to %v: the peer saw %s, and %s after the connection was lost", original, first, second)
		}
	}
}
