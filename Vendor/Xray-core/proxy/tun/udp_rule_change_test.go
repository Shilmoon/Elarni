package tun

import (
	stdnet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

// peerOf is a peer of the app's socket, which tells where it saw each datagram come from.
func peerOf(t *testing.T) (net.Destination, <-chan string) {
	conn, err := stdnet.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	seen := make(chan string, 16)
	go func() {
		data := make([]byte, 2048)
		for {
			_, from, err := conn.ReadFrom(data)
			if err != nil {
				return
			}
			seen <- from.String()
		}
	}()
	return net.DestinationFromAddr(conn.LocalAddr()), seen
}

// A live edit of the rules ends the flow of a socket that talks to several peers only when it moves one of them: the
// app keeps its public port otherwise. A peer that the rules send the flow's way and that got a flow of its own all
// the same, here a second name of an address that the flow knows by the first one, is none of the flow's. Through a
// whole core, for each way a socket reaches it.
func TestAnEditOfTheRulesEndsASocketsFlowOnlyForItsOwnPeers(t *testing.T) {
	block := func(name string) *router.RoutingRule {
		return &router.RoutingRule{TargetTag: &router.RoutingRule_Tag{Tag: "block"}, Domain: named(t, name)}
	}
	for _, path := range socketPaths {
		t.Run(path, func(t *testing.T) {
			first, atFirst := peerOf(t)
			shared, atShared := peerOf(t)
			f := startFakeNameCore(t, internet.DomainStrategy_FORCE_IP4, map[string]string{"one.test": "127.0.0.1", "two.test": "127.0.0.1"}, &router.Config{}, true)
			_, send := openSocket(t, f, path, []string{"fakedns", "http", "tls", "quic"})
			ask := func(dst net.Destination, at <-chan string) string {
				t.Helper()
				send(dst, []byte("binding request"))
				select {
				case port := <-at:
					return port
				case <-time.After(5 * time.Second):
					t.Fatalf("nothing came to %v", dst)
					return ""
				}
			}
			one, two := f.fake("one.test", shared.Port), f.fake("two.test", shared.Port)
			socket := ask(first, atFirst)
			if port := ask(one, atShared); port != socket {
				t.Fatalf("a peer that goes the same way saw the socket at %s, the first one at %s", port, socket)
			}
			if port := ask(two, atShared); port == socket {
				t.Fatal("two names of one address share a flow")
			}
			edit := func(want int, rules ...*router.RoutingRule) {
				t.Helper()
				if err := f.instance.Router.ReloadRules(&router.Config{Rule: rules}, false); err != nil {
					t.Fatal(err)
				}
				ended, wait := f.dispatcher.CloseMovedConnections()
				wait()
				if ended != want {
					t.Fatalf("the edit ended %d flows, want %d", ended, want)
				}
			}
			edit(0, block("other.test"))
			edit(1, block("two.test"))
			if at := []string{ask(first, atFirst), ask(one, atShared)}; at[0] != socket || at[1] != socket {
				t.Fatalf("after edits that move none of its peers the socket is at %v, it was at %s", at, socket)
			}
			edit(1, block("one.test"))
			if port := ask(first, atFirst); port == socket {
				t.Fatal("the flow of a peer that the rules block now is still there")
			}
		})
	}
}
