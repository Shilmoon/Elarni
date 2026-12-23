package socks_test

import (
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
)

// A UDP flow of VLESS or VMess whose first peer is on port 443 has a plain request, whose packets have no address.
// The socket's other peers get their datagrams all the same, and the app gets their answers under their addresses.
func TestAPeerBesideOneOnPort443GetsItsOwnDatagrams(t *testing.T) {
	for _, row := range []struct{ protocol, server, client string }{
		{
			"vless", `"settings":{"clients":[{"id":"` + idUser + `"}],"decryption":"none"}`,
			`"settings":{"vnext":[{"address":"127.0.0.1","port":%d,"users":[{"id":"` + idUser + `","encryption":"none"}]}]}`,
		},
		{
			"vmess", `"settings":{"clients":[{"id":"` + idUser + `"}]}`,
			`"settings":{"vnext":[{"address":"127.0.0.1","port":%d,"users":[{"id":"` + idUser + `","security":"aes-128-gcm"}]}]}`,
		},
	} {
		for _, inbound := range []string{"ordinary", "bridge"} {
			for _, name := range []string{"", "first.test"} { // a peer on another port of the name's host stays in its flow
				t.Run(row.protocol+"/"+inbound+"/"+name, func(t *testing.T) {
					cores := newIDCores(t, row.protocol, row.server, row.client, false, inbound == "bridge")
					peer := func(port net.Port) net.Destination {
						if name != "" {
							return cores.fake(name, port)
						}
						return net.UDPDestination(net.LocalHostIP, port)
					}
					a, gotA := reflector(t, "127.0.0.1")
					b, gotB := reflector(t, "127.0.0.1")
					web, first, second := peer(443), peer(a.Port), peer(b.Port)

					app := associate(t, cores.socks)
					at := app.ask(t, web)
					for range 5 {
						if again := app.ask(t, web); again != at {
							t.Fatalf("the peer on port 443 saw the socket at %s, then at %s", at, again)
						}
					}
					if opened := cores.connections(); opened != 1 {
						t.Errorf("%d connections for one peer", opened)
					}
					port := app.ask(t, first)
					if other := app.ask(t, second); other != port {
						t.Errorf("the other peers saw the socket at %s and %s", port, other)
					}
					if again := app.ask(t, web); again != at {
						t.Errorf("the peer on port 443 saw the socket at %s, then at %s", at, again)
					}
					if got := [3]int32{cores.web.Load(), gotA.Load(), gotB.Load()}; got != [3]int32{7, 1, 1} {
						t.Errorf("the peers got %v datagrams", got)
					}
					if opened := cores.connections(); opened != 2 {
						t.Errorf("%d connections for all peers", opened)
					}
					redirected := associate(t, cores.socks) // the server does not say who answers what it sends elsewhere
					redirected.ask(t, web)
					redirected.ask(t, net.UDPDestination(net.ParseAddress("127.0.0.2"), 443))

					if name != "" {
						return // an outbound that fails does not end the association's link when the core replaced its address
					}
					cores.cut()
					// The peer on port 443 first. If the other peers' connection were opened again before the loss of the
					// first one is seen, it would carry this peer, too, and past the redirect of this test's server.
					for deadline := time.Now().Add(20 * time.Second); ; {
						app.send(t, web, "binding request")
						if _, _, err := app.receiveWithin(t, 100*time.Millisecond); err == nil {
							break
						} else if time.Now().After(deadline) {
							t.Fatalf("no answer from port 443 after the connections were lost: %v", err)
						}
					}
					if back := app.askAgain(t, web, first); back[1] != port {
						t.Errorf("a peer saw the socket at %s, after the connections were lost at %s", port, back[1])
					}
				})
			}
		}
	}
}
