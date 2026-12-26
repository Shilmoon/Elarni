package splithttp_test

import (
	gonet "net"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/internal/udptest"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/splithttp"
)

// nameClient is an XHTTP/3 client of its own, so each dial opens a new connection, that has the
// core's DNS resolve the server name.
func nameClient(t *testing.T) *internet.MemoryStreamConfig {
	client := xhttpClientConfig(t, true, `{"path":"/x","mode":"stream-one"}`)
	client.SocketSettings = &internet.SocketConfig{DomainStrategy: internet.DomainStrategy_USE_IP}
	return client
}

// ipv6First has settings try a name's IPv6 addresses first, as happyEyeballs' prioritizeIPv6 does.
func ipv6First(settings *internet.MemoryStreamConfig) *internet.MemoryStreamConfig {
	settings.SocketSettings.HappyEyeballs = &internet.HappyEyeballsConfig{PrioritizeIpv6: true, Interleave: 1}
	return settings
}

// A server name whose first address stays silent (an IPv6 address on a network without IPv6)
// was dialed at that address alone until the setup bound. The next address starts beside it
// after the stagger and wins within the bound; later dials start with the address that answered
// until the network changes.
func TestXHTTP3ReachesTheNextAddressOfTheServerName(t *testing.T) {
	const budget = 2 * time.Second
	t.Cleanup(splithttp.SetSetupTimeout(budget))
	t.Cleanup(internet.SetUDPAttemptStagger(time.Second))
	t.Cleanup(internet.SocketPathChanged)
	var silent *udptest.SilentSocket
	var port net.Port
	for silent == nil {
		port = destination(t, echoServer(t, true, nil)).Port
		silent, _ = udptest.ListenSilent(t, "udp6", "[::1]:"+port.String())
	}
	dest := net.TCPDestination(net.DomainAddress("xhttp-next.test"), port)
	dial := func() time.Duration {
		t.Helper()
		started := time.Now()
		conn := dialXHTTP(t, udptest.LoopbackNamesContext(), dest, splithttp.OpenDialer(t, ipv6First(nameClient(t))))
		if err := echo(conn, 1); err != nil {
			t.Fatal(err)
		}
		return time.Since(started)
	}

	if took := dial(); took > budget {
		t.Fatalf("connected after %v, budget %v", took, budget)
	}
	tried := silent.Settled()
	if tried == 0 {
		t.Fatal("the dial did not start with the IPv6 address")
	}
	if took := dial(); took >= budget/2 {
		t.Fatalf("the next dial took %v: it waited for the silent address", took)
	}
	if silent.Settled() != tried {
		t.Fatal("the next dial tried the silent address before the one that answered")
	}
	internet.SocketPathChanged()
	dial()
	if silent.Settled() == tried {
		t.Fatal("after a network change the dial did not start with the IPv6 address")
	}
}

// When no address of the name answers, the session fails within the setup bound after both
// addresses were tried, and the QUIC dial's error names each address. The session itself fails
// with its request's own setup bound, which starts first.
func TestXHTTP3NamesEachSilentAddressOfTheServerName(t *testing.T) {
	const budget = time.Second
	t.Cleanup(splithttp.SetSetupTimeout(budget))
	t.Cleanup(internet.SetUDPAttemptStagger(200 * time.Millisecond))
	var v4, v6 *udptest.SilentSocket
	for v4 == nil {
		var err error
		if v6, err = udptest.ListenSilent(t, "udp6", "[::1]:0"); err != nil {
			t.Fatal(err)
		}
		if v4, err = udptest.ListenSilent(t, "udp4", strings.Replace(v6.LocalAddr().String(), "[::1]", "127.0.0.1", 1)); err != nil {
			v6.Close()
		}
	}
	port := net.Port(v6.LocalAddr().(*gonet.UDPAddr).Port)
	dest := net.TCPDestination(net.DomainAddress("xhttp-silent.test"), port)
	started := time.Now()
	conn, err := splithttp.OpenDialer(t, nameClient(t)).Dial(udptest.LoopbackNamesContext(), dest)
	if took := time.Since(started); took > budget+500*time.Millisecond {
		t.Fatalf("the session failed after %v, budget %v", took, budget)
	}
	if err == nil {
		conn.Close()
		t.Fatal("dialed a server that never answers")
	}
	if v6.Settled() == 0 || v4.Settled() == 0 {
		t.Fatal("an address was not tried")
	}

	started = time.Now()
	err = splithttp.DialQUIC(udptest.LoopbackNamesContext(), udp(dest), nameClient(t))
	if took := time.Since(started); took > budget+500*time.Millisecond {
		t.Fatalf("the dial failed after %v, budget %v", took, budget)
	}
	if err == nil {
		t.Fatal("dialed a server that never answers")
	}
	t.Log(err)
	for _, address := range []string{"[::1]:" + port.String(), "127.0.0.1:" + port.String()} {
		if !strings.Contains(err.Error(), address) {
			t.Errorf("the error does not name %s: %v", address, err)
		}
	}
}
