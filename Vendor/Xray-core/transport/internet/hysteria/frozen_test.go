package hysteria

import (
	"context"
	"net"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/internal/freezetest"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

// frozenCarrier is a dialer whose server is behind a path that can freeze.
func frozenCarrier(t *testing.T) (*freezetest.Carrier, *dialer, xnet.Destination) {
	listener, err := Listen(context.Background(), xnet.LocalHostIP, 0, &internet.MemoryStreamConfig{
		ProtocolName:     "hysteria",
		ProtocolSettings: &Config{Auth: "p"},
		SecuritySettings: &tls.Config{Certificate: []*tls.Certificate{serverCertificate()}},
	}, func(_ context.Context, conn stat.Connection) { freezetest.Site(conn) })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	path := freezetest.New(t, "udp", listener.Addr())
	pool, dest := redialClient(t, "p"), xnet.DestinationFromAddr(path.Addr())
	return &freezetest.Carrier{Path: path, Open: func() (net.Conn, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return pool.Dial(ctx, dest)
	}}, pool, dest
}

// A connection that stopped passing packets took every new flow until its idle timeout of 30 s.
func TestNewFlowsLeaveAFrozenConnection(t *testing.T) {
	carrier, pool, dest := frozenCarrier(t)
	carrier.LeavesAFrozenCarrier(t)
	c := pooled(t, dest, pool)
	if _, retired, _ := c.state(); retired != 1 {
		t.Fatalf("%d retired connections, want the frozen one with its flow", retired)
	}
}

func TestASlowSiteKeepsItsConnection(t *testing.T) {
	carrier, _, _ := frozenCarrier(t)
	carrier.KeepsTheCarrierOfASlowSite(t)
}

func TestAConnectionOutlivesASilentServer(t *testing.T) {
	defer func(d time.Duration) { dialTimeout = d }(dialTimeout)
	dialTimeout = 500 * time.Millisecond
	carrier, _, _ := frozenCarrier(t)
	carrier.OutlivesASilentServer(t, 1)
}

func TestCloseEndsAReplacementUnderWay(t *testing.T) {
	freezetest.Shorten(t)
	carrier, pool, dest := frozenCarrier(t)
	if !carrier.Works() {
		t.Fatal("the first flow did not work")
	}
	current, _, _ := pooled(t, dest, pool).state()
	carrier.Silence()
	for start := time.Now(); carrier.Connections() < 2; time.Sleep(50 * time.Millisecond) {
		if time.Since(start) > 4*time.Second {
			t.Fatal("no replacement was dialed")
		}
		go carrier.Works()
	}
	pool.Close()
	select {
	case <-current.Context().Done():
	case <-time.After(time.Second):
		t.Fatal("the frozen connection outlived its outbound")
	}
	carrier.Thaw()
	if carrier.Works() {
		t.Fatal("a closed dialer opened a flow")
	}
}
