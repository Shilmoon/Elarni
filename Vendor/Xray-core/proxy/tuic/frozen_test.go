package tuic

import (
	"context"
	"net"
	"testing"
	"time"

	quic "github.com/sagernet/sing-quic/tuic"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/internal/freezetest"
)

// site serves every TCP flow as freezetest.Site.
type site struct{ quic.ServiceHandler }

func (site) NewConnectionEx(_ context.Context, conn net.Conn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	freezetest.Site(conn)
}

func frozenCarrier(t *testing.T, zeroRTT bool) (*freezetest.Carrier, *Client) {
	path := freezetest.New(t, "udp", startService(t, site{echo{}}))
	at := path.Addr().(*net.UDPAddr)
	c := clientOf(t, &ClientConfig{Address: xnet.NewIPOrDomain(xnet.IPAddress(at.IP)), Port: uint32(at.Port), ZeroRttHandshake: zeroRTT}, nil)
	return &freezetest.Carrier{Path: path, Open: func() (net.Conn, error) { return newFlow(c) }}, c
}

// A connection that stopped passing packets took every new flow until its idle timeout of 30 s.
func TestNewFlowsLeaveAFrozenConnection(t *testing.T) {
	for name, zeroRTT := range map[string]bool{"1-RTT": false, "0-RTT": true} {
		t.Run(name, func(t *testing.T) {
			carrier, c := frozenCarrier(t, zeroRTT)
			carrier.LeavesAFrozenCarrier(t)
			c.mu.Lock()
			retired := c.retired
			c.mu.Unlock()
			if len(retired) != 1 || len(retired[0].sockets.open()) != 1 {
				t.Errorf("%d retired upstreams, want the frozen one with its connection", len(retired))
			}
		})
	}
}

func TestASlowSiteKeepsItsConnection(t *testing.T) {
	carrier, _ := frozenCarrier(t, false)
	carrier.KeepsTheCarrierOfASlowSite(t)
}

func TestAConnectionOutlivesASilentServer(t *testing.T) {
	carrier, _ := frozenCarrier(t, false)
	carrier.OutlivesASilentServer(t, 1)
}

func TestCloseEndsAReplacementUnderWay(t *testing.T) {
	freezetest.Shorten(t)
	carrier, c := frozenCarrier(t, false)
	if !carrier.Works() {
		t.Fatal("the first flow did not work")
	}
	carrier.Silence()
	for start := time.Now(); carrier.Connections() < 2; time.Sleep(50 * time.Millisecond) {
		if time.Since(start) > 4*time.Second {
			t.Fatal("no replacement was dialed")
		}
		go carrier.Works()
	}
	c.mu.Lock()
	replacing := c.replacing
	c.mu.Unlock()
	c.Close()
	if replacing == nil || !closesWithin(replacing, time.Second) {
		t.Fatal("the replacement outlived its outbound")
	}
}
