package splithttp_test

import (
	"context"
	gonet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/internal/freezetest"
	"github.com/xtls/xray-core/transport/internet/stat"
)

func frozenCarrier(t *testing.T, h3 bool, settings string) *freezetest.Carrier {
	address := xhttpServer(t, h3, nil, func(conn stat.Connection) { freezetest.Site(conn) })
	network := "tcp"
	if h3 {
		network = "udp"
	}
	server, err := net.ParseDestination(network + ":" + address)
	if err != nil {
		t.Fatal(err)
	}
	path := freezetest.New(t, network, server.RawNetAddr())
	client := xhttpClient(t, h3, settings)
	dest := net.DestinationFromAddr(path.Addr())
	dest.Network = net.Network_TCP
	return &freezetest.Carrier{Path: path, Open: func() (gonet.Conn, error) { return client.Dial(context.Background(), dest) }}
}

const (
	oneConnection = `{"path":"/x","xmux":{"maxConnections":1}}`
	streamOne     = `{"path":"/x","mode":"stream-one","xmux":{"maxConnections":1}}`
)

var frozenCases = []struct {
	name     string
	h3       bool
	settings string
}{{"h2", false, oneConnection}, {"h2 stream-one", false, streamOne}, {"h3", true, oneConnection}}

// A connection that stopped passing packets took every new session until the setup bound of 16 s.
func TestNewSessionsLeaveAFrozenConnection(t *testing.T) {
	for _, c := range frozenCases {
		t.Run(c.name, func(t *testing.T) { frozenCarrier(t, c.h3, c.settings).LeavesAFrozenCarrier(t) })
	}
}

func TestASlowSiteKeepsItsConnection(t *testing.T) {
	for _, c := range frozenCases {
		t.Run(c.name, func(t *testing.T) { frozenCarrier(t, c.h3, c.settings).KeepsTheCarrierOfASlowSite(t) })
	}
}

func TestAConnectionOutlivesASilentServer(t *testing.T) {
	for _, c := range frozenCases {
		dials := 2 // HTTP/2 races a second dial after a second
		if c.h3 {
			dials = 4 // the first session waits for its 16 s, and a handshake ends after 5 s
		}
		t.Run(c.name, func(t *testing.T) { frozenCarrier(t, c.h3, c.settings).OutlivesASilentServer(t, dials) })
	}
}

// A server that never answers its first connection has the setup bound: a second connection beside it would only
// be one more handshake.
func TestAnHTTP3ConnectionThatIsBeingSetUpIsNotFrozen(t *testing.T) {
	freezetest.Shorten(t)
	carrier := frozenCarrier(t, true, oneConnection)
	carrier.Silence()
	for start := time.Now(); time.Since(start) < 2*time.Second; time.Sleep(100 * time.Millisecond) {
		go carrier.Works()
	}
	if n := carrier.Connections(); n != 1 {
		t.Fatalf("%d connections, want 1", n)
	}
}

// A QUIC handshake gives up after 5 s, and the sessions on the replacement failed with it, while the frozen connection
// would have served them once the path was back.
func TestSessionsOnAReplacementOutliveALongSilence(t *testing.T) {
	freezetest.Shorten(t)
	carrier := frozenCarrier(t, true, oneConnection)
	if !carrier.Works() {
		t.Fatal("the first flow does not work")
	}
	carrier.Silence()
	for start := time.Now(); carrier.Connections() < 2; time.Sleep(50 * time.Millisecond) {
		if time.Since(start) > 5*time.Second {
			t.Fatal("no replacement was dialed")
		}
		go carrier.Works()
	}
	result := make(chan error, 1)
	go func() {
		conn, err := carrier.Open()
		if err == nil {
			defer conn.Close()
			err = freezetest.Echoes(conn, 14*time.Second)
		}
		result <- err
	}()
	time.Sleep(6 * time.Second)
	carrier.Thaw()
	if err := <-result; err != nil {
		t.Fatalf("a session opened during the silence: %v", err)
	}
}
