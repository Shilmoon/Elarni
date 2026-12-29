package grpc

import (
	"context"
	gonet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/internal/freezetest"
	"github.com/xtls/xray-core/transport/internet/grpc/encoding"
	"github.com/xtls/xray-core/transport/internet/stat"
	"google.golang.org/grpc"
)

func frozenCarrier(t *testing.T, config *Config) (*freezetest.Carrier, *dialer) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := grpc.NewServer()
	encoding.RegisterGRPCServiceServerX(s, Listener{ctx: context.Background(), handler: func(_ context.Context, conn stat.Connection) {
		go freezetest.Site(conn)
	}}, "svc", "Tun", "TunMulti")
	go s.Serve(listener)
	t.Cleanup(s.Stop)
	path := freezetest.New(t, "tcp", listener.Addr())
	d := newDialer(context.Background(), config)
	t.Cleanup(func() { d.Close() })
	return &freezetest.Carrier{Path: path, Open: func() (gonet.Conn, error) {
		return d.Dial(context.Background(), net.DestinationFromAddr(path.Addr()))
	}}, d
}

// A connection that stopped passing packets took every new flow until TCP gave up, after 16 minutes.
func TestNewFlowsLeaveAFrozenConnection(t *testing.T) {
	for name, config := range map[string]*Config{"tun": {ServiceName: "svc"}, "multi": {ServiceName: "svc", MultiMode: true}} {
		t.Run(name, func(t *testing.T) {
			carrier, d := frozenCarrier(t, config)
			carrier.LeavesAFrozenCarrier(t)
			d.mu.Lock()
			defer d.mu.Unlock()
			if len(d.retired) != 1 {
				t.Errorf("%d retired connections, want the frozen one with its flow", len(d.retired))
			}
		})
	}
}

// The server lacks the health service, as most do; that is an answer too.
func TestASlowSiteKeepsItsConnection(t *testing.T) {
	carrier, _ := frozenCarrier(t, &Config{ServiceName: "svc"})
	carrier.KeepsTheCarrierOfASlowSite(t)
}

func TestAConnectionOutlivesASilentServer(t *testing.T) {
	carrier, _ := frozenCarrier(t, &Config{ServiceName: "svc"})
	carrier.OutlivesASilentServer(t, 1)
}

// A client without a connection dials by itself: it must not get a second one that dials beside it.
func TestAReconnectingClientIsNotFrozen(t *testing.T) {
	freezetest.Shorten(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dest := net.DestinationFromAddr(listener.Addr())
	listener.Close()
	d := newDialer(context.Background(), &Config{ServiceName: "svc"})
	defer d.Close()
	c, err := d.getGrpcClient(context.Background(), dest)
	if err != nil {
		t.Fatal(err)
	}
	for range 10 {
		c.doubt.Sent()
		time.Sleep(200 * time.Millisecond)
	}
	if c.doubt.Frozen() {
		t.Fatal("a client that has no connection is taken for a frozen one")
	}
}
