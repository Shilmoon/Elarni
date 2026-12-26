package hysteria

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/tls"
)

// dialerOf is the dialer of an outbound with settings, which closes with the test.
func dialerOf(t *testing.T, ctx context.Context, settings *internet.MemoryStreamConfig) *dialer {
	t.Helper()
	made, err := NewDialer(ctx, settings)
	if err != nil {
		t.Fatal(err)
	}
	d := made.(*dialer)
	t.Cleanup(func() { d.Close() })
	return d
}

// Closing a stopped core's dialer must forget its clients and leave other
// outbounds' clients alone. A dial that fetched a client before the close
// must not reopen QUIC outside the pool (XTLS/Xray-core#7107).
func TestCloseForgetsOnlyThatDialersClients(t *testing.T) {
	defer func(d time.Duration) { dialTimeout = d }(dialTimeout)
	dialTimeout = 200 * time.Millisecond // dials outlive their callers, up to this bound
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	// silent reports whether the server got no datagram for a while.
	silent := func() bool {
		server.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		_, _, err := server.ReadFrom(make([]byte, 2048))
		return err != nil
	}
	dial := func(c func(context.Context) error) {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		if c(ctx) == nil {
			t.Fatal("dialed a server that never answers")
		}
	}
	dest := xnet.DestinationFromAddr(server.LocalAddr())
	settings := &internet.MemoryStreamConfig{ProtocolName: "hysteria", ProtocolSettings: &Config{}, SecuritySettings: &tls.Config{}}
	released, kept := dialerOf(t, context.Background(), settings), dialerOf(t, context.Background(), settings)
	for _, d := range []*dialer{released, kept} {
		dial(func(ctx context.Context) error { _, err := d.Dial(ctx, dest); return err })
	}
	for range 50 {
		if silent() {
			break
		}
	}
	stale := pooled(t, dest, released)

	released.Close()
	if releasedFound, keptFound := len(released.all()) != 0, len(kept.all()) != 0; releasedFound || !keptFound {
		t.Errorf("pooled after release: released dialer %v, other dialer %v", releasedFound, keptFound)
	}
	dial(func(ctx context.Context) error { _, err := stale.tcp(ctx); return err })
	dial(func(ctx context.Context) error { _, err := released.Dial(ctx, dest); return err })
	if !silent() {
		t.Error("a released client dialed QUIC again")
	}
}

// A dial goes on without the flow it began with, but not without its outbound: it held its socket and went on
// with the handshake until its time ran out.
func TestADialUnderWayEndsWithItsOutbound(t *testing.T) {
	for _, closed := range []bool{true, false} { // else only the context of the outbound's handler ends
		t.Run(fmt.Sprintf("closed=%t", closed), func(t *testing.T) {
			log := newDialLog(t, redialServer(t))
			log.Cut.Store(true)
			handler, end := context.WithCancel(context.Background())
			defer end()
			d := dialerOf(t, handler, &internet.MemoryStreamConfig{ProtocolName: "hysteria", ProtocolSettings: &Config{}, SecuritySettings: &tls.Config{}})
			ended := make(chan error, 1)
			go func() {
				_, err := d.Dial(context.Background(), log.dest())
				ended <- err
			}()
			for deadline := time.Now().Add(5 * time.Second); len(log.Dials()) == 0; time.Sleep(time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("the dial did not start")
				}
			}
			c := pooled(t, log.dest(), d)
			if closed {
				d.Close()
			} else {
				end()
			}
			select {
			case err := <-ended:
				if err == nil {
					t.Fatal("dialed a server that never answers")
				}
			case <-time.After(dialTimeout / 2):
				t.Fatal("the dial went on after its outbound had closed")
			}
			if current, retired, _ := c.state(); current != nil || retired != 0 {
				t.Errorf("the closed client has a connection: current %v, %d retired", current != nil, retired)
			}
		})
	}
}
