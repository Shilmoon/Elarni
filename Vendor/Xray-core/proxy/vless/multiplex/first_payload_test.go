package multiplex

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// Elarni: a client of a server-first protocol (SMTP, MySQL...) sends nothing until the server greets it,
// so the 100 ms wait for its first bytes only delayed the greeting.
func TestServerFirstPortsSkipTheFirstPayloadWait(t *testing.T) {
	silent := session.ContextWithContent(context.Background(), &session.Content{ClientSilent: true})
	for _, c := range []struct {
		ctx  context.Context
		dest net.Destination
		wait bool
	}{
		{context.Background(), net.TCPDestination(net.LocalHostIP, 25), false},
		{context.Background(), net.TCPDestination(net.LocalHostIP, 3306), false},
		{context.Background(), net.TCPDestination(net.LocalHostIP, 443), true},
		{context.Background(), net.UDPDestination(net.LocalHostIP, 25), true},
		// Sniffing already waited for this client and it sent nothing.
		{silent, net.TCPDestination(net.LocalHostIP, 2525), false},
	} {
		reader, _ := pipe.New(pipe.WithoutSizeLimit()) // a client that has not written yet
		answers, _ := pipe.New(pipe.WithoutSizeLimit())
		worker := NewClientWorker(context.Background(), transport.Link{Reader: answers, Writer: buf.Discard}, ClientStrategy{})
		defer worker.Close()
		ctx := session.ContextWithOutbounds(c.ctx, []*session.Outbound{{Target: c.dest}})
		s := NewSession(ctx, &transport.Link{Reader: reader, Writer: buf.Discard})
		if !worker.TryAdmit(ctx, s) {
			t.Fatal("not admitted")
		}
		start := time.Now()
		if err := writeFirstPayload(ctx, s); err != nil {
			t.Fatal(err)
		}
		if waited := time.Since(start) >= 90*time.Millisecond; waited != c.wait {
			t.Errorf("%v: waited %v, want a wait: %v", c.dest, time.Since(start), c.wait)
		}
	}
}
