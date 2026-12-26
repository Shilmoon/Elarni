package outbound

import (
	"context"
	"crypto/x509"
	goerrors "errors"
	"io"
	gonet "net"
	"strings"
	"sync"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/xdns"
)

// processMasked sends a request, whose app has closed its side, through an outbound to server with the UDP masks of
// its stream. conn is its connection; nil: one whose server has gone.
func processMasked(t *testing.T, server string, masks []internet.UDPMask, conn func() net.Conn) error {
	t.Helper()
	h := newOutbound(t, net.TCPDestination(net.DomainAddress(server), 443), &vless.Account{}, func(context.Context, net.Destination) (net.Conn, error) {
		if conn != nil {
			return conn(), nil
		}
		conn, server := gonet.Pipe()
		_ = server.Close()
		return conn, nil
	})
	h.StreamSettings.FinalMask = internet.NewFinalMask(nil, masks, nil)
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: net.TCPDestination(net.DomainAddress("app.invalid"), 80)}})
	reader, writer := pipe.New()
	writer.Close()
	return h.Proxy.Process(ctx, &buf.Link{Reader: reader, Writer: writer})
}

type failingConn struct {
	gonet.Conn
	readErr, writeErr error
}

func (c *failingConn) Read(p []byte) (int, error) {
	if c.readErr != nil {
		return 0, c.readErr
	}
	return c.Conn.Read(p)
}
func (c *failingConn) Write(p []byte) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	return c.Conn.Write(p)
}

// Elarni: the server of an XDNS stream is logical, a name only its resolvers carry questions to. The log of a
// request leaves it out, while that of an ordinary stream still names its server.
func TestTunnelingLogLeavesOutALogicalServer(t *testing.T) {
	var mu sync.Mutex
	var lines []string
	log.SetTap(func(m log.Message) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, m.String())
	}, func() log.Severity { return log.Severity_Debug })
	t.Cleanup(func() { log.SetTap(nil, nil) })
	for server, masks := range map[string][]internet.UDPMask{
		"logical-server.invalid":  {(&xdns.Config{}).Owned()},
		"ordinary-server.invalid": nil,
	} {
		if err := processMasked(t, server, masks, nil); err == nil {
			t.Fatalf("a request to %s went through a server that has gone", server)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	text := strings.Join(lines, "\n")
	if strings.Contains(text, "logical-server.invalid") || !strings.Contains(text, "via ordinary-server.invalid:443") || strings.Count(text, "tunneling request to tcp:app.invalid:80") != 2 {
		t.Fatalf("the logs name the logical server, or leave out the request or the ordinary server:\n%s", text)
	}
}

// Elarni: a lazy TLS failure on a logical-destination stream hides requested and certificate names from
// error text while keeping Unwrap, errors.Cause and cancellation; ordinary VLESS keeps its full error text.
func TestLogicalServerHidesFailureNamesAndKeepsUnwrap(t *testing.T) {
	hostErr := x509.HostnameError{Host: "requested-sni.invalid", Certificate: &x509.Certificate{DNSNames: []string{"cert-host.invalid"}}}
	run := func(masks []internet.UDPMask, readErr, writeErr error) error {
		return processMasked(t, "logical-server.invalid", masks, func() net.Conn {
			c, s := gonet.Pipe()
			t.Cleanup(func() { _ = s.Close() })
			return &failingConn{Conn: c, readErr: readErr, writeErr: writeErr}
		})
	}
	logicalMasks := []internet.UDPMask{(&xdns.Config{}).Owned()}
	for name, pair := range map[string][2]error{"first write": {nil, hostErr}, "first read": {hostErr, nil}} {
		err := run(logicalMasks, pair[0], pair[1])
		var got x509.HostnameError
		if err == nil || strings.Contains(err.Error(), "requested-sni.invalid") || strings.Contains(err.Error(), "cert-host.invalid") || !goerrors.As(err, &got) || errors.Cause(err) != hostErr {
			t.Fatalf("%s: err=%v cause=%v", name, err, errors.Cause(err))
		}
	}
	if err := run(nil, hostErr, hostErr); err == nil || !strings.Contains(err.Error(), "requested-sni.invalid") || !strings.Contains(err.Error(), "cert-host.invalid") {
		t.Fatalf("ordinary VLESS error lost TLS names: %v", err)
	}
	for _, sentinel := range []error{context.Canceled, io.EOF, io.ErrClosedPipe} {
		if err := run(logicalMasks, sentinel, sentinel); !goerrors.Is(err, sentinel) || !goerrors.Is(errors.Cause(err), sentinel) {
			t.Fatalf("sentinel %v lost: err=%v cause=%v", sentinel, err, errors.Cause(err))
		}
	}
}
