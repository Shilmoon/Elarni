package proxyprotocol

import (
	"bufio"
	"context"
	"io"
	gonet "net"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet/finalmask"
)

// Elarni: the PROXY header names the client an inbound took the connection from. Without an inbound it is an
// error, not a header with this machine's own address.
func TestTheHeaderNamesTheInboundsClient(t *testing.T) {
	listener, err := gonet.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	mask := finalmask.NewFinalMask([]finalmask.TCPMask{&Config{Version: 1}}, nil,
		func(_ context.Context, dest net.Destination) (net.Conn, error) {
			return gonet.Dial("tcp4", dest.NetAddr())
		}, nil, nil, nil)
	for name, inbound := range map[string]*session.Inbound{
		"no inbound": nil, "an inbound without a source": {Tag: "in"},
		"a client": {Source: net.TCPDestination(net.ParseAddress("192.0.2.7"), 1234)},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			if inbound != nil {
				ctx = session.ContextWithInbound(ctx, inbound)
			}
			client, dialErr := mask.DialTCP(ctx, net.DestinationFromAddr(listener.Addr()))
			if dialErr == nil {
				defer client.Close()
			}
			server, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
			line, err := bufio.NewReader(server).ReadString('\n')
			if inbound != nil && inbound.Source.IsValid() {
				if dialErr != nil || err != nil || !strings.HasPrefix(line, "PROXY TCP4 192.0.2.7 127.0.0.1 1234 ") {
					t.Fatalf("dial: %v; header %q, %v", dialErr, line, err)
				}
				return
			}
			if dialErr == nil {
				t.Fatal("expected ProxyProtocol with nil inbound to return error")
			}
			if !strings.Contains(dialErr.Error(), "PROXY protocol") {
				t.Fatalf("unexpected error: %v", dialErr)
			}
			if line != "" || err != io.EOF {
				t.Fatalf("the server got %q, then %v; want a closed connection", line, err)
			}
		})
	}
}
