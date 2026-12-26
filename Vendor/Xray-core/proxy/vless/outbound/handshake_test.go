package outbound

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	gonet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy/vless"
)

// Elarni: a flow that ends lets go of a server that does not answer the handshake of VLESS Encryption.
func TestAFlowThatEndsEndsItsHandshake(t *testing.T) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	conn, server := gonet.Pipe()
	defer server.Close()
	h := newOutbound(t, net.TCPDestination(net.LocalHostIP, 443), &vless.Account{
		Encryption: base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()),
	}, func(context.Context, net.Destination) (net.Conn, error) { return conn, nil })
	ctx, cancel := context.WithCancel(session.ContextWithOutbounds(t.Context(), []*session.Outbound{{Target: net.TCPDestination(net.LocalHostIP, 80)}}))
	defer cancel()
	reader, writer := pipe.New()
	done := make(chan error, 1)
	go func() { done <- h.Proxy.Process(ctx, &buf.Link{Reader: reader, Writer: writer}) }()
	if _, err := server.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a handshake without an answer succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the handshake outlives its flow")
	}
}
