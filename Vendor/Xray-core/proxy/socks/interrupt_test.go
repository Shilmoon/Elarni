package socks

import (
	"context"
	goerrors "errors"
	"io"
	stdnet "net"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
)

// cutMidReply sends part of a reply and, once the client has it, ends the outbound the way end says.
type cutMidReply struct {
	routing.Dispatcher
	read chan struct{}
	end  func(link *transport.Link)
}

func (d cutMidReply) DispatchLink(_ context.Context, _ net.Destination, link *transport.Link) error {
	if err := link.Writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("part"))}); err != nil {
		return err
	}
	select {
	case <-d.read:
	case <-time.After(2 * time.Second):
		return io.ErrNoProgress
	}
	d.end(link)
	return nil
}

// readAfterCut connects through the SOCKS server, as the packet bridge of macOS and the iPhone does,
// reads the part the outbound sent, lets it end, and returns how the connection ended.
func readAfterCut(t *testing.T, end func(link *transport.Link)) error {
	t.Helper()
	listener, err := stdnet.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := stdnet.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	read := make(chan struct{})
	server := &Server{config: &ServerConfig{AuthType: AuthType_NO_AUTH}, policyManager: policy.DefaultManager{}}
	port := listener.Addr().(*stdnet.TCPAddr).Port
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Gateway: net.TCPDestination(net.LocalHostIP, net.Port(port))})
	go func() {
		server.Process(ctx, net.Network_TCP, conn, cutMidReply{read: read, end: end})
		conn.Close() // as the inbound's worker does
	}()
	client.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := client.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(client, reply); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write([]byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 80}); err != nil {
		t.Fatal(err)
	}
	reply = make([]byte, 10+4)
	if _, err := io.ReadFull(client, reply); err != nil || string(reply[10:]) != "part" {
		t.Fatalf("read %q, %v; want the reply and the part that was sent", reply, err)
	}
	close(read)
	rest, err := io.ReadAll(client)
	if len(rest) != 0 {
		t.Fatalf("read %q after the cut", rest)
	}
	if ne, ok := err.(stdnet.Error); ok && ne.Timeout() {
		t.Fatal("the connection did not end")
	}
	return err
}

// isReset: ECONNRESET, or WSAECONNRESET (10054) on Windows.
func isReset(err error) bool {
	return goerrors.Is(err, syscall.ECONNRESET) || goerrors.Is(err, syscall.Errno(10054))
}

// An outbound that fails in the middle of the reply (its socket left on a gone network, its mux carrier
// ended) interrupts the link: the SOCKS client, the packet bridge, gets a reset to pass on to the app,
// not the FIN of a finished reply.
func TestOutboundInterruptResetsTheClient(t *testing.T) {
	err := readAfterCut(t, func(link *transport.Link) { common.Interrupt(link.Writer) })
	if !isReset(err) {
		t.Fatalf("the interrupted connection ended with %v; want a reset", err)
	}
}

// A reply that ended keeps its FIN, also when the outbound fails afterwards.
func TestFinishedReplyKeepsItsEnd(t *testing.T) {
	err := readAfterCut(t, func(link *transport.Link) {
		common.Close(link.Writer)
		common.Interrupt(link.Writer)
	})
	if err != nil {
		t.Fatalf("the finished reply ended with %v; want its FIN", err)
	}
}
