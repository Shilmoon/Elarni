package http

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	goerrors "errors"
	"io"
	stdnet "net"
	stdhttp "net/http"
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
	"github.com/xtls/xray-core/transport/pipe"
)

// The tests below follow proxy/socks/interrupt_test.go: an app behind the system proxy opens a CONNECT
// tunnel through the HTTP inbound, and a stand-in outbound ends the tunnel's reply.

const established = "HTTP/1.1 200 Connection established\r\n\r\n"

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

// connectThrough opens a CONNECT tunnel through the HTTP inbound, served by dispatcher, and returns the
// app's end of it once the inbound has answered the CONNECT.
func connectThrough(t *testing.T, dispatcher routing.Dispatcher) *stdnet.TCPConn {
	t.Helper()
	return connectServed(t, dispatcher, make(chan struct{}))
}

// connectServed is connectThrough that closes served once the inbound's worker has closed its socket.
func connectServed(t *testing.T, dispatcher routing.Dispatcher, served chan struct{}) *stdnet.TCPConn {
	t.Helper()
	listener, err := stdnet.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	client, err := stdnet.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{config: &ServerConfig{}, policyManager: policy.DefaultManager{}}
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{})
	go func() {
		server.Process(ctx, net.Network_TCP, conn, dispatcher)
		conn.Close() // as the inbound's worker does
		close(served)
	}()
	client.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := client.Write([]byte("CONNECT 127.0.0.1:80 HTTP/1.1\r\nHost: 127.0.0.1:80\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, len(established))
	if _, err := io.ReadFull(client, reply); err != nil || string(reply) != established {
		t.Fatalf("read %q, %v; want the CONNECT answer", reply, err)
	}
	return client.(*stdnet.TCPConn)
}

// readAfterCut reads the part the outbound sent through the tunnel, lets the outbound end, and returns
// how the connection ended.
func readAfterCut(t *testing.T, end func(link *transport.Link)) error {
	t.Helper()
	read := make(chan struct{})
	client := connectThrough(t, cutMidReply{read: read, end: end})
	part := make([]byte, 4)
	if _, err := io.ReadFull(client, part); err != nil || string(part) != "part" {
		t.Fatalf("read %q, %v; want the part that was sent", part, err)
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
// ended) interrupts the link: the app behind the system proxy gets a reset, not the FIN that would pass
// the cut tunnel for a finished one.
func TestConnectOutboundInterruptResetsTheClient(t *testing.T) {
	err := readAfterCut(t, func(link *transport.Link) { common.Interrupt(link.Writer) })
	if !isReset(err) {
		t.Fatalf("the interrupted tunnel ended with %v; want a reset", err)
	}
}

// A reply that ended keeps its FIN, also when the outbound fails afterwards.
func TestConnectFinishedReplyKeepsItsEnd(t *testing.T) {
	err := readAfterCut(t, func(link *transport.Link) {
		common.Close(link.Writer)
		common.Interrupt(link.Writer)
	})
	if err != nil {
		t.Fatalf("the finished reply ended with %v; want its FIN", err)
	}
}

// answerAfterRequest reads the app's whole request up to its half-close, waits until the test lets it
// answer, and sends a complete reply.
type answerAfterRequest struct {
	routing.Dispatcher
	reply  []byte
	gotEOF chan []byte
	answer chan struct{}
}

func (d answerAfterRequest) DispatchLink(_ context.Context, _ net.Destination, link *transport.Link) error {
	var got []byte
	for {
		mb, err := link.Reader.ReadMultiBuffer()
		for _, b := range mb {
			if b != nil {
				got = append(got, b.Bytes()...)
			}
		}
		buf.ReleaseMulti(mb)
		if err != nil {
			break
		}
	}
	d.gotEOF <- got
	select {
	case <-d.answer:
	case <-time.After(2 * time.Second):
		return io.ErrNoProgress
	}
	if err := link.Writer.WriteMultiBuffer(buf.MergeBytes(nil, d.reply)); err != nil {
		return err
	}
	common.Close(link.Writer)
	return nil
}

// An app that half-closes its side of the tunnel after its request, and gets the reply only later, reads
// the whole reply and then the FIN.
func TestConnectHalfClosedClientGetsTheLaterReply(t *testing.T) {
	reply := make([]byte, 256<<10)
	rand.Read(reply)
	d := answerAfterRequest{reply: reply, gotEOF: make(chan []byte, 1), answer: make(chan struct{})}
	client := connectThrough(t, d)
	if _, err := client.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	if err := client.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-d.gotEOF:
		if string(got) != "request" {
			t.Fatalf("the outbound read %q; want the request", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the outbound did not see the request end")
	}
	close(d.answer)
	got, err := io.ReadAll(client)
	if err != nil {
		t.Fatalf("the reply ended with %v after %d bytes; want its FIN", err, len(got))
	}
	if !bytes.Equal(got, reply) {
		t.Fatalf("read %d bytes; want the whole %d-byte reply", len(got), len(reply))
	}
}

// plainReply answers a plain HTTP request over a link of pipes, as the core's dispatcher does, and stays open.
type plainReply struct {
	routing.Dispatcher
	reply  string
	output chan *pipe.Writer
}

func (d plainReply) Dispatch(context.Context, net.Destination) (*transport.Link, error) {
	uplink, upload := pipe.New(pipe.WithoutSizeLimit())
	reply, output := pipe.New(pipe.WithoutSizeLimit())
	go buf.Copy(uplink, buf.Discard)
	common.Must(output.WriteMultiBuffer(buf.MergeBytes(nil, []byte(d.reply))))
	d.output <- output
	return &transport.Link{Reader: reply, Writer: upload}, nil
}

// The app keeps its connection to the proxy after a response. What the server sent past that response has no
// reader left, and the inbound lets go of it then, not when the app closes the connection.
func TestPlainHTTPLetsGoOfWhatFollowsTheResponse(t *testing.T) {
	near, far := stdnet.Pipe()
	defer near.Close()
	dispatcher := plainReply{reply: "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nreplyMORE", output: make(chan *pipe.Writer, 1)}
	server := &Server{config: &ServerConfig{}, policyManager: policy.DefaultManager{}}
	go server.Process(session.ContextWithInbound(context.Background(), &session.Inbound{}), net.Network_TCP, far, dispatcher)
	near.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := near.Write([]byte("GET http://127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\nProxy-Connection: keep-alive\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	response, err := stdhttp.ReadResponse(bufio.NewReader(near), nil)
	if err != nil {
		t.Fatal(err)
	}
	if body, err := io.ReadAll(response.Body); string(body) != "reply" || err != nil || response.Close {
		t.Fatalf("read %q, %v, close %t", body, err, response.Close)
	}
	select {
	case <-(<-dispatcher.output).Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the inbound still holds the reply's pipe")
	}
}

// partialReply answers with reply and, once the client has read it, ends as an outbound does: fails, or not.
type partialReply struct {
	routing.Dispatcher
	reply string
	read  chan struct{}
	fails bool
}

func (d partialReply) Dispatch(context.Context, net.Destination) (*transport.Link, error) {
	uplink, upload := pipe.New(pipe.WithoutSizeLimit())
	reply, output := pipe.New(pipe.WithoutSizeLimit())
	go buf.Copy(uplink, buf.Discard)
	common.Must(output.WriteMultiBuffer(buf.MergeBytes(nil, []byte(d.reply))))
	go func() {
		<-d.read
		if d.fails {
			output.Fail()
		} else {
			output.Close()
		}
	}()
	return &transport.Link{Reader: reply, Writer: upload}, nil
}

// A reply without a length ends with its connection. One that was cut short must not look whole: the client
// gets a reset. A reply that says itself where it ends needs none.
func TestAPlainReplyThatWasCutShortDoesNotLookWhole(t *testing.T) {
	for _, c := range []struct {
		name, header string
		fails, reset bool
	}{
		{"no length, cut", "", true, true},
		{"no length, whole", "", false, false},
		{"with a length, cut", "Content-Length: 9\r\n", true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := partialReply{reply: "HTTP/1.1 200 OK\r\n" + c.header + "\r\npart", read: make(chan struct{}), fails: c.fails}
			client, _ := proxied(t, d)
			if _, err := client.Write([]byte("GET http://192.0.2.1/ HTTP/1.1\r\nHost: 192.0.2.1\r\n\r\n")); err != nil {
				t.Fatal(err)
			}
			var got []byte
			for one := make([]byte, 1); !bytes.HasSuffix(got, []byte("\r\n\r\npart")); got = append(got, one[0]) {
				if _, err := client.Read(one); err != nil {
					t.Fatalf("%v after %q", err, got)
				}
			}
			close(d.read)
			if rest, err := io.ReadAll(client); len(rest) != 0 || isReset(err) != c.reset || !c.reset && err != nil {
				t.Errorf("then read %q, %v; want a reset: %t", rest, err, c.reset)
			}
		})
	}
}
