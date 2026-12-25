package http

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	stdnet "net"
	stdhttp "net/http"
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

const (
	uploadSize = 4 << 20
	pipeSize   = 64 << 10
)

// refuser is an outbound that takes nothing of an upload: once a write waits for room in the pipe it answers
// with reply and ends as the blackhole does, the upload first.
type refuser struct {
	routing.Dispatcher
	reply []byte
	fails bool          // it ends with an error, as when the server resets the connection after its reply
	sent  chan struct{} // nil, or it ends only after this
}

func (d refuser) Dispatch(context.Context, net.Destination) (*transport.Link, error) {
	uplink, upload := pipe.New(pipe.WithSizeLimit(pipeSize))
	downlink, reply := pipe.New(pipe.WithoutSizeLimit())
	blocked := make(chan struct{})
	go func() {
		<-blocked
		if d.sent != nil {
			<-d.sent
		}
		common.Must(reply.WriteMultiBuffer(buf.MergeBytes(nil, d.reply)))
		uplink.Interrupt()
		if d.fails {
			reply.Fail()
		} else {
			reply.Close()
		}
	}()
	return &transport.Link{Reader: downlink, Writer: &offered{Writer: upload, full: blocked}}, nil
}

// offered closes full when a write comes that the pipe has no room for.
type offered struct {
	*pipe.Writer
	size int32
	full chan struct{}
}

func (w *offered) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if w.size > pipeSize && w.full != nil {
		close(w.full)
		w.full = nil
	}
	w.size += mb.Len()
	return w.Writer.WriteMultiBuffer(mb)
}

// serve has the HTTP inbound serve a connection of an app, and closes served once the inbound's worker
// has closed its socket.
func serve(t *testing.T, dispatcher routing.Dispatcher, served chan struct{}) *stdnet.TCPConn {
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
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{config: &ServerConfig{}, policyManager: policy.DefaultManager{}}
	go func() {
		defer close(served)
		server.Process(session.ContextWithInbound(context.Background(), &session.Inbound{}), net.Network_TCP, conn, dispatcher)
		conn.Close() // as the inbound's worker does
	}()
	return client.(*stdnet.TCPConn)
}

// proxied serves a connection of an app with the HTTP inbound; served is closed once its handler has ended.
func proxied(t *testing.T, dispatcher routing.Dispatcher) (client stdnet.Conn, served chan struct{}) {
	t.Helper()
	served = make(chan struct{})
	client = serve(t, dispatcher, served)
	t.Cleanup(func() {
		client.Close()
		<-served
	})
	client.SetDeadline(time.Now().Add(10 * time.Second))
	return client, served
}

func startUpload(t *testing.T, client io.Writer, sent int) {
	t.Helper()
	head := fmt.Sprintf("POST http://192.0.2.1/ HTTP/1.1\r\nHost: 192.0.2.1\r\nProxy-Connection: keep-alive\r\nContent-Length: %d\r\n\r\n", uploadSize)
	if _, err := client.Write(append([]byte(head), make([]byte, sent)...)); err != nil {
		t.Fatal("the upload was cut: ", err)
	}
}

func refusal(size int) []byte {
	return append(fmt.Appendf(nil, "HTTP/1.1 413 Too Large\r\nContent-Length: %d\r\n\r\n", size), bytes.Repeat([]byte("r"), size)...)
}

func readRefusal(t *testing.T, reader *bufio.Reader, size int) {
	t.Helper()
	response, err := stdhttp.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal("no reply: ", err)
	}
	body, err := io.ReadAll(response.Body)
	if response.StatusCode != 413 || err != nil || len(body) != size {
		t.Fatalf("read %d with %d bytes, %v; the outbound answered 413 with %d", response.StatusCode, len(body), err, size)
	}
}

// Elarni: an outbound that ends in the middle of an upload has often answered it: a blocked host, a server that
// refuses the size. An app that sends its whole request first gets all of that reply, and its next request on
// the same connection is served.
func TestTheReplyOfAnOutboundThatEndedDuringAnUploadArrivesWhole(t *testing.T) {
	const size = 8 << 20 // more than the sockets hold, so that it is under way when the upload ends
	for _, fails := range []bool{false, true} {
		client, _ := proxied(t, refuser{reply: refusal(size), fails: fails})
		reader := bufio.NewReader(client)
		for range 2 {
			startUpload(t, client, uploadSize)
			readRefusal(t, reader, size)
		}
	}
}

// An app that has its reply and holds back the rest of its body does not keep the handler.
func TestABodyHeldBackAfterTheOutboundEndedDoesNotKeepTheHandler(t *testing.T) {
	defer func(d time.Duration) { bodyRest = d }(bodyRest)
	bodyRest = 50 * time.Millisecond
	sent := make(chan struct{})
	client, served := proxied(t, refuser{reply: refusal(5), sent: sent})
	startUpload(t, client, 2*pipeSize) // more than the outbound takes; the sockets hold the rest
	close(sent)
	readRefusal(t, bufio.NewReader(client), 5)
	waitServed(t, served)
}

// An outbound that ended without a reply: the inbound's own says that the connection closes, and it does.
func TestAnUploadWithoutAReplyEndsTheConnection(t *testing.T) {
	client, served := proxied(t, refuser{})
	startUpload(t, client, uploadSize)
	response, err := stdhttp.ReadResponse(bufio.NewReader(client), nil)
	if err != nil || response.StatusCode != stdhttp.StatusServiceUnavailable || !response.Close {
		t.Fatalf("read %v, %v; want a 503 that closes the connection", response, err)
	}
	waitServed(t, served)
}

func waitServed(t *testing.T, served chan struct{}) {
	t.Helper()
	select {
	case <-served:
	case <-time.After(5 * time.Second):
		t.Fatal("the handler still waits for its client")
	}
}
