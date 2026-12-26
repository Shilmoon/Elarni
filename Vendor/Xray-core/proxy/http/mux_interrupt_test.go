package http

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	stdnet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy/vless/multiplex"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// The tests below carry the CONNECT tunnel through a real mux client worker, as an outbound with mux on
// does; the test plays the mux server at the other end of the carrier.

// throughMux dispatches each tunnel to a mux client worker. Its gate holds the interruption of the
// tunnel's reply until the inbound's worker has closed the socket (or a moment has passed): a session
// that woke its dispatch waiter before it interrupted the reply would let the worker close the socket
// with a FIN first.
type throughMux struct {
	routing.Dispatcher
	worker *multiplex.ClientWorker
	served chan struct{}
}

func (d throughMux) DispatchLink(ctx context.Context, dest net.Destination, link *transport.Link) error {
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: dest}})
	link.Writer = &gatedReply{Writer: link.Writer, served: d.served}
	err := multiplex.Dispatch(ctx, link, func(ctx context.Context, s *multiplex.Session) error {
		if !d.worker.TryAdmit(ctx, s) {
			return errors.New("not dispatched")
		}
		return nil
	})
	if err != nil { // as the outbound's handler does (app/proxyman/outbound/handler.go)
		pipe.FailReply(ctx, link.Writer)
	} else {
		common.Close(link.Writer)
	}
	common.Interrupt(link.Reader)
	return nil
}

type gatedReply struct {
	buf.Writer
	served chan struct{}
}

func (w *gatedReply) Close() error { return common.Close(w.Writer) }

func (w *gatedReply) Interrupt() {
	select {
	case <-w.served:
	case <-time.After(100 * time.Millisecond):
	}
	common.Interrupt(w.Writer)
}

// muxServer is the server end of a mux carrier: the session the client opened and the carrier's downlink.
type muxServer struct {
	id   uint16
	down *pipe.Writer
}

// send writes data to the session as the mux server does.
func (s muxServer) send(t *testing.T, data []byte) {
	t.Helper()
	for left := buf.MergeBytes(nil, data); !left.IsEmpty(); {
		var chunk buf.MultiBuffer
		left, chunk = buf.SplitSize(left, 8*1024)
		frame := buf.New()
		common.Must(multiplex.FrameMetadata{SessionID: s.id, SessionStatus: multiplex.SessionStatusKeep, Option: multiplex.OptionData}.WriteTo(frame))
		common.Must2(serial.WriteUint16(frame, uint16(chunk.Len())))
		if err := s.down.WriteMultiBuffer(append(buf.MultiBuffer{frame}, chunk...)); err != nil {
			t.Fatal(err)
		}
	}
}

// end sends the frame that ends the session; failed is the mux server's error option (its copy of the
// reply failed).
func (s muxServer) end(t *testing.T, failed bool) {
	t.Helper()
	meta := multiplex.FrameMetadata{SessionID: s.id, SessionStatus: multiplex.SessionStatusEnd}
	if failed {
		meta.Option.Set(multiplex.OptionError)
	}
	frame := buf.New()
	if err := meta.WriteTo(frame); err != nil {
		t.Fatal(err)
	}
	if err := s.down.WriteMultiBuffer(buf.MultiBuffer{frame}); err != nil {
		t.Fatal(err)
	}
}

// connectThroughMux opens a CONNECT tunnel carried by a mux client worker and returns the app's end of it
// and the server end of the mux session, once the app has read the first part of the reply.
func connectThroughMux(t *testing.T) (*stdnet.TCPConn, muxServer) {
	t.Helper()
	upReader, upWriter := pipe.New(pipe.WithoutSizeLimit())
	downReader, downWriter := pipe.New(pipe.WithoutSizeLimit())
	t.Cleanup(func() { downWriter.Close(); upReader.Interrupt() })
	worker := multiplex.NewClientWorker(context.Background(), transport.Link{Reader: downReader, Writer: upWriter}, multiplex.ClientStrategy{MaxConcurrency: 8, MaxConnection: 16})
	served := make(chan struct{})
	client := connectServed(t, throughMux{worker: worker, served: served}, served)

	uplink := &buf.BufferedReader{Reader: upReader}
	var meta multiplex.FrameMetadata
	if err := meta.Unmarshal(uplink, false); err != nil {
		t.Fatal(err)
	}
	if meta.SessionStatus != multiplex.SessionStatusNew {
		t.Fatalf("the carrier's first frame has status %d; want a new session", meta.SessionStatus)
	}
	server := muxServer{id: meta.SessionID, down: downWriter}
	server.send(t, []byte("part"))
	part := make([]byte, 4)
	if _, err := io.ReadFull(client, part); err != nil || string(part) != "part" {
		t.Fatalf("read %q, %v; want the part the server sent", part, err)
	}
	return client, server
}

// readToEnd reads what is left of the tunnel and how it ended.
func readToEnd(t *testing.T, client *stdnet.TCPConn) ([]byte, error) {
	t.Helper()
	rest, err := io.ReadAll(client)
	if ne, ok := err.(stdnet.Error); ok && ne.Timeout() {
		t.Fatal("the connection did not end")
	}
	return rest, err
}

// A mux server whose copy of the reply failed ends the session with its error option: the app behind the
// system proxy gets a reset, not the FIN that would pass the cut tunnel for a finished one.
func TestConnectThroughMuxErrorEndResetsTheClient(t *testing.T) {
	client, server := connectThroughMux(t)
	server.end(t, true)
	rest, err := readToEnd(t, client)
	if len(rest) != 0 {
		t.Fatalf("read %q after the cut", rest)
	}
	if !isReset(err) {
		t.Fatalf("the tunnel the server ended with an error ended with %v; want a reset", err)
	}
}

// A session the mux server ends without an error delivers the whole reply and then the FIN.
func TestConnectThroughMuxEndKeepsTheWholeReply(t *testing.T) {
	client, server := connectThroughMux(t)
	tail := make([]byte, 64<<10)
	rand.Read(tail)
	server.send(t, tail)
	server.end(t, false)
	rest, err := readToEnd(t, client)
	if err != nil {
		t.Fatalf("the finished reply ended with %v after %d bytes; want its FIN", err, len(rest))
	}
	if !bytes.Equal(rest, tail) {
		t.Fatalf("read %d bytes after the part; want the whole %d-byte tail", len(rest), len(tail))
	}
}

// A mux connection that breaks under the session cuts the tunnel: the app gets a reset.
func TestConnectThroughMuxCarrierBreakResetsTheClient(t *testing.T) {
	client, server := connectThroughMux(t)
	server.down.Interrupt()
	rest, err := readToEnd(t, client)
	if len(rest) != 0 {
		t.Fatalf("read %q after the cut", rest)
	}
	if !isReset(err) {
		t.Fatalf("the tunnel whose mux connection broke ended with %v; want a reset", err)
	}
}
