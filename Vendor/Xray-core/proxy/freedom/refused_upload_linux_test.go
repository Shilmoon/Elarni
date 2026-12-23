package freedom

import (
	"context"
	"io"
	gonet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport"
)

// uploading is an app that sends one part more once the server has closed.
type uploading struct {
	closed <-chan struct{}
	parts  int
}

func (u *uploading) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if u.parts++; u.parts > 1 {
		<-u.closed
		time.Sleep(time.Millisecond) // until the server's reset is here
	}
	return buf.MergeBytes(nil, make([]byte, 1000)), nil
}

// notSpliced fails the test when the core itself moves the reply.
type notSpliced struct{ t *testing.T }

func (w notSpliced) WriteMultiBuffer(mb buf.MultiBuffer) error {
	w.t.Errorf("%d bytes of the reply were not spliced", mb.Len())
	buf.ReleaseMulti(mb)
	return nil
}

// splicesLate takes the first part of the reply and lets the splice of the rest start only once the upload has failed.
type splicesLate struct {
	closed  <-chan struct{}
	inbound *session.Inbound
}

func (w splicesLate) WriteMultiBuffer(mb buf.MultiBuffer) error {
	buf.ReleaseMulti(mb)
	<-w.closed
	time.Sleep(50 * time.Millisecond) // the upload fails meanwhile and sets its limit
	w.inbound.CanSpliceCopy = 1
	return nil
}

// fullPair returns the two ends of a connection whose server has written more than the sockets take.
func fullPair(t *testing.T) (client, server *gonet.TCPConn, written int64) {
	t.Helper()
	listener, err := gonet.ListenTCP("tcp4", &gonet.TCPAddr{IP: gonet.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if client, err = gonet.DialTCP("tcp4", nil, listener.Addr().(*gonet.TCPAddr)); err != nil {
		t.Fatal(err)
	}
	if server, err = listener.AcceptTCP(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	common.Must(client.SetReadBuffer(4 << 10))
	common.Must(server.SetWriteBuffer(4 << 10))
	common.Must(server.SetWriteDeadline(time.Now().Add(100 * time.Millisecond)))
	for err == nil {
		var n int
		n, err = server.Write(make([]byte, 64<<10))
		written += int64(n)
	}
	common.Must(server.SetWriteDeadline(time.Time{}))
	return client, server, written
}

// The kernel moves the reply from the server's socket to the app's (splice). An upload that the server refuses
// leaves it the time to finish, and an app that takes nothing does not keep the connection, whether the splice
// starts before or after the upload fails.
func TestTheRestOfASplicedReplyFollowsARefusedUpload(t *testing.T) {
	const size = 48 << 10 // no more than the socket to the server holds; the app's take nothing of it
	for _, test := range []struct{ reads, late bool }{{reads: true}, {}, {late: true}} {
		func() {
			defer func(d time.Duration) { proxy.RefusedUploadReplyIdle = d }(proxy.RefusedUploadReplyIdle)
			proxy.RefusedUploadReplyIdle = 300 * time.Millisecond
			if test.reads {
				proxy.RefusedUploadReplyIdle = time.Minute
			}
			listener, err := gonet.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			closed := make(chan struct{})
			go func() {
				defer close(closed)
				conn, err := listener.Accept()
				if err != nil {
					t.Error(err)
					return
				}
				io.ReadFull(conn, make([]byte, 1)) // the rest is unread when it closes, which resets the connection
				conn.Write(make([]byte, size))
				conn.Close()
			}()

			app, worker, before := fullPair(t)
			h := new(Handler)
			common.Must(h.Init(&Config{}, closesWithApp{}))
			inbound := &session.Inbound{Conn: worker, CanSpliceCopy: 1}
			var writer buf.Writer = notSpliced{t}
			if test.late {
				inbound.CanSpliceCopy = 2 // not yet
				writer = splicesLate{closed, inbound}
			}
			ctx := session.ContextWithInbound(context.Background(), inbound)
			ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: net.DestinationFromAddr(listener.Addr())}})
			ended := make(chan struct{})
			go func() {
				defer close(ended)
				h.Process(ctx, &transport.Link{Reader: &uploading{closed: closed}, Writer: writer}, &ipv4OnlyDialer{})
				worker.Close() // as the inbound does
			}()
			<-closed
			if !test.reads {
				select {
				case <-ended:
				case <-time.After(5 * time.Second):
					t.Errorf("an app that takes nothing keeps the connection (the splice starts late: %v)", test.late)
				}
				return
			}
			time.Sleep(50 * time.Millisecond) // the upload fails meanwhile
			app.SetReadDeadline(time.Now().Add(5 * time.Second))
			if got, err := io.Copy(io.Discard, app); got != before+size {
				t.Errorf("read %d bytes of the reply, then %v; want %d", got-before, err, size)
			}
			<-ended
		}()
	}
}
