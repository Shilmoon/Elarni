package freedom

import (
	"context"
	goerrors "errors"
	"io"
	gonet "net"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/pipe"
)

// refusingConn is a connection to a server that takes nothing of an upload, unless takes is set; what it answers
// comes through reply.
type refusingConn struct {
	takes  bool
	reply  chan []byte
	end    error // how the reply ends once reply is closed
	closed chan struct{}
	once   sync.Once
}

func (c *refusingConn) Write(b []byte) (int, error) {
	if c.takes {
		return len(b), nil
	}
	return 0, syscall.EPIPE
}

func (c *refusingConn) Read(b []byte) (int, error) {
	select {
	case part, more := <-c.reply:
		if !more {
			return 0, c.end
		}
		return copy(b, part), nil
	case <-c.closed:
		return 0, gonet.ErrClosed
	}
}

func (c *refusingConn) Close() error                   { c.once.Do(func() { close(c.closed) }); return nil }
func (*refusingConn) LocalAddr() net.Addr              { return &gonet.TCPAddr{IP: gonet.IPv4(192, 0, 2, 2)} }
func (*refusingConn) RemoteAddr() net.Addr             { return &gonet.TCPAddr{IP: gonet.IPv4(192, 0, 2, 1)} }
func (*refusingConn) SetDeadline(time.Time) error      { return nil }
func (*refusingConn) SetReadDeadline(time.Time) error  { return nil }
func (*refusingConn) SetWriteDeadline(time.Time) error { return nil }

func (c *refusingConn) Dial(context.Context, net.Destination) (stat.Connection, error) { return c, nil }
func (*refusingConn) DestIpAddress() net.IP                                            { return nil }
func (*refusingConn) SetOutboundGateway(context.Context, *session.Outbound)            {}

// closesWithApp is the policy of the configs that Elarni compiles, where a connection ends with the app's side of
// it. uplinkOnly is the time that is left after the server's side has ended.
type closesWithApp struct {
	policy.DefaultManager
	uplinkOnly time.Duration
}

func (c closesWithApp) ForLevel(level uint32) policy.Session {
	p := policy.DefaultManager{}.ForLevel(level)
	p.Timeouts.DownlinkOnly, p.Timeouts.UplinkOnly = 0, c.uplinkOnly
	return p
}

// lateClose is a reply's writer whose Close is held up until the outbound gives the reply up, or for a moment.
type lateClose struct {
	*pipe.Writer
	failed chan struct{}
}

func (w *lateClose) Fail() {
	w.Writer.Fail()
	close(w.failed)
}

func (w *lateClose) Close() error {
	select {
	case <-w.failed:
	case <-time.After(100 * time.Millisecond):
	}
	return w.Writer.Close()
}

type noLog struct{}

func (noLog) Handle(log.Message) {}

// inVirtualTime is synctest.Test without the log, whose writer would be a goroutine of the test and outlive it.
func inVirtualTime(t *testing.T, test func(t *testing.T)) {
	t.Helper()
	log.RegisterHandler(noLog{})
	defer log.RegisterHandler(log.NewLogger(log.CreateStdoutLogWriter()))
	synctest.Test(t, test)
}

type refusedUpload struct {
	server *refusingConn
	upload *pipe.Writer
	reply  *pipe.Reader
	cut    func() // what the dispatcher does with a connection on a rule change, a server change or Stop
	ended  chan error
}

// startRefused begins an upload to a server that refuses it, or takes it.
func startRefused(ctx context.Context, p closesWithApp, network net.Network, takes bool) *refusedUpload {
	return startRefusedTo(ctx, p, &Config{}, net.Destination{Network: network, Address: net.ParseAddress("192.0.2.1"), Port: 80}, takes)
}

func startRefusedTo(ctx context.Context, p closesWithApp, config *Config, target net.Destination, takes bool) *refusedUpload {
	h := new(Handler)
	common.Must(h.Init(config, p))
	uplink, upload := pipe.New(pipe.WithoutSizeLimit())
	downlink, output := pipe.New(pipe.WithoutSizeLimit())
	common.Must(upload.WriteMultiBuffer(buf.MergeBytes(nil, []byte("upload"))))
	ctx, cancel := context.WithCancel(session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: target}}))
	r := &refusedUpload{
		server: &refusingConn{takes: takes, reply: make(chan []byte), end: io.EOF, closed: make(chan struct{})},
		upload: upload, reply: downlink, ended: make(chan error, 1),
		cut: func() { cancel(); uplink.Interrupt(); output.Interrupt() },
	}
	go func() {
		writer := &lateClose{Writer: output, failed: make(chan struct{})}
		err := h.Process(ctx, &transport.Link{Reader: uplink, Writer: writer}, r.server)
		pipe.FailReply(ctx, writer) // as the outbound's handler does
		cancel()
		r.ended <- err
	}()
	return r
}

func (r *refusedUpload) read(t *testing.T) (size int, err error) {
	t.Helper()
	for {
		mb, err := r.reply.ReadMultiBuffer()
		size += int(mb.Len())
		buf.ReleaseMulti(mb)
		if err != nil {
			return size, err
		}
	}
}

// A server that refuses an upload answers it and closes. The upload fails then, and the answer is still read to
// its end, for as long as it comes: here 5 MB at 1 MB/s.
func TestTheReplyToARefusedUploadArrivesWhole(t *testing.T) {
	for _, c := range []struct {
		end        error
		uplinkOnly time.Duration
	}{{io.EOF, time.Second}, {io.EOF, 0}, {syscall.ECONNRESET, time.Second}} {
		end := c.end
		inVirtualTime(t, func(t *testing.T) {
			r := startRefused(t.Context(), closesWithApp{uplinkOnly: c.uplinkOnly}, net.Network_TCP, false)
			r.server.end = end
			go func() {
				for range 5000 {
					time.Sleep(time.Millisecond)
					select {
					case r.server.reply <- make([]byte, 1000):
					case <-r.server.closed:
						return
					}
				}
				close(r.server.reply)
			}()
			size, err := r.read(t)
			if want := map[error]error{io.EOF: io.EOF, syscall.ECONNRESET: io.ErrClosedPipe}[end]; size != 5000*1000 || err != want {
				t.Errorf("read %d bytes, then %v; want 5000000, then %v", size, err, want)
			}
			whole := time.Now()
			if err := <-r.ended; !goerrors.Is(err, syscall.EPIPE) || time.Since(whole) != 0 {
				t.Errorf("the outbound ended with %v, %v after the reply", err, time.Since(whole))
			}
		})
	}
}

// A server that says nothing more keeps the connection for proxy.RefusedUploadReplyIdle, and what came before is not
// passed off as a whole reply.
func TestASilentServerEndsARefusedUpload(t *testing.T) {
	inVirtualTime(t, func(t *testing.T) {
		r := startRefused(t.Context(), closesWithApp{}, net.Network_TCP, false)
		r.server.reply <- []byte("part")
		began := time.Now()
		if size, err := r.read(t); size != 4 || err != io.ErrClosedPipe {
			t.Errorf("read %d bytes, then %v; want 4, then %v", size, err, io.ErrClosedPipe)
		}
		if err := <-r.ended; !goerrors.Is(err, syscall.EPIPE) {
			t.Errorf("the outbound ended with %v", err)
		}
		if took := time.Since(began); took != proxy.RefusedUploadReplyIdle {
			t.Errorf("the connection stayed for %v; want %v", took, proxy.RefusedUploadReplyIdle)
		}
	})
}

// A connection that carries the flows of many apps does not wait, also when it goes to another address than its own.
func TestARedirectedMuxConnectionDoesNotWaitForTheReply(t *testing.T) {
	inVirtualTime(t, func(t *testing.T) {
		config := &Config{DestinationOverride: &DestinationOverride{Server: &protocol.ServerEndpoint{
			Address: net.NewIPOrDomain(net.ParseAddress("192.0.2.1")), Port: 80,
		}}}
		began := time.Now()
		r := startRefusedTo(t.Context(), closesWithApp{}, config, net.TCPDestination(net.DomainAddress("v1.mux.cool"), 9527), false)
		<-r.ended
		if took := time.Since(began); took != 0 {
			t.Errorf("the connection stayed for %v", took)
		}
	})
}

// A cut does not wait, and nothing that comes after it reaches the app. The flow of a mux session runs on a
// context that only a timeout ends; it is cut all the same.
func TestACutEndsTheWaitForTheReply(t *testing.T) {
	for _, timeoutOnly := range []bool{false, true} {
		inVirtualTime(t, func(t *testing.T) {
			r := startRefused(session.ContextWithTimeoutOnly(t.Context(), timeoutOnly), closesWithApp{}, net.Network_TCP, false)
			r.server.reply <- []byte("part")
			synctest.Wait()
			began := time.Now()
			r.cut()
			<-r.ended
			if took := time.Since(began); took != 0 {
				t.Errorf("timeout only %t: the connection stayed for %v after the cut", timeoutOnly, took)
			}
			select {
			case <-r.server.closed:
			default:
				t.Errorf("timeout only %t: the connection to the server is still open", timeoutOnly)
			}
			if size, err := r.read(t); size != 0 || err != io.ErrClosedPipe {
				t.Errorf("timeout only %t: read %d bytes, %v after the cut", timeoutOnly, size, err)
			}
		})
	}
}

// Only a server that takes no more of the upload is waited for: not an app that went away, and no UDP flow.
func TestOnlyARefusedUploadWaitsForTheReply(t *testing.T) {
	for _, network := range []net.Network{net.Network_TCP, net.Network_UDP} {
		inVirtualTime(t, func(t *testing.T) {
			r := startRefused(t.Context(), closesWithApp{}, network, network == net.Network_TCP)
			synctest.Wait()
			began := time.Now()
			r.upload.Interrupt()
			<-r.ended
			if took := time.Since(began); took != 0 {
				t.Errorf("%v: the connection stayed for %v", network, took)
			}
		})
	}
}
