package tuic

import (
	"bytes"
	"context"
	"io"
	"net"
	"runtime/debug"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/internal/outboundtest"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/internal/refusaltest"
	"github.com/xtls/xray-core/transport/internet"
	xTLS "github.com/xtls/xray-core/transport/internet/tls"
)

// answers replies to every TCP flow and ends it.
type answers struct{ echo }

func (answers) NewConnectionEx(_ context.Context, conn net.Conn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	conn.Write([]byte("reply"))
	conn.Close()
}

// A reply that ended stays to be read when the app's side stays open past the time that is left for it
// (policy's UplinkOnly). A connection that is cut meanwhile keeps nothing.
func TestAnEndedReplyIsReadAfterTheIdleTimeout(t *testing.T) {
	c := tuicClient(t, newRelay(t, startService(t, answers{})))
	for _, cut := range []bool{false, true} {
		connection, end := context.WithCancel(session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: xnet.TCPDestination(xnet.LocalHostIP, 80)}}))
		defer end()
		uplink, upload := pipe.New()
		reply, output := pipe.New()
		ended := make(chan error, 1)
		go func() { ended <- c.Process(connection, &buf.Link{Reader: uplink, Writer: output}) }()
		if err := upload.WriteMultiBuffer(buf.MergeBytes(nil, []byte("request"))); err != nil {
			t.Fatal(err)
		}
		select {
		case <-output.Done(): // the reply has ended
		case <-time.After(5 * time.Second):
			t.Fatal("the reply did not end")
		}
		if cut {
			end()
		}
		select {
		case <-ended:
		case <-time.After(5 * time.Second):
			t.Fatal("the connection did not end")
		}
		<-upload.Done()
		time.Sleep(20 * time.Millisecond) // the reply's writer is ended right after the upload's reader
		got, err := reply.ReadMultiBufferTimeout(5 * time.Second)
		if cut {
			if got != nil || err != io.ErrClosedPipe {
				t.Errorf("read %q, %v after the cut", got, err)
			}
			continue
		}
		if got.String() != "reply" || err != nil {
			t.Errorf("read %q, %v", got, err)
		}
		if _, err := reply.ReadMultiBufferTimeout(5 * time.Second); err != io.EOF {
			t.Errorf("then read %v; want %v", err, io.EOF)
		}
	}
}

// lateUpload is the app's side of a connection. An interruption that does not come from the dispatch itself but
// from a goroutine beside it is held up until the dispatch has returned, or for a moment when that waits for it.
type lateUpload struct {
	*pipe.Reader
	returned chan struct{}
}

func (r *lateUpload) Interrupt() {
	if !bytes.Contains(debug.Stack(), []byte("DispatchLink")) {
		select {
		case <-r.returned:
		case <-time.After(200 * time.Millisecond):
		}
	}
	r.Reader.Interrupt()
}

// The dispatcher ends the context of a connection that is over. What the outbound does at the connection's
// idle timeout must not take that for a cut and discard the reply, however late it comes.
func TestTheDispatchersCleanupKeepsAnEndedReply(t *testing.T) {
	at := startService(t, answers{}).(*net.UDPAddr)
	var instance *runtime.Instance
	handler := outboundtest.New(t, outboundtest.Outbound{
		Settings: &proxyman.SenderConfig{StreamSettings: &internet.StreamConfig{
			SecurityType:     serial.GetMessageType(&xTLS.Config{}),
			SecuritySettings: []*serial.TypedMessage{serial.ToTypedMessage(&xTLS.Config{ServerName: "localhost", AllowInsecure: true})},
		}},
		Instance: func(i *runtime.Instance) {
			instance = i
			i.Policy = refusaltest.UplinkOnly(0) // The connection is idle as soon as the reply has ended.
		},
	}, func(ctx context.Context) (proxy.Outbound, error) {
		return NewClient(ctx, &ClientConfig{Address: xnet.NewIPOrDomain(xnet.IPAddress(at.IP)), Port: uint32(at.Port), Uuid: userID[:], Password: "p", Heartbeat: int64(10 * time.Second)})
	})
	outbounds, err := outbound.New(instance.Ctx, &proxyman.OutboundConfig{})
	common.Must(err)
	common.Must(outbounds.AddHandler(instance.Ctx, handler))
	common.Must(outbounds.Start())
	defer outbounds.Close()
	d := new(dispatcher.DefaultDispatcher)
	d.Init(outbounds, nil, instance.Policy, instance.Stats, nil)
	common.Must(d.Start())
	defer d.Close()

	uplink, upload := pipe.New()
	reply, output := pipe.New()
	common.Must(upload.WriteMultiBuffer(buf.MergeBytes(nil, []byte("request"))))
	app := &lateUpload{Reader: uplink, returned: make(chan struct{})}
	if err := d.DispatchLink(context.Background(), xnet.TCPDestination(xnet.LocalHostIP, 80), &buf.Link{Reader: app, Writer: output}); err != nil {
		t.Fatal(err)
	}
	close(app.returned)
	time.Sleep(20 * time.Millisecond) // what was held up runs now
	if got, err := reply.ReadMultiBufferTimeout(5 * time.Second); got.String() != "reply" || err != nil {
		t.Errorf("read %q, %v", got, err)
	}
	if _, err := reply.ReadMultiBufferTimeout(5 * time.Second); err != io.EOF {
		t.Errorf("then read %v; want %v", err, io.EOF)
	}
}

// A whole reply ends as one, also when no time is left for the app's side after it. One that still drains is
// given up after that time.
func TestAWholeReplyIsClosedBeforeItsConnection(t *testing.T) {
	c := tuicClient(t, newRelay(t, startService(t, answers{})))
	for _, drains := range []bool{false, true} {
		c.policy = refusaltest.UplinkOnly(0)
		want := io.EOF
		if drains {
			c.policy, want = refusaltest.UplinkOnly(1), io.ErrClosedPipe
		}
		uplink, upload := pipe.New()
		reply, output := pipe.New()
		common.Must(upload.WriteMultiBuffer(buf.MergeBytes(nil, []byte("request"))))
		ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: xnet.TCPDestination(xnet.LocalHostIP, 80)}})
		ended := make(chan error, 1)
		go func() {
			ended <- c.Process(ctx, &buf.Link{Reader: uplink, Writer: &refusaltest.LateClose{Writer: output, Drains: drains, Failed: make(chan struct{})}})
		}()
		select {
		case <-ended:
		case <-time.After(5 * time.Second):
			t.Fatalf("drains %t: the connection did not end", drains)
		}
		if got, err := reply.ReadMultiBufferTimeout(5 * time.Second); got.String() != "reply" || err != nil {
			t.Fatalf("drains %t: read %q, %v", drains, got, err)
		}
		if _, err := reply.ReadMultiBufferTimeout(5 * time.Second); err != want {
			t.Errorf("drains %t: then read %v; want %v", drains, err, want)
		}
	}
}
