package tuic

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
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
	c.policy = policy.DefaultManager{}
	for _, cut := range []bool{false, true} {
		connection, end := context.WithCancel(session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: xnet.TCPDestination(xnet.LocalHostIP, 80)}}))
		defer end()
		uplink, upload := pipe.New()
		reply, output := pipe.New()
		ended := make(chan error, 1)
		go func() { ended <- c.Process(connection, &transport.Link{Reader: uplink, Writer: output}, noGateway{}) }()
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
