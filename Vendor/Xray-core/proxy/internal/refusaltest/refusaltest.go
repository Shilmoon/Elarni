// Package refusaltest tests how an outbound ends an upload that the server refuses, and a whole reply (Elarni).
package refusaltest

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy"
)

// Answer is what the server says once it has Part bytes of the upload.
const (
	Answer = "answer"
	Part   = buf.Size
)

// A slow machine must not fail these tests. Set here, as they run in parallel.
func init() { proxy.RefusedUploadReplyIdle = 20 * time.Second }

// UplinkOnly is the default policy with this many seconds for the app's side once the reply has ended: an imported
// profile can have none.
func UplinkOnly(seconds uint32) *policy.Instance {
	p, err := policy.New(context.Background(), &policy.Config{Level: map[uint32]*policy.Policy{
		0: {Timeout: &policy.Policy_Timeout{UplinkOnly: &policy.Second{Value: seconds}}},
	}})
	if err != nil {
		panic(err)
	}
	return p
}

// LateClose is a reply's writer whose Close is held up until the outbound gives the reply up, or for a moment;
// one that drains waits only for that, as the TUN's does while the app reads nothing.
type LateClose struct {
	*pipe.Writer
	Drains bool
	Failed chan struct{} // closed once the reply is given up
}

func (w *LateClose) Draining() bool { return w.Drains }

func (w *LateClose) Fail() {
	w.Writer.Fail()
	close(w.Failed)
}

func (w *LateClose) Close() error {
	wait := time.After(100 * time.Millisecond)
	if w.Drains {
		wait = nil
	}
	select {
	case <-w.Failed:
	case <-wait:
	}
	return w.Writer.Close()
}

// lateReply is a reply whose write or Close takes until the outbound has returned, or for a while.
type lateReply struct {
	*pipe.Writer
	given  chan struct{}
	ended  chan struct{}
	closed chan struct{} // nil if the write is the late one
}

func (w lateReply) late() {
	select {
	case <-w.ended:
	case <-time.After(300 * time.Millisecond):
	}
}

func (w lateReply) WriteMultiBuffer(mb buf.MultiBuffer) error {
	close(w.given)
	if w.closed == nil {
		w.late()
	}
	return w.Writer.WriteMultiBuffer(mb)
}

func (w lateReply) Close() error {
	if w.closed != nil {
		w.late()
		select {
		case <-w.ended:
		default:
			close(w.closed)
		}
	}
	return w.Writer.Close()
}

// Run tests the outbound that start returns, its Process, with the server of target. That server answers Part bytes
// and closes the connection once given is closed: the outbound has the answer then, but not yet the app.
func Run(t *testing.T, start func(t *testing.T, given chan struct{}) (target net.Destination, outbound func(context.Context, *buf.Link) error)) {
	for _, test := range []struct {
		name   string
		pieces []int // what the app uploads, the last one again and again
	}{
		{"an upload refused in its first write", []int{16 << 20}}, // more than fits between the app and the server
		{"an upload refused later", []int{Part}},
		{"a whole reply", []int{Part, 0}},
	} {
		t.Run(test.name, func(t *testing.T) {
			given, ended := make(chan struct{}), make(chan struct{})
			target, outbound := start(t, given)
			uplink, upload := pipe.New(pipe.WithSizeLimit(4 * buf.Size))
			reply, output := pipe.New()
			defer upload.Interrupt()
			go func() {
				for i := 0; ; i++ {
					size := test.pieces[min(i, len(test.pieces)-1)]
					if size == 0 || upload.WriteMultiBuffer(buf.MergeBytes(nil, make([]byte, size))) != nil {
						return
					}
				}
			}()
			whole := len(test.pieces) > 1
			late := lateReply{Writer: output, given: given, ended: ended}
			if whole {
				late.closed = make(chan struct{})
			}
			go func() {
				defer close(ended)
				ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: target}})
				err := outbound(ctx, &buf.Link{Reader: uplink, Writer: late})
				if err == nil && !whole {
					t.Error("the outbound does not tell that the upload failed")
				}
				if whole {
					select {
					case <-late.closed:
					default:
						t.Errorf("the outbound returned before the whole reply was closed: %v", err)
					}
				}
				uplink.Interrupt()
				pipe.FailReply(ctx, output) // both as the outbound's handler does
			}()
			got, err := reply.ReadMultiBufferTimeout(20 * time.Second)
			if got.String() != Answer || err != nil {
				t.Errorf("the app read %q, %v", got, err)
			}
			if whole {
				if _, err := reply.ReadMultiBufferTimeout(20 * time.Second); err != io.EOF {
					t.Errorf("a whole reply ended with %v", err)
				}
			}
			select {
			case <-ended:
			case <-time.After(20 * time.Second):
				t.Error("the connection did not end")
			}
		})
	}
}
