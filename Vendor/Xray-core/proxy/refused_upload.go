package proxy

import (
	"context"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport/pipe"
)

// RefusedUploadReplyIdle is how long a server that took no more of the upload may be silent before its connection
// is given up. It is not the policy's DownlinkOnly, which Elarni sets to 0: that one is for an app that closed its
// side. A var so tests can change it.
var RefusedUploadReplyIdle = time.Second

// Exchange is the upload and the reply of one connection that an outbound carries, and how they end (Elarni).
//
// A server that refuses an upload (413, for example) answers and closes without reading the rest, so the upload
// fails while the answer still waits to be read. An outbound that returned then would close the connection and lose
// it, so the upload waits for the reply first.
type Exchange struct {
	ctx      context.Context
	timer    *signal.ActivityTimer
	timeouts policy.Timeout
	target   net.Destination
}

// NewExchange is for a connection to target that lasts until ctx ends, which timer ends when it is idle.
func NewExchange(ctx context.Context, timer *signal.ActivityTimer, timeouts policy.Timeout, target net.Destination) *Exchange {
	return &Exchange{ctx: ctx, timer: timer, timeouts: timeouts, target: target}
}

// Run runs upload, which carries what the app sends to the server, and download, which carries what the server
// sends to reply, until both have ended, one fails or ctx ends. It closes reply when that is whole. When one side
// has ended, the policy's time for the other one starts.
func (e *Exchange) Run(ctx context.Context, reply buf.Writer, upload, download func() error) error {
	refused := make(chan error, 1) // how the upload failed, once the server takes no more of it
	replied := make(chan struct{})
	err := task.Run(ctx, func() error {
		err := upload()
		if !e.waits(err) {
			e.timer.SetTimeout(e.timeouts.DownlinkOnly)
			return err
		}
		refused <- err
		// The timer counts from the last read of the reply. It does not see those of a spliced one, whose rest,
		// all that a closed connection still holds, has this time in all, also when the splice starts only now.
		e.timer.EndWithin(RefusedUploadReplyIdle)
		select {
		case <-replied:
		case <-e.ctx.Done():
		}
		return err
	}, func() error {
		defer close(replied)
		if err := download(); err != nil {
			return err // it ends the run by itself: with an UplinkOnly of 0 the limit would hide it behind its cancel
		}
		return pipe.CloseReply(reply, func() { e.timer.SetTimeout(e.timeouts.UplinkOnly) })
	})
	if err != nil {
		select {
		case err := <-refused: // not the end of the wait, which would pass a cut reply off as a whole one
			return errors.New("the server took no more of the upload").Base(err)
		default:
		}
	}
	return err
}

// waits reports whether an upload that ended with err leaves a reply to wait for. A connection that carries the
// flows of many apps (Mux) does not wait: they would be stuck on it while one of them still gets its reply.
func (e *Exchange) waits(err error) bool {
	carrier := e.target.Address.Family().IsDomain() && e.target.Address.Domain() == "v1.mux.cool"
	return buf.IsWriteError(err) && e.target.Network == net.Network_TCP && !carrier
}
