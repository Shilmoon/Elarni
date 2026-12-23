package dispatcher

import (
	"context"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport/pipe"
)

type SizeStatWriter struct {
	Counter stats.Counter
	Writer  buf.Writer
}

func (w *SizeStatWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	w.Counter.Add(int64(mb.Len()))
	return w.Writer.WriteMultiBuffer(mb)
}

func (w *SizeStatWriter) Close() error {
	return common.Close(w.Writer)
}

func (w *SizeStatWriter) Interrupt() {
	common.Interrupt(w.Writer)
}

// Fail passes on the end of a reply whose outbound failed (Elarni).
func (w *SizeStatWriter) Fail() {
	pipe.Fail(w.Writer)
}

func (w *SizeStatWriter) Cancel() {
	if c, ok := w.Writer.(interface{ Cancel() }); ok {
		c.Cancel()
		return
	}
	common.Close(w.Writer)
}

// Draining passes on whether the writer it counts for still drains what it queued (Elarni: proxy/tun's
// TCPWriter), so that a Mux carrier does not wait on that writer's end.
func (w *SizeStatWriter) Draining() bool {
	d, ok := w.Writer.(interface{ Draining() bool })
	return ok && d.Draining()
}

// Whole passes on that nothing more comes (Elarni: proxy/tun's TCPWriter).
func (w *SizeStatWriter) Whole() {
	if d, ok := w.Writer.(interface{ Whole() }); ok {
		d.Whole()
	}
}

// Drained passes the wait for a slow app on (Elarni: proxy/tun's TCPWriter).
func (w *SizeStatWriter) Drained(ctx context.Context) {
	if d, ok := w.Writer.(interface{ Drained(context.Context) }); ok {
		d.Drained(ctx)
	}
}
