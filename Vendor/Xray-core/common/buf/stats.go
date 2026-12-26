package buf

import (
	"context"

	"github.com/xtls/xray-core/common"
)

// SizeStatWriter counts bytes passed to Writer.
type SizeStatWriter struct {
	Counter interface{ Add(int64) int64 }
	Writer  Writer
}

func (w *SizeStatWriter) WriteMultiBuffer(mb MultiBuffer) error {
	w.Counter.Add(int64(mb.Len()))
	return w.Writer.WriteMultiBuffer(mb)
}

func (w *SizeStatWriter) Close() error {
	return common.Close(w.Writer)
}

func (w *SizeStatWriter) Interrupt() {
	common.Interrupt(w.Writer)
}

// Fail passes on the end of a reply whose outbound failed (Elarni), as pipe.Fail does.
func (w *SizeStatWriter) Fail() {
	if f, ok := w.Writer.(interface{ Fail() }); ok {
		f.Fail()
		return
	}
	common.Interrupt(w.Writer)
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
