package pipe

import (
	"context"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
)

// Writer is a buf.Writer that writes data into a pipe.
type Writer struct {
	pipe *pipe
}

// WriteMultiBuffer implements buf.Writer.
func (w *Writer) WriteMultiBuffer(mb buf.MultiBuffer) error {
	return w.pipe.WriteMultiBuffer(mb)
}

// Close implements io.Closer. After the pipe is closed, writing to the pipe will return io.ErrClosedPipe, while reading will return io.EOF.
func (w *Writer) Close() error {
	return w.pipe.Close()
}

func (w *Writer) Len() int32 {
	return w.pipe.Len()
}

// Interrupt implements common.Interruptible.
func (w *Writer) Interrupt() {
	w.pipe.Interrupt()
}

// Fail ends the pipe with an error, after what was written (Elarni).
func (w *Writer) Fail() {
	w.pipe.Fail()
}

// Fail ends the reply that writer carries because its outbound failed (Elarni): the app still reads what
// came before, then the error, as from a socket that was reset after its last bytes. Interrupt, which
// discards what was not read, is for a connection that is cut. A writer without Fail keeps nothing itself
// (proxy.NewReplyWriter) and is interrupted.
func Fail(writer buf.Writer) {
	if w, ok := writer.(interface{ Fail() }); ok {
		w.Fail()
		return
	}
	common.Interrupt(writer)
}

// FailReply ends the reply of connection, whose outbound failed or gave it up as idle (Elarni). It takes the
// context of the connection itself: once that has ended the connection was cut, and its reply is interrupted.
func FailReply(connection context.Context, reply buf.Writer) {
	if connection.Err() != nil {
		common.Interrupt(reply)
		return
	}
	Fail(reply)
}

// CloseReply ends a reply that came whole, then calls limit, which starts the time that is left for the app's
// side (Elarni). That time can be over at once, and a reply that is not closed by then passes for one that was
// cut. A writer whose Close waits for the app to read (proxy/tun) does not hold that time up: it is told first that
// the reply is whole, and keeps it for the app.
func CloseReply(reply buf.Writer, limit func()) error {
	if w, ok := reply.(interface{ Draining() bool }); ok && w.Draining() {
		if w, ok := reply.(interface{ Whole() }); ok {
			w.Whole()
		}
		limit()
		return common.Close(reply)
	}
	defer limit()
	return common.Close(reply)
}

// Done is closed once the pipe is closed or interrupted, from either end (Elarni: see Reader.Done).
func (w *Writer) Done() <-chan struct{} {
	return w.pipe.ended.Wait()
}
