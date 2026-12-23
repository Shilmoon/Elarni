package buf

import (
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
)

type EndpointOverrideReader struct {
	Reader
	Dest         net.Address
	OriginalDest net.Address
}

// NewEndpointOverrideReader keeps the TimeoutReader capability of reader (Elarni): an outbound that waits for a
// flow's first datagram sends it with the flow's header.
func NewEndpointOverrideReader(reader Reader, dest, originalDest net.Address) Reader {
	override := &EndpointOverrideReader{Reader: reader, Dest: dest, OriginalDest: originalDest}
	if timeout, ok := reader.(TimeoutReader); ok {
		return &timeoutEndpointOverrideReader{EndpointOverrideReader: override, timeout: timeout}
	}
	return override
}

func (r *EndpointOverrideReader) ReadMultiBuffer() (MultiBuffer, error) {
	return r.override(r.Reader.ReadMultiBuffer())
}

func (r *EndpointOverrideReader) override(mb MultiBuffer, err error) (MultiBuffer, error) {
	if err == nil {
		for _, b := range mb {
			if b.UDP != nil && b.UDP.Address == r.OriginalDest {
				b.UDP.Address = r.Dest
			}
		}
	}
	return mb, err
}

// Interrupt implements common.Interruptible (Elarni): the embedded interface hides it, and the flow would go on.
func (r *EndpointOverrideReader) Interrupt() {
	common.Interrupt(r.Reader)
}

type timeoutEndpointOverrideReader struct {
	*EndpointOverrideReader
	timeout TimeoutReader
}

// ReadMultiBufferTimeout implements TimeoutReader.
func (r *timeoutEndpointOverrideReader) ReadMultiBufferTimeout(d time.Duration) (MultiBuffer, error) {
	return r.override(r.timeout.ReadMultiBufferTimeout(d))
}

type EndpointOverrideWriter struct {
	Writer
	Dest         net.Address
	OriginalDest net.Address
}

func (w *EndpointOverrideWriter) WriteMultiBuffer(mb MultiBuffer) error {
	for _, b := range mb {
		if b.UDP != nil && b.UDP.Address == w.Dest {
			b.UDP.Address = w.OriginalDest
		}
	}
	return w.Writer.WriteMultiBuffer(mb)
}

// Interrupt implements common.Interruptible (Elarni): the embedded interface hides it, and the flow would go on.
func (w *EndpointOverrideWriter) Interrupt() {
	common.Interrupt(w.Writer)
}

// Fail passes on pipe.Fail (Elarni): the outbound failed, and what it had delivered is still read.
func (w *EndpointOverrideWriter) Fail() {
	if f, ok := w.Writer.(interface{ Fail() }); ok {
		f.Fail()
		return
	}
	common.Interrupt(w.Writer)
}

// Close implements common.Closable.
func (w *EndpointOverrideWriter) Close() error {
	return common.Close(w.Writer)
}
