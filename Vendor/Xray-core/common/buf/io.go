package buf

import (
	"context"
	"io"
	"net"
	"os"
	"syscall"
	"time"

	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// Reader extends io.Reader with MultiBuffer.
type Reader interface {
	// ReadMultiBuffer reads content from underlying reader, and put it into a MultiBuffer.
	ReadMultiBuffer() (MultiBuffer, error)
}

// ErrReadTimeout is an error that happens with IO timeout.
var ErrReadTimeout = errors.New("IO timeout")

// TimeoutReader is a reader that returns error if Read() operation takes longer than the given timeout.
type TimeoutReader interface {
	Reader
	ReadMultiBufferTimeout(time.Duration) (MultiBuffer, error)
}

type TimeoutWrapperReader struct {
	Reader
	stats.Counter
	mb   MultiBuffer
	err  error
	done chan struct{}
}

func (r *TimeoutWrapperReader) ReadMultiBuffer() (MultiBuffer, error) {
	if r.done != nil {
		<-r.done
		r.done = nil
		if r.Counter != nil {
			r.Counter.Add(int64(r.mb.Len()))
		}
		return r.mb, r.err
	}
	r.mb, r.err = r.Reader.ReadMultiBuffer()
	if r.Counter != nil {
		r.Counter.Add(int64(r.mb.Len()))
	}
	return r.mb, r.err
}

func (r *TimeoutWrapperReader) ReadMultiBufferTimeout(duration time.Duration) (MultiBuffer, error) {
	if r.done == nil {
		r.done = make(chan struct{})
		go func() {
			r.mb, r.err = r.Reader.ReadMultiBuffer()
			close(r.done)
		}()
	}
	// Elarni: a timer instead of a goroutine that slept through the whole duration after each read.
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-r.done:
		r.done = nil
		if r.Counter != nil {
			r.Counter.Add(int64(r.mb.Len()))
		}
		return r.mb, r.err
	case <-timer.C:
		return nil, ErrReadTimeout
	}
}

// Interrupt implements common.Interruptible (Elarni): the embedded interface hides a pipe's, whose writer would
// wait on it for good. A connection is not closed for it: its other half may still be sending. BufferedReader's
// own Interrupt would close one, so what it reads from is asked instead.
func (r *TimeoutWrapperReader) Interrupt() {
	reader := r.Reader
	for buffered, ok := reader.(*BufferedReader); ok; buffered, ok = reader.(*BufferedReader) {
		reader = buffered.Reader
	}
	if reader, ok := reader.(common.Interruptible); ok {
		reader.Interrupt()
	}
}

// Writer extends io.Writer with MultiBuffer.
type Writer interface {
	// WriteMultiBuffer writes a MultiBuffer into underlying writer.
	WriteMultiBuffer(MultiBuffer) error
}

// writeSpan is a counter that has to know when each write to its connection began (Elarni: the
// outbound's health account).
type writeSpan interface {
	BeginWrite() uint64
	AddAfter(seq uint64, bytes int64) int64
	UncountedAfter(seq uint64, bytes int64)
}

// WriteAllBytes ensures all bytes are written into the given writer.
func WriteAllBytes(writer io.Writer, payload []byte, c stats.Counter) error {
	span, _ := c.(writeSpan)
	var seq uint64
	if span != nil {
		seq = span.BeginWrite()
	}
	wc := 0
	defer func() {
		if span != nil {
			span.AddAfter(seq, int64(wc))
		} else if c != nil {
			c.Add(int64(wc))
		}
	}()

	for len(payload) > 0 {
		n, err := writer.Write(payload)
		wc += n
		if err != nil {
			return err
		}
		if n == 0 {
			// a writer that takes nothing and reports no error would be asked again forever
			return io.ErrShortWrite
		}
		payload = payload[n:]
	}
	return nil
}

func isPacketReader(reader io.Reader) bool {
	_, ok := reader.(net.PacketConn)
	return ok
}

// NewReader creates a new Reader.
// The Reader instance doesn't take the ownership of reader.
func NewReader(reader io.Reader) Reader {
	if mr, ok := reader.(Reader); ok {
		return mr
	}

	if isPacketReader(reader) {
		return &PacketReader{
			Reader: reader,
		}
	}

	inner, counter := reader, stats.Counter(nil)
	statConn, isCounted := reader.(*stat.CounterConnection)
	if isCounted {
		inner, counter = statConn.Connection, statConn.ReadCounter
	}

	_, isFile := reader.(*os.File)
	if !isFile && useReadV() {
		sc, ok := inner.(syscall.Conn)
		if isCounted { // Elarni: it reads one buffer at a time, so all it gains is to wait without one
			_, isTCP := inner.(*net.TCPConn)
			ok = isTCP && lazyReads
		}
		if ok {
			rawConn, err := sc.SyscallConn()
			if err != nil {
				errors.LogInfoInner(context.Background(), err, "failed to get sysconn")
			} else {
				r := NewReadVReader(inner, rawConn, counter)
				r.single = isCounted
				return r
			}
		}
	}

	idle, _ := inner.(idleReader)
	return &SingleReader{
		Reader: reader,
		idle:   idle,
	}
}

// NewPacketReader creates a new PacketReader based on the given reader.
func NewPacketReader(reader io.Reader) Reader {
	if mr, ok := reader.(Reader); ok {
		return mr
	}

	return &PacketReader{
		Reader: reader,
	}
}

func isPacketWriter(writer io.Writer) bool {
	if _, ok := writer.(net.PacketConn); ok {
		return true
	}

	// If the writer doesn't implement syscall.Conn, it is probably not a TCP connection.
	if _, ok := writer.(syscall.Conn); !ok {
		return true
	}
	return false
}

// NewWriter creates a new Writer.
func NewWriter(writer io.Writer) Writer {
	if mw, ok := writer.(Writer); ok {
		return mw
	}

	iConn := writer
	if statConn, ok := writer.(*stat.CounterConnection); ok {
		iConn = statConn.Connection
	}

	if isPacketWriter(iConn) {
		return &SequentialWriter{
			Writer: writer,
		}
	}

	var counter stats.Counter

	if statConn, ok := writer.(*stat.CounterConnection); ok {
		counter = statConn.WriteCounter
	}
	return &BufferToBytesWriter{
		Writer:  iConn,
		counter: counter,
	}
}
