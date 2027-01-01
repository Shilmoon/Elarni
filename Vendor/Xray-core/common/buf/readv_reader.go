//go:build !openbsd

package buf

import (
	"io"
	"sync/atomic"
	"syscall"

	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/platform"
)

type allocStrategy struct {
	current uint32
}

func (s *allocStrategy) Current() uint32 {
	return s.current
}

func (s *allocStrategy) Adjust(n uint32) {
	if n >= s.current {
		s.current *= 2
	} else {
		s.current = n
	}

	if s.current > 8 {
		s.current = 8
	}

	if s.current == 0 {
		s.current = 1
	}
}

func (s *allocStrategy) Alloc() []*Buffer {
	bs := make([]*Buffer, s.current)
	for i := range bs {
		bs[i] = New()
	}
	return bs
}

type multiReader interface {
	Init([]*Buffer)
	// Read returns (-1, nil) only when RawConn should wait for readability.
	Read(fd uintptr) (int32, error)
	Clear()
}

// ReadVReader is a Reader that uses readv(2) syscall to read data.
type ReadVReader struct {
	io.Reader
	rawConn syscall.RawConn
	mr      multiReader
	alloc   allocStrategy
	counter stats.Counter
	single  bool // reads one buffer at a time, whatever comes

	// Elarni: of the read that runs
	try    func(fd uintptr) bool // tryRead, made once
	waited bool
	bs     []*Buffer
	nBytes int32
	err    error
}

// NewReadVReader creates a new ReadVReader.
func NewReadVReader(reader io.Reader, rawConn syscall.RawConn, counter stats.Counter) *ReadVReader {
	r := &ReadVReader{
		Reader:  reader,
		rawConn: rawConn,
		alloc: allocStrategy{
			current: 1,
		},
		mr:      newMultiReader(),
		counter: counter,
	}
	r.try = r.tryRead
	return r
}

// tryRead reads what the socket has. Elarni: the buffers are taken for the attempt and given back when there is
// nothing to read, so a connection that waits holds none; it held up to eight, 64 KB, as long as it was idle.
func (r *ReadVReader) tryRead(fd uintptr) bool {
	if !lazyReads && !r.waited {
		// make rawConn.Read wait for readability using the runtime's own mechanism
		// because syscall.WSARecv() is a blocking call when used with nil OVERLAPPED
		r.waited = true
		return false
	}
	bs := r.alloc.Alloc()
	r.mr.Init(bs)
	r.nBytes, r.err = r.mr.Read(fd)
	r.mr.Clear()
	if r.nBytes < 0 {
		ReleaseMulti(MultiBuffer(bs))
		return false
	}
	r.bs = bs
	return true
}

func (r *ReadVReader) readMulti() (MultiBuffer, error) {
	r.waited = false
	err := r.rawConn.Read(r.try)
	bs, nBytes := r.bs, r.nBytes
	if err == nil {
		err = r.err
	}
	r.bs, r.err = nil, nil
	if err == nil && nBytes == 0 {
		err = io.EOF
	}
	if err != nil {
		ReleaseMulti(MultiBuffer(bs))
		return nil, err
	}

	nBuf := 0
	for nBuf < len(bs) {
		if nBytes <= 0 {
			break
		}
		end := nBytes
		if end > Size {
			end = Size
		}
		bs[nBuf].end = end
		nBytes -= end
		nBuf++
	}

	for i := nBuf; i < len(bs); i++ {
		bs[i].Release()
		bs[i] = nil
	}

	return MultiBuffer(bs[:nBuf]), nil
}

// ReadMultiBuffer implements Reader.
func (r *ReadVReader) ReadMultiBuffer() (MultiBuffer, error) {
	if r.alloc.Current() == 1 && lazyReads {
		mb, err := r.readMulti()
		if err != nil {
			return nil, err
		}
		if mb[0].IsFull() && !r.single {
			r.alloc.Adjust(1)
		}
		if r.counter != nil {
			r.counter.Add(int64(mb.Len()))
		}
		return mb, nil
	}
	if r.alloc.Current() == 1 {
		b, err := ReadBuffer(r.Reader)
		if b.IsFull() {
			r.alloc.Adjust(1)
		}
		if r.counter != nil && b != nil {
			r.counter.Add(int64(b.Len()))
		}
		return MultiBuffer{b}, err
	}

	mb, err := r.readMulti()
	if r.counter != nil && mb != nil {
		r.counter.Add(int64(mb.Len()))
	}
	if err != nil {
		return nil, err
	}
	r.alloc.Adjust(uint32(len(mb)))
	return mb, nil
}

var useReadv atomic.Bool

func useReadV() bool {
	return useReadv.Load()
}

func reloadEnvSettings() error {
	const defaultFlagValue = "NOT_DEFINED_AT_ALL"
	value := platform.NewEnvFlag(platform.UseReadV).GetValue(func() string { return defaultFlagValue })
	enabled := false
	switch value {
	case defaultFlagValue, "auto", "enable":
		enabled = true
	}
	useReadv.Store(enabled)
	return nil
}

func init() {
	platform.RegisterEnvReload(reloadEnvSettings)
}
