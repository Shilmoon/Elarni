package pipe_test

import (
	"io"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	. "github.com/xtls/xray-core/transport/pipe"
)

func write(t *testing.T, w *Writer, text string) {
	t.Helper()
	if err := w.WriteMultiBuffer(buf.MergeBytes(nil, []byte(text))); err != nil {
		t.Fatal(err)
	}
}

func read(r *Reader) (string, error) {
	mb, err := r.ReadMultiBufferTimeout(5 * time.Second)
	defer buf.ReleaseMulti(mb)
	return mb.String(), err
}

func done(end interface{ Done() <-chan struct{} }) bool {
	select {
	case <-end.Done():
		return true
	default:
		return false
	}
}

// What was written before Fail is read, then the read fails: it does not end as a closed pipe does, which
// would pass a reply that was cut for a whole one. The pipe is done once nothing is left in it.
func TestAFailedPipeIsReadToItsEndAndThenFails(t *testing.T) {
	r, w := New(WithSizeLimit(4))
	write(t, w, "reply")
	blocked := make(chan error)
	go func() { blocked <- w.WriteMultiBuffer(buf.MergeBytes(nil, []byte("more"))) }()
	w.Fail()
	if err := <-blocked; err != io.ErrClosedPipe {
		t.Fatalf("a write to the full pipe ended with %v", err)
	}
	if done(r) || done(w) {
		t.Fatal("done with a reply left to read")
	}
	if got, err := read(r); got != "reply" || err != nil {
		t.Fatalf("read %q, %v", got, err)
	}
	if !done(r) || !done(w) {
		t.Fatal("not done with nothing left to read")
	}
	if got, err := read(r); got != "" || err != io.ErrClosedPipe {
		t.Fatalf("then read %q, %v; want %v", got, err, io.ErrClosedPipe)
	}
}

// A reader that waits when the pipe fails learns it at once.
func TestAFailedPipeWakesItsReader(t *testing.T) {
	r, w := New()
	waiting := make(chan error)
	go func() { _, err := r.ReadMultiBuffer(); waiting <- err }()
	w.Fail()
	if err := <-waiting; err != io.ErrClosedPipe || !done(r) {
		t.Fatalf("the read ended with %v, done %t", err, done(r))
	}
}

// A cut, from either end, discards what a failed pipe still holds.
func TestInterruptDiscardsWhatAFailedPipeHolds(t *testing.T) {
	for name, cut := range map[string]func(*Reader, *Writer){
		"reader": func(r *Reader, _ *Writer) { r.Interrupt() },
		"writer": func(_ *Reader, w *Writer) { w.Interrupt() },
	} {
		r, w := New()
		write(t, w, "reply")
		w.Fail()
		cut(r, w)
		if !done(r) {
			t.Errorf("%s: not done after the cut", name)
		}
		if got, err := read(r); got != "" || err != io.ErrClosedPipe {
			t.Errorf("%s: read %q, %v after the cut", name, got, err)
		}
	}
}

// A reply that ended stays ended when its outbound fails later, in its upload for example.
func TestFailKeepsTheEndOfAClosedPipe(t *testing.T) {
	r, w := New()
	write(t, w, "reply")
	w.Close()
	w.Fail()
	if got, err := read(r); got != "reply" || err != nil {
		t.Fatalf("read %q, %v", got, err)
	}
	if _, err := read(r); err != io.EOF {
		t.Fatalf("then read %v; want %v", err, io.EOF)
	}
}

type interrupted struct {
	buf.Writer
	n int
}

func (w *interrupted) Interrupt() { w.n++ }

// A writer that has no Fail, as the reply writers of SOCKS, CONNECT and the TUN, is interrupted.
func TestFailInterruptsAWriterThatCannotFail(t *testing.T) {
	w := new(interrupted)
	Fail(w)
	if w.n != 1 {
		t.Fatalf("interrupted %d times", w.n)
	}
}
