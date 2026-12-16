package kcp

import (
	"context"
	"errors"
	"fmt"
	"io"
	gonet "net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask"
	"github.com/xtls/xray-core/transport/internet/finalmask/xdns"
)

// limitedWriter takes accept segments and answers err to every later one; without err it takes them all.
type limitedWriter struct {
	accept int
	err    error
	wrote  []uint32
	calls  int
}

func (w *limitedWriter) Write(seg Segment) error {
	w.calls++
	if w.err != nil && len(w.wrote) >= w.accept {
		return w.err
	}
	w.wrote = append(w.wrote, seg.(*DataSegment).Number)
	return nil
}

// sent is what Flush sets in a segment it sends.
type sent struct{ transmit, timeout, timestamp uint32 }

type flushed struct {
	segments []sent
	inFlight uint32
	loss     []uint32
	calls    int
}

// window is a sending window of n segments over w, and what a flush left of it.
func window(t *testing.T, w *limitedWriter, n int) (*SendingWindow, func() flushed) {
	var loss []uint32
	sw := NewSendingWindow(w, func(rate uint32) { loss = append(loss, rate) })
	for number := range n {
		sw.Push(uint32(number), buf.New())
	}
	t.Cleanup(sw.Release)
	return sw, func() flushed {
		state := flushed{inFlight: sw.totalInFlightSize, loss: loss, calls: w.calls}
		sw.Visit(func(seg *DataSegment) bool {
			state.segments = append(state.segments, sent{seg.transmit, seg.timeout, seg.Timestamp})
			return true
		})
		loss, w.calls = nil, 0
		return state
	}
}

func requireFlushed(t *testing.T, step string, got, want flushed) {
	t.Helper()
	if !slices.Equal(got.segments, want.segments) || got.inFlight != want.inFlight || !slices.Equal(got.loss, want.loss) || got.calls != want.calls {
		t.Fatalf("%s:\n got %+v\nwant %+v", step, got, want)
	}
}

var errNoCredit = fmt.Errorf("write: %w", finalmask.ErrBackpressure)

// A segment the writer refuses for want of credit was not sent: it keeps its state, the segments after it are
// not tried, and the next flush sends them.
func TestFlushLeavesASegmentWithoutCreditUnsent(t *testing.T) {
	w := &limitedWriter{accept: 2, err: errNoCredit}
	sw, state := window(t, w, 5)
	first, unsent := sent{1, 150, 100}, sent{}
	sw.Flush(100, 50, 32)
	requireFlushed(t, "two of five segments have credit", state(),
		flushed{segments: []sent{first, first, unsent, unsent, unsent}, inFlight: 2, loss: []uint32{0}, calls: 3})

	w.accept = 5
	second := sent{1, 170, 120}
	sw.Flush(120, 50, 32)
	requireFlushed(t, "the next flush sends the rest and nothing twice", state(),
		flushed{segments: []sent{first, first, second, second, second}, inFlight: 5, loss: []uint32{0}, calls: 3})

	// every segment has timed out; there is credit to send one again
	w.accept = 6
	sw.Flush(200, 50, 32)
	requireFlushed(t, "a segment without credit is not counted as sent again", state(),
		flushed{segments: []sent{{2, 250, 200}, first, second, second, second}, inFlight: 5, loss: []uint32{20}, calls: 2})

	sw.Flush(210, 50, 32)
	requireFlushed(t, "a flush without any credit changes nothing", state(),
		flushed{segments: []sent{{2, 250, 200}, first, second, second, second}, inFlight: 5, calls: 1})
	if want := []uint32{0, 1, 2, 3, 4, 0}; !slices.Equal(w.wrote, want) {
		t.Fatalf("segments written: %v, want %v", w.wrote, want)
	}
}

// Without the credit error a flush does what it did: a segment counts as sent whatever its write returns.
func TestFlushWithAnOrdinaryWriterIsUnchanged(t *testing.T) {
	for _, err := range []error{nil, io.ErrClosedPipe} {
		w := &limitedWriter{err: err}
		sw, state := window(t, w, 6)
		once, unsent := sent{1, 150, 100}, sent{}
		sw.Flush(100, 50, 4)
		requireFlushed(t, "a flush of four", state(),
			flushed{segments: []sent{once, once, once, once, unsent, unsent}, inFlight: 4, loss: []uint32{0}, calls: 4})
		again := sent{2, 190, 160}
		sw.Flush(160, 30, 3)
		requireFlushed(t, "three sent again after their timeout", state(),
			flushed{segments: []sent{again, again, again, once, unsent, unsent}, inFlight: 4, loss: []uint32{75}, calls: 3})
		sw.Flush(170, 30, 32)
		requireFlushed(t, "the rest", state(),
			flushed{segments: []sent{again, again, again, {2, 200, 170}, {1, 200, 170}, {1, 200, 170}}, inFlight: 6, loss: []uint32{16}, calls: 3})
	}
}

// The retrying writer returns the credit error at once; any other error it tries again, as before.
func TestRetryableWriterDoesNotRetryWithoutCredit(t *testing.T) {
	w := &limitedWriter{err: errNoCredit}
	start := time.Now()
	err := NewRetryableWriter(w).Write(&DataSegment{})
	if took := time.Since(start); !errors.Is(err, finalmask.ErrBackpressure) || w.calls != 1 || took > 50*time.Millisecond {
		t.Fatalf("a write without credit returned %v after %d tries and %v", err, w.calls, took)
	}
	failOnce := &failingWriter{failures: 1}
	if err := NewRetryableWriter(failOnce).Write(&DataSegment{}); err != nil || failOnce.calls != 2 {
		t.Fatalf("a write that fails once returned %v after %d tries, want none after 2", err, failOnce.calls)
	}
}

type failingWriter struct{ failures, calls int }

func (w *failingWriter) Write(Segment) error {
	if w.calls++; w.calls <= w.failures {
		return io.ErrShortWrite
	}
	return nil
}

func TestXDNSQueryBudgetBelongsToOneStream(t *testing.T) {
	config := &internet.StreamConfig{
		ProtocolName: ProtocolName,
		Udpmasks:     []*serial.TypedMessage{serial.ToTypedMessage(&xdns.Config{QueriesPerSecond: 500})},
	}
	stream := func() *xdns.Mask {
		t.Helper()
		settings, err := internet.ToMemoryStreamConfig(config)
		if err != nil {
			t.Fatal(err)
		}
		mask, ok := settings.FinalMask.UDPMasks()[0].(*xdns.Mask)
		if !ok || mask.QueriesPerSecond != 500 {
			t.Fatal("the stream has no provider query budget")
		}
		if _, ok := any(mask).(interface{ HandleDial() }); !ok {
			t.Fatal("the stream lost XDNS socket ownership")
		}
		return mask
	}
	if stream() == stream() {
		t.Fatal("two handlers share their provider budget")
	}
}

// A retry sends the same data segment. Even an empty queue would reject
// a full 1350-byte segment forever at 10 questions per second.
func TestXDNSLowRateAdmitsFullKCPSegment(t *testing.T) {
	resolver, err := gonet.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()
	mask := serial.ToTypedMessage(&xdns.Config{
		QueriesPerSecond: 10,
		Domains:          []*xdns.DomainProto{{Name: "t.example.com", LenLimit: 255, LabelLimit: 63}},
		Resolvers:        []*xdns.ResolverProto{{Type: "udp", Addr: resolver.LocalAddr().String()}},
	})
	settings, err := internet.ToMemoryStreamConfig(&internet.StreamConfig{ProtocolName: ProtocolName, Udpmasks: []*serial.TypedMessage{mask}})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := DialKCP(context.Background(), net.TCPDestination(net.DomainAddress("vpn.invalid"), 443), settings)
	if err != nil {
		t.Fatal(err)
	}
	session := conn.(*Connection)
	defer session.SetState(StateTerminated)
	segment := NewDataSegment()
	defer segment.Release()
	segment.Data().Extend(int32(session.mss))
	if err := session.output.Write(segment); err != nil {
		t.Fatalf("full %d-byte segment refused: %v", segment.ByteSize(), err)
	}
	if settings.ProtocolSettings.(*Config).Mtu != 1350 || session.mss == 0 {
		t.Fatal("configured MTU changed or segment has no payload")
	}
	if err := resolver.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var packet [512]byte
	if _, _, err := resolver.ReadFrom(packet[:]); err != nil {
		t.Fatal(err)
	}

	// A raw Xray configuration can leave room only for the mKCP header.
	tiny := &xdns.Config{QueriesPerSecond: 1,
		Domains:   []*xdns.DomainProto{{Name: "t.example.com", LenLimit: 64, LabelLimit: 63}},
		Resolvers: []*xdns.ResolverProto{{Type: "udp", Addr: resolver.LocalAddr().String()}},
	}
	settings, err = internet.ToMemoryStreamConfig(&internet.StreamConfig{ProtocolName: ProtocolName, Udpmasks: []*serial.TypedMessage{serial.ToTypedMessage(tiny)}})
	if err != nil {
		t.Fatal(err)
	}
	if c, err := DialKCP(context.Background(), net.TCPDestination(net.DomainAddress("vpn.invalid"), 443), settings); err == nil {
		c.(*Connection).SetState(StateTerminated)
		t.Fatal("accepted a path that cannot carry one mKCP data byte")
	} else if !strings.Contains(err.Error(), "no room for mKCP payload") {
		t.Fatal(err)
	}
}
