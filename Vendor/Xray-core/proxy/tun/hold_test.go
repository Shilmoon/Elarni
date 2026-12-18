package tun

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport"
)

// heldDevice is a tun of the hold tests: reads take what is queued in in, an interruption makes every read fail
// until it is lifted, as a read deadline does, and closes are counted. A deaf one is read on through an interruption.
type heldDevice struct {
	*link
	mu        sync.Mutex
	cut       chan struct{} // closed while reads are interrupted
	deaf      bool
	resumeErr error
	closes    atomic.Int32
}

func newHeldDevice() *heldDevice {
	l := newLink()
	l.out = func([]byte) {}
	return &heldDevice{link: l, cut: make(chan struct{})}
}

func (d *heldDevice) ReadPacket(b []byte) ([]byte, error) {
	d.mu.Lock()
	cut := d.cut
	d.mu.Unlock()
	if d.deaf {
		cut = nil
	}
	select {
	case packet := <-d.in:
		return b[packetRoom : packetRoom+copy(b[packetRoom:], packet)], nil
	case <-cut:
		return nil, os.ErrDeadlineExceeded
	case <-d.done:
		return nil, io.EOF
	}
}

func (d *heldDevice) Close() error {
	d.closes.Add(1)
	return d.link.Close()
}

func (d *heldDevice) interruptReads() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	close(d.cut)
	return nil
}

func (d *heldDevice) resumeReads() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.resumeErr != nil {
		return d.resumeErr
	}
	d.cut = make(chan struct{})
	return nil
}

// seenDispatcher tells the destination of every connection it is given.
type seenDispatcher struct {
	testDispatcher
	seen chan xnet.Destination
}

func (d *seenDispatcher) DispatchLink(_ context.Context, destination xnet.Destination, _ *transport.Link) error {
	d.seen <- destination
	return nil
}

func heldConfig() *Config { return &Config{Name: "held", MTU: 1500} }

// newHeldHandler is a handler as a core builds it, whose dispatcher tells where its connections go.
func newHeldHandler(t *testing.T, config *Config) (*Handler, chan xnet.Destination) {
	instance, err := core.New(&core.Config{})
	if err != nil {
		t.Fatal(err)
	}
	seen := make(chan xnet.Destination, 8)
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), core.XrayKey(1), instance))
	t.Cleanup(cancel)
	return &Handler{ctx: ctx, cancel: cancel, config: config, policyManager: policy.DefaultManager{}, dispatcher: &seenDispatcher{seen: seen}}, seen
}

// runOver starts h over dev as Start does over the device it opens.
func runOver(t *testing.T, h *Handler, dev Tun) {
	s, err := h.newStack(dev)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	h.stack, h.tun = s, dev
}

var heldApp = netip.MustParseAddrPort("10.0.0.1:5000")

func sendTo(dev *heldDevice, destination string) {
	dev.in <- udpPacket(heldApp, netip.MustParseAddrPort(destination), []byte("query"))
}

func expectSeen(t *testing.T, seen chan xnet.Destination, destination string) {
	t.Helper()
	select {
	case got := <-seen:
		if got.NetAddr() != destination {
			t.Fatalf("the handler got a connection to %v, want %v", got, destination)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the handler got no connection to ", destination)
	}
}

// A switch of the core hands the device over to the next core's handler: nothing reads it in between, what
// the system sends meanwhile waits in it and goes to the next handler once the hold is resumed, and the device
// is not closed until the last handler closes it. A hold after that hands it on again. Without a hold a handler
// closes its device as it always did, without interrupting its reads first.
func TestHeldDeviceServesTheNextHandler(t *testing.T) {
	dev := newHeldDevice()
	handler, seen := newHeldHandler(t, heldConfig())
	runOver(t, handler, dev)
	sendTo(dev, "192.0.2.1:53")
	expectSeen(t, seen, "192.0.2.1:53")

	for i, destination := range []string{"192.0.2.2:53", "192.0.2.3:53"} {
		hold := HoldDevice()
		t.Cleanup(func() { _ = hold.End() })
		if err := handler.Close(); err != nil {
			t.Fatal(err)
		}
		next, nextSeen := newHeldHandler(t, heldConfig())
		if err := next.Start(); err != nil {
			t.Fatal(i, ": the next handler did not take the held device: ", err)
		}
		sendTo(dev, destination)
		time.Sleep(50 * time.Millisecond)
		if len(dev.in) != 1 {
			t.Fatal(i, ": the device was read before the hold was resumed")
		}
		if err := hold.Resume(); err != nil {
			t.Fatal(i, ": ", err)
		}
		expectSeen(t, nextSeen, destination)
		if next.tun != Tun(dev) || dev.closes.Load() != 0 || len(seen) != 0 {
			t.Fatal(i, ": the device was replaced or closed, or read by the old handler; closes: ", dev.closes.Load())
		}
		handler, seen = next, nextSeen
	}
	if err := handler.Close(); err != nil || dev.closes.Load() != 1 {
		t.Fatal("the last handler closed the device ", dev.closes.Load(), " times, error: ", err)
	}
	select {
	case <-dev.cut:
		t.Fatal("a handler without a hold interrupted the reads of its device")
	default:
	}
}

// Whatever goes wrong between the hold and its Resume, the hold keeps the device, and End closes it, once.
func TestHoldClosesTheDeviceOnce(t *testing.T) {
	failed := errors.New("the deadline stays")
	for _, order := range []struct {
		name  string
		ended bool // the step ends the hold itself
		step  func(t *testing.T, hold *Hold, dev *heldDevice, next *Handler)
	}{
		{name: "next handler never started", step: func(t *testing.T, hold *Hold, dev *heldDevice, next *Handler) {
			if hold.Resume() == nil {
				t.Fatal("resumed with no handler to read the device")
			}
		}},
		{name: "another config", step: func(t *testing.T, hold *Hold, dev *heldDevice, next *Handler) {
			next.config = &Config{Name: "held", MTU: 1400}
			if next.Start() == nil || hold.Resume() == nil {
				t.Fatal("a handler of another config took the device")
			}
		}},
		{name: "closed before Resume", step: func(t *testing.T, hold *Hold, dev *heldDevice, next *Handler) {
			if err := next.Start(); err != nil {
				t.Fatal(err)
			}
			_ = next.Close()
			if hold.Resume() == nil {
				t.Fatal("resumed for a handler that was closed")
			}
		}},
		{name: "Resume fails", step: func(t *testing.T, hold *Hold, dev *heldDevice, next *Handler) {
			dev.resumeErr = failed
			if err := next.Start(); err != nil {
				t.Fatal(err)
			}
			if err := hold.Resume(); !errors.Is(err, failed) {
				t.Fatal("Resume: ", err)
			}
		}},
		{name: "End before the handler closes", ended: true, step: func(t *testing.T, hold *Hold, dev *heldDevice, next *Handler) {
			if err := next.Start(); err != nil {
				t.Fatal(err)
			}
			_ = hold.End()
		}},
	} {
		t.Run(order.name, func(t *testing.T) {
			dev := newHeldDevice()
			old, _ := newHeldHandler(t, heldConfig())
			runOver(t, old, dev)
			hold := HoldDevice()
			t.Cleanup(func() { _ = hold.End() })
			_ = old.Close()
			next, _ := newHeldHandler(t, heldConfig())
			order.step(t, hold, dev, next)
			if !order.ended && dev.closes.Load() != 0 {
				t.Fatal("the device was closed before End")
			}
			_ = hold.End()
			_ = next.Close()
			_ = old.Close()
			_ = hold.End()
			if n := dev.closes.Load(); n != 1 {
				t.Fatal("the device was closed ", n, " times")
			}
		})
	}
}

// A reader that does not end in time breaks the hold: no handler takes the device, which End closes.
func TestHoldBreaksOnAReaderThatDoesNotEnd(t *testing.T) {
	saved := holdJoinLimit
	holdJoinLimit = 20 * time.Millisecond
	t.Cleanup(func() { holdJoinLimit = saved })
	dev := newHeldDevice()
	dev.deaf = true
	old, _ := newHeldHandler(t, heldConfig())
	runOver(t, old, dev)
	hold := HoldDevice()
	t.Cleanup(func() { _ = hold.End() })
	_ = old.Close()
	next, _ := newHeldHandler(t, heldConfig())
	if next.Start() == nil {
		t.Fatal("a handler took a device another one still reads")
	}
	if dev.closes.Load() != 0 {
		t.Fatal("the device was closed before End")
	}
	if err := hold.End(); err != nil || dev.closes.Load() != 1 {
		t.Fatal("End closed the device ", dev.closes.Load(), " times, error: ", err)
	}
	ends(t, old.stack.(*stack).readEnded, 5*time.Second, "after End closed the device")
}

// A core that stopped writes nothing into the device the next core reads: a reply it still had on its way, as the
// answer to a DNS question of an app, would reach the app with what the server before this one said.
func TestAStoppedCoreWritesNothingToTheHeldDevice(t *testing.T) {
	dev := newHeldDevice()
	var written atomic.Int32
	dev.out = func([]byte) { written.Add(1) }
	old, _ := newHeldHandler(t, heldConfig())
	runOver(t, old, dev)
	server, app := xnet.UDPDestination(xnet.ParseAddress("192.0.2.1"), 53), xnet.UDPDestination(xnet.ParseAddress("10.0.0.1"), 5000)
	reply := func(h *Handler) error { return h.stack.(*stack).writeUDP([]byte("answer"), server, app) }
	if err := reply(old); err != nil || written.Load() != 1 {
		t.Fatal("the running core's reply: ", err, ", packets written: ", written.Load())
	}
	hold := HoldDevice()
	t.Cleanup(func() { _ = hold.End() })
	_ = old.Close()
	next, _ := newHeldHandler(t, heldConfig())
	if err := next.Start(); err != nil {
		t.Fatal(err)
	}
	if err := hold.Resume(); err != nil {
		t.Fatal(err)
	}
	if err := reply(old); err == nil || written.Load() != 1 {
		t.Fatal("the stopped core's late reply: ", err, ", packets written: ", written.Load())
	}
	if err := reply(next); err != nil || written.Load() != 2 {
		t.Fatal("the next core's reply: ", err, ", packets written: ", written.Load())
	}
	_ = next.Close()
}

// A reply the core was writing when it stops is written whole before the stop returns: one larger than the MTU is
// several packets, and the rest of them would reach the app through the device the next core then reads.
func TestAStoppingCoreEndsTheReplyItWasWriting(t *testing.T) {
	dev := newHeldDevice()
	var written atomic.Int32
	begun, goOn := make(chan struct{}), make(chan struct{})
	dev.out = func([]byte) {
		if written.Add(1) == 1 {
			close(begun)
			<-goOn
		}
	}
	old, _ := newHeldHandler(t, heldConfig())
	runOver(t, old, dev)
	server, app := xnet.UDPDestination(xnet.ParseAddress("192.0.2.1"), 53), xnet.UDPDestination(xnet.ParseAddress("10.0.0.1"), 5000)
	// three fragments at the MTU of 1500
	replied := make(chan error, 1)
	go func() { replied <- old.stack.(*stack).writeUDP(make([]byte, 3000), server, app) }()
	<-begun
	hold := HoldDevice()
	t.Cleanup(func() { _ = hold.End() })
	stopped := make(chan struct{})
	go func() {
		_ = old.Close()
		close(stopped)
	}()
	select {
	case <-stopped:
		t.Fatal("the core stopped with a reply written in part: ", written.Load(), " packets")
	case <-time.After(100 * time.Millisecond):
	}
	close(goOn)
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("the core did not stop after its reply was written")
	}
	if err := <-replied; err != nil || written.Load() != 3 {
		t.Fatal("the reply the core was writing: ", err, ", packets written: ", written.Load())
	}
}
