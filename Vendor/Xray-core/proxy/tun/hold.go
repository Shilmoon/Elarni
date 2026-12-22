package tun

import (
	"sync"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"google.golang.org/protobuf/proto"
)

// Elarni: a change of server stopped the tunnel and started another, and in that gap the apps' traffic went to
// the network directly. A hold keeps the TUN device of the core that stops for the next core of the process,
// which reads it instead of opening one: the device keeps its addresses, routes and DNS, so the system routes
// everything into it meanwhile, and what it sends waits there until the next core reads it.

// holdJoinLimit is how long a hold waits for the stopping core's stack to stop reading the device.
var holdJoinLimit = 2 * time.Second

// interrupter is a device whose reads a hold can end without closing it, and let go on later.
type interrupter interface {
	interruptReads() error
	resumeReads() error
}

// Hold is a hold of the TUN device across a switch of the core; see HoldDevice.
type Hold struct {
	device  Tun
	config  *Config
	current *Handler // the next core's handler, started over the device
	broken  bool     // the reader did not stop: no handler takes the device
}

// holding is the hold that exists. Its lock guards every Hold and Handler.held.
var holding struct {
	sync.Mutex
	hold *Hold
}

// HoldDevice starts a hold of the TUN device. While it exists it alone closes the device: the TUN handler that
// closes next gives it its device, and the one that starts next takes the device over, reading it only after
// Resume. A handler whose device cannot be interrupted, or that set up the outbounds' interface or the system's
// DNS itself, closes its device as before.
func HoldDevice() *Hold {
	holding.Lock()
	defer holding.Unlock()
	holding.hold = &Hold{}
	return holding.hold
}

// Resume has the handler that took over the device read it, and ends the hold; a hold that got no device ends
// with nothing to hand over. On an error the device stays with the hold, for End.
func (h *Hold) Resume() error {
	holding.Lock()
	defer holding.Unlock()
	if holding.hold != h {
		return errors.New("the TUN device is held no more")
	}
	if h.device != nil {
		if h.broken || h.current == nil {
			return errors.New("no handler took over the held TUN device")
		}
		if err := h.device.(interrupter).resumeReads(); err != nil {
			return errors.New("the held TUN device cannot be read again").Base(err)
		}
		if err := h.current.stack.Start(); err != nil {
			return err
		}
		h.current.held = nil
	}
	h.device, h.current, holding.hold = nil, nil, nil
	return nil
}

// End ends the hold and closes the device if the hold still has it, once.
func (h *Hold) End() error {
	holding.Lock()
	if holding.hold == h {
		holding.hold = nil
	}
	device := h.device
	h.device = nil
	holding.Unlock()
	if device == nil {
		return nil
	}
	return device.Close()
}

// keptByHold reports whether a hold has t's device instead of t closing it: t gave it to the hold, or took it over
// and was not handed it by Resume, or a hold exists that takes it now. Taking it ends the reads of t's stack,
// which is closed.
func keptByHold(t *Handler) bool {
	holding.Lock()
	defer holding.Unlock()
	if h := t.held; h != nil {
		if h.current == t {
			h.current = nil
		}
		return true
	}
	h := holding.hold
	device, ok := t.tun.(interrupter)
	if h == nil || h.device != nil || !ok || t.boundOutbounds || t.config.AutoSystemDnsToGateway {
		return false
	}
	h.device, h.config, t.held = t.tun, t.config, h
	// readError of a Linux tun takes the write lock: nothing here holds it while the reader ends
	h.broken = device.interruptReads() != nil || !readEnds(t.stack)
	return true
}

// readEnds waits for the read loop of s to return, holdJoinLimit at most; one that never started has nothing to end.
func readEnds(s Stack) bool {
	started, ok := s.(*stack)
	if !ok || started.readEnded == nil {
		return true
	}
	select {
	case <-started.readEnded:
		return true
	case <-time.After(holdJoinLimit):
		return false
	}
}

// takeHeld starts t over the held device when a hold exists: t builds its stack over it and reads it only after
// Resume, and the device is not set up again. It reports whether a hold exists.
func takeHeld(t *Handler) (bool, error) {
	holding.Lock()
	defer holding.Unlock()
	h := holding.hold
	if h == nil {
		return false, nil
	}
	if h.device == nil || h.broken || h.current != nil {
		return true, errors.New("no held TUN device to take over")
	}
	if !proto.Equal(h.config, t.config) {
		return true, errors.New("the held TUN device has another configuration")
	}
	stack, err := t.newStack(h.device)
	if err != nil {
		return true, err
	}
	t.stack, t.tun, t.held, h.current = stack, h.device, h, t
	return true, nil
}
