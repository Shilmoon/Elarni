//go:build windows

package tun

import (
	"errors"
	"os"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/windows"
)

// A hold ends ReadPacket without ending the Wintun session: a reader that waits is woken by the session's read
// event, and none reaches the session until the hold lifts. The session, its event and the LUID stay; the DNS
// cache is flushed as Close does, and Close releases everything later.
func TestWindowsTunHoldKeepsTheSession(t *testing.T) {
	var flushes atomic.Int32
	saved := windowsDNSFlusher
	windowsDNSFlusher = &dnsCacheFlusher{flush: func() error { flushes.Add(1); return nil }}
	t.Cleanup(func() { windowsDNSFlusher = saved })
	event, err := windows.CreateEvent(nil, 0, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(event)
	device := &WindowsTun{options: &Config{DNS: []string{"198.51.100.1"}}, readWait: event}

	if err := device.interruptReads(); err != nil {
		t.Fatal(err)
	}
	if woken, _ := windows.WaitForSingleObject(event, 0); woken != windows.WAIT_OBJECT_0 {
		t.Fatal("a reader waiting for a packet was not woken")
	}
	// the session is none: a read that reached it would crash
	if _, err := device.ReadPacket(make([]byte, 1500)); err == nil || errors.Is(err, os.ErrClosed) {
		t.Fatal("a read during the hold: ", err)
	}
	if device.closed || device.readWait != event || flushes.Load() != 1 {
		t.Fatal("closed: ", device.closed, ", flushes: ", flushes.Load())
	}
	if err := device.resumeReads(); err != nil || device.interrupted.Load() {
		t.Fatal("the hold was not lifted: ", err)
	}
	if err := device.Close(); err != nil || !device.closed || flushes.Load() != 2 {
		t.Fatal("Close: ", err, ", flushes: ", flushes.Load())
	}
}
