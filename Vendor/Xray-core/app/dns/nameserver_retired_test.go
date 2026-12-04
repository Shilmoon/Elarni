package dns

import (
	"runtime"
	"testing"
	"time"
	"weak"
)

// Elarni: what a name server retired for a grace closes with the name server, not when the grace
// has passed: until then it held the whole core that closed.
func TestWhatANameServerRetiredClosesWithIt(t *testing.T) {
	var held retired
	closed := map[string]int{}
	held.after(time.Hour, func() { closed["waiting"]++ })
	done := make(chan struct{})
	held.after(time.Millisecond, func() { close(done) })
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("what was retired did not close after its grace")
	}
	if closed["waiting"] != 0 {
		t.Fatal("what was retired closed before its grace and before the name server")
	}
	held.closeNow()
	if closed["waiting"] != 1 {
		t.Fatalf("the name server closed, and what it retired closed %d times", closed["waiting"])
	}
	held.after(time.Hour, func() { closed["late"]++ })
	if closed["late"] != 1 {
		t.Fatal("what a closed name server retired stays open")
	}
	held.closeNow()
	if closed["waiting"] != 1 || closed["late"] != 1 {
		t.Fatalf("closed again: %v", closed)
	}
}

// The runtime keeps the function of a timer that was stopped until the timer's deadline, among
// enough timers that are due later: a name server that closed must not be held through it for
// the grace, which is the whole core it belonged to.
func TestWhatANameServerRetiredIsNotHeldByItsStoppedTimer(t *testing.T) {
	for range 256 {
		defer time.AfterFunc(time.Hour, func() {}).Stop()
	}
	var held retired
	retire := func() weak.Pointer[[1 << 20]byte] {
		connection := new([1 << 20]byte)
		held.after(time.Hour, func() { connection[0]++ })
		return weak.Make(connection)
	}
	connection := retire()
	held.closeNow()
	deadline := time.Now().Add(3 * time.Second)
	for connection.Value() != nil {
		if time.Now().After(deadline) {
			t.Fatal("what a closed name server retired is still held")
		}
		runtime.GC()
		time.Sleep(10 * time.Millisecond)
	}
}
