package freezetest

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport/internet"
)

// Carrier is an outbound whose flows share a connection, with its server behind a Path.
type Carrier struct {
	*Path
	Open func() (net.Conn, error) // opens a flow to a Site
}

// slow is a byte Site does not answer.
const slow = 's'

// Site serves a flow: it echoes every byte but slow.
func Site(conn net.Conn) {
	defer conn.Close()
	b := make([]byte, 1)
	for {
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		if b[0] != slow {
			if _, err := conn.Write(b); err != nil {
				return
			}
		}
	}
}

// Times of the doubt in these checks, and within what time a new flow works after its carrier froze.
const (
	silence  = 200 * time.Millisecond
	patience = 400 * time.Millisecond
	bound    = 4 * time.Second
)

// Shorten makes the doubt take a fraction of a second until the test ends.
func Shorten(t *testing.T) { t.Cleanup(internet.SetCarrierDoubtTimes(silence, patience)) }

// Echoes writes a byte to conn and waits for it to come back, not much longer than within.
func Echoes(conn net.Conn, within time.Duration) error {
	timeout := time.After(within)
	step := make(chan error, 2)
	go func() {
		_, err := conn.Write([]byte{1})
		step <- err
		if err == nil {
			_, err = io.ReadFull(conn, make([]byte, 1))
			step <- err
		}
	}()
	for range 2 { // a gRPC flow must not be closed during a write
		select {
		case err := <-step:
			if err != nil {
				return err
			}
		case <-timeout:
			return errors.New("no echo")
		}
	}
	return nil
}

func (c *Carrier) open(t *testing.T) net.Conn {
	t.Helper()
	conn, err := c.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := Echoes(conn, bound); err != nil {
		t.Fatal(err)
	}
	return conn
}

// Works reports whether a new flow does, as an app's request that soon gives up.
func (c *Carrier) Works() bool {
	conn, err := c.Open()
	if err != nil {
		return false
	}
	defer conn.Close()
	return Echoes(conn, 250*time.Millisecond) == nil
}

// Try is Works for a flow that nobody waits for before the test ends. A dial that outlived the test read the times that
// the next one sets.
func (c *Carrier) Try() { c.flows.Go(func() { c.Works() }) }

func (c *Carrier) recovers(t *testing.T) {
	t.Helper()
	for start := time.Now(); time.Since(start) < bound; time.Sleep(10 * time.Millisecond) {
		if c.Works() {
			return
		}
	}
	t.Fatalf("no new flow worked for %v", bound)
}

// LeavesAFrozenCarrier checks that new flows go to another connection once theirs stopped passing packets, and that
// the frozen one stays open for its own flows, which go on when the path is back.
func (c *Carrier) LeavesAFrozenCarrier(t *testing.T) {
	Shorten(t)
	old := c.open(t)
	before := c.Connections()
	c.Freeze()
	c.recovers(t)
	if n := c.Connections() - before; n != 1 {
		t.Errorf("%d new connections, want 1", n)
	}
	c.Thaw()
	if err := Echoes(old, bound); err != nil {
		t.Errorf("a flow of the frozen connection did not go on once the path was back: %v", err)
	}
}

// KeepsTheCarrierOfASlowSite checks that a site which takes longer than the whole check costs no connection.
func (c *Carrier) KeepsTheCarrierOfASlowSite(t *testing.T) {
	Shorten(t)
	conn := c.open(t)
	before := c.Connections()
	for range 4 {
		if _, err := conn.Write([]byte{slow}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(silence + patience + 100*time.Millisecond)
	}
	c.recovers(t)
	if n := c.Connections() - before; n != 0 {
		t.Errorf("%d new connections, want none", n)
	}
	if err := Echoes(conn, bound); err != nil {
		t.Error(err)
	}
}

// OutlivesASilentServer checks that a server which is silent as a whole for a while sees at most dials new
// connections, and that flows work once it is back, also those from before.
func (c *Carrier) OutlivesASilentServer(t *testing.T, dials int) {
	Shorten(t)
	old := c.open(t)
	before := c.Connections()
	c.Silence()
	start := time.Now()
	for time.Since(start) < 3*time.Second {
		if c.Works() {
			t.Fatal("a flow worked on a silent path")
		}
	}
	if n := c.Connections() - before; n < 1 || n > dials {
		t.Errorf("%d new connections in %v of silence, want 1 to %d", n, time.Since(start).Round(time.Second), dials)
	}
	c.Thaw()
	c.recovers(t)
	if err := Echoes(old, bound); err != nil {
		t.Errorf("a flow from before the silence did not go on after it: %v", err)
	}
}
