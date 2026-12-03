package hysteria

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

// A censor's rule cuts an address off after a burst of handshakes to it. A client whose server
// did not answer dialed again for every new flow at once; it now waits after each failed dial,
// longer after each one in a row.

// slack is how much later than its step a dial may start on a loaded machine.
const slack = 150 * time.Millisecond

// dialLog stands between a client and a server, records when each dial's first datagram
// arrives (each dial opens a socket of its own), and drops every datagram while cut.
type dialLog struct {
	net.PacketConn
	cut    atomic.Bool
	mu     sync.Mutex
	starts []time.Time
}

func newDialLog(t *testing.T, server net.Addr) *dialLog {
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socket.Close() })
	l := &dialLog{PacketConn: socket}
	go func() {
		seen := map[string]bool{}
		var client net.Addr
		packet := make([]byte, 65535)
		for {
			n, from, err := socket.ReadFrom(packet)
			if err != nil {
				return
			}
			to := server
			if from.String() == server.String() {
				to = client
			} else {
				if !seen[from.String()] {
					seen[from.String()] = true
					l.mu.Lock()
					l.starts = append(l.starts, time.Now())
					l.mu.Unlock()
				}
				client = from
			}
			if !l.cut.Load() && to != nil {
				socket.WriteTo(packet[:n], to)
			}
		}
	}()
	return l
}

func (l *dialLog) dials() []time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.starts)
}

func (l *dialLog) dest() xnet.Destination {
	return xnet.UDPDestination(xnet.LocalHostIP, xnet.Port(l.LocalAddr().(*net.UDPAddr).Port))
}

// redialServer runs a Hysteria server on loopback whose password is "p".
func redialServer(t *testing.T) net.Addr {
	listener, err := Listen(context.Background(), xnet.LocalHostIP, 0, &internet.MemoryStreamConfig{
		ProtocolName:     protocolName,
		ProtocolSettings: &Config{Auth: "p"},
		SecuritySettings: &tls.Config{Certificate: []*tls.Certificate{serverCertificate()}},
	}, func(conn stat.Connection) { conn.Close() })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	return listener.Addr()
}

// redialClient is a stream config of its own, so its dials go through one client of the pool.
func redialClient(t *testing.T, password string) *internet.MemoryStreamConfig {
	settings := &internet.MemoryStreamConfig{ProtocolName: protocolName, ProtocolSettings: &Config{Auth: password},
		SecuritySettings: &tls.Config{ServerName: "localhost", AllowInsecure: true}}
	t.Cleanup(func() { internet.ReleaseTransport(settings) })
	return settings
}

// flow opens a stream as a new flow does, within within.
func flow(dest xnet.Destination, settings *internet.MemoryStreamConfig, within time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	conn, err := Dial(ctx, dest, settings)
	if err == nil {
		conn.Close()
	}
	return err
}

func pooled(t *testing.T, dest xnet.Destination, settings *internet.MemoryStreamConfig) *client {
	manager.RLock()
	defer manager.RUnlock()
	c := manager.m[dialerConf{dest, settings}]
	if c == nil {
		t.Fatal("the dial left no client in the pool")
	}
	return c
}

// Each failed dial, a refused password too, holds the next one back by its step: 0.5, 1, 2, 4
// and then 8 s in production. A dial with no failure before it starts at once.
func TestRedialsAfterFailedDialsWaitLongerEachTime(t *testing.T) {
	steps := []time.Duration{100 * time.Millisecond, 300 * time.Millisecond, 500 * time.Millisecond}
	t.Cleanup(internet.SetRedialSteps(steps...))
	log := newDialLog(t, redialServer(t))
	settings := redialClient(t, "wrong")
	issued := time.Now()
	var failed []time.Time
	for range 5 {
		if err := flow(log.dest(), settings, 3*time.Second); err == nil || !strings.Contains(err.Error(), "auth failed") {
			t.Fatalf("a dial with a wrong password gave %v", err)
		}
		failed = append(failed, time.Now())
	}
	starts := log.dials()
	if len(starts) != 5 {
		t.Fatalf("5 flows made %d dials", len(starts))
	}
	if late := starts[0].Sub(issued); late > slack {
		t.Errorf("the first dial started %v after its flow", late)
	}
	for i := 1; i < len(starts); i++ {
		step := steps[min(i-1, len(steps)-1)]
		if gap := starts[i].Sub(failed[i-1]); gap < step-10*time.Millisecond || gap > step+slack {
			t.Errorf("dial %d started %v after the failure before it, step %v", i+1, gap, step)
		}
	}
}

// A flow that comes while the client waits after a failed dial waits too, and then shares the
// one dial with every other such flow; the dial's own time starts when it does.
func TestFlowsDuringTheRedialWaitShareOneDial(t *testing.T) {
	defer func(d time.Duration) { dialTimeout = d }(dialTimeout)
	dialTimeout = 200 * time.Millisecond
	step := 400 * time.Millisecond // longer than the dial's own time
	t.Cleanup(internet.SetRedialSteps(step))
	log := newDialLog(t, redialServer(t))
	settings := redialClient(t, "p")
	log.cut.Store(true)
	if err := flow(log.dest(), settings, 3*time.Second); err == nil {
		t.Fatal("dialed a server that never answers")
	}
	failed := time.Now()
	log.cut.Store(false) // the server is back
	results := make(chan error, 3)
	for range 3 {
		go func() { results <- flow(log.dest(), settings, 3*time.Second) }()
	}
	for range 3 {
		if err := <-results; err != nil {
			t.Fatalf("a flow during the wait failed: %v", err)
		}
	}
	starts := log.dials()
	if len(starts) != 2 {
		t.Fatalf("3 flows during the wait made %d dials, want 1", len(starts)-1)
	}
	if gap := starts[1].Sub(failed); gap < step-10*time.Millisecond || gap > step+slack {
		t.Errorf("the dial started %v after the failure, step %v", gap, step)
	}
}

// A flow waits for the next dial only until its own deadline. Once every flow that waited gave
// up, no dial starts at the end of the step: it went to the server with nobody to take it.
func TestFlowStopsWaitingForTheRedialAtItsDeadline(t *testing.T) {
	step := 400 * time.Millisecond
	t.Cleanup(internet.SetRedialSteps(step))
	log := newDialLog(t, redialServer(t))
	settings := redialClient(t, "wrong")
	if err := flow(log.dest(), settings, 3*time.Second); err == nil {
		t.Fatal("a wrong password was accepted")
	}
	started := time.Now()
	err := flow(log.dest(), settings, 100*time.Millisecond)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a flow past its deadline gave %v", err)
	}
	if took := time.Since(started); took > time.Second {
		t.Errorf("the flow waited %v with a deadline of 100 ms", took)
	}
	time.Sleep(step + slack)
	if n := len(log.dials()); n != 1 {
		t.Fatalf("%d dials after the only waiting flow gave up, want the failed one alone", n)
	}
	issued := time.Now()
	if err := flow(log.dest(), settings, 3*time.Second); err == nil {
		t.Fatal("a wrong password was accepted")
	}
	if starts := log.dials(); len(starts) != 2 || starts[1].Sub(issued) > slack {
		t.Errorf("the flow after the step did not dial at once: %d dials", len(starts))
	}
}

// While the client waits after a failed dial, a new flow that has a working connection from
// before a socket path change takes it at once. It waited for the step and a dial that failed
// again, and one whose deadline ran out meanwhile got nothing.
func TestFlowsDuringTheRedialWaitTakeTheRetiredConnectionAtOnce(t *testing.T) {
	defer func(d time.Duration) { dialTimeout = d }(dialTimeout)
	dialTimeout = 300 * time.Millisecond
	t.Cleanup(internet.SetRedialSteps(5 * time.Second))
	c := failingDialsClient(t, newRelay(t, echoServer(t).Addr()))
	old := retired(t, c)
	first, err := c.tcp(context.Background()) // the fresh dial fails, the old connection takes it
	if err != nil {
		t.Fatalf("a new stream failed while the old connection still answered: %v", err)
	}
	defer first.Close()
	for i, within := range []time.Duration{3 * time.Second, 100 * time.Millisecond} {
		ctx, cancel := context.WithTimeout(context.Background(), within)
		started := time.Now()
		stream, err := c.tcp(ctx)
		took := time.Since(started)
		cancel()
		if err != nil {
			t.Fatalf("a flow with a deadline of %v during the wait failed: %v", within, err)
		}
		defer stream.Close()
		if took > slack {
			t.Errorf("a flow with a deadline of %v during the wait took %v", within, took)
		}
		if err := echoes(stream); err != nil {
			t.Fatalf("a stream on the old connection broke: %v", err)
		}
		if n := old.streams.Load(); n != int32(i+2) {
			t.Fatalf("the streams during the wait are not on the old connection (%d there)", n)
		}
	}
}

// On another network the server may answer at once: a socket path change ends the wait, for the
// next flow and for one already waiting, which shares its dial with the flows after the change.
func TestPathChangeEndsTheRedialWait(t *testing.T) {
	defer func(d time.Duration) { dialTimeout = d }(dialTimeout)
	dialTimeout = 200 * time.Millisecond
	t.Cleanup(internet.SetRedialSteps(5 * time.Second))
	log := newDialLog(t, redialServer(t))
	settings := redialClient(t, "p")
	fail := func() {
		t.Helper()
		log.cut.Store(true)
		if err := flow(log.dest(), settings, 3*time.Second); err == nil {
			t.Fatal("dialed a server that never answers")
		}
		log.cut.Store(false)
	}
	moved := func(c *client) {
		t.Helper()
		_, _, before := c.state()
		internet.SocketPathChanged()
		for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			if _, _, moves := c.state(); moves > before {
				return
			}
			if time.Now().After(deadline) {
				t.Fatal("the client did not see the socket path change")
			}
		}
	}

	fail()
	c := pooled(t, log.dest(), settings)
	moved(c)
	issued := time.Now()
	if err := flow(log.dest(), settings, 3*time.Second); err != nil {
		t.Fatal(err)
	}
	if starts := log.dials(); len(starts) != 2 || starts[1].Sub(issued) > slack {
		t.Fatalf("the flow after a path change did not dial at once: %d dials", len(starts))
	}

	current, _, _ := c.state()
	current.CloseWithError(closeErrCodeOK, "")
	fail()
	waiting := make(chan error, 1)
	go func() { waiting <- flow(log.dest(), settings, 3*time.Second) }()
	time.Sleep(100 * time.Millisecond) // the flow waits for the step
	if n := len(log.dials()); n != 3 {
		t.Fatalf("a flow after a failed dial dialed at once: %d dials", n)
	}
	changed := time.Now()
	moved(c)
	if err := flow(log.dest(), settings, 3*time.Second); err != nil {
		t.Fatalf("a flow after the path change failed: %v", err)
	}
	if err := <-waiting; err != nil {
		t.Fatalf("the waiting flow failed: %v", err)
	}
	if took := time.Since(changed); took > 2*time.Second {
		t.Errorf("the waiting flow went on %v after the path change", took)
	}
	if n := len(log.dials()); n != 4 {
		t.Errorf("the waiting flow and the one after the change made %d dials, want 1", n-3)
	}
}

// A dial that succeeds ends the steps: the next failure waits the first step again.
func TestSuccessfulDialEndsTheRedialSteps(t *testing.T) {
	defer func(d time.Duration) { dialTimeout = d }(dialTimeout)
	dialTimeout = 150 * time.Millisecond
	steps := []time.Duration{300 * time.Millisecond, 900 * time.Millisecond}
	t.Cleanup(internet.SetRedialSteps(steps...))
	log := newDialLog(t, redialServer(t))
	settings := redialClient(t, "p")
	log.cut.Store(true)
	if err := flow(log.dest(), settings, 3*time.Second); err == nil {
		t.Fatal("dialed a server that never answers")
	}
	log.cut.Store(false)
	if err := flow(log.dest(), settings, 3*time.Second); err != nil {
		t.Fatal(err)
	}
	current, _, _ := pooled(t, log.dest(), settings).state()
	current.CloseWithError(closeErrCodeOK, "") // the connection ends later on its own
	log.cut.Store(true)
	issued := time.Now()
	if err := flow(log.dest(), settings, 3*time.Second); err == nil {
		t.Fatal("dialed a server that never answers")
	}
	failed := time.Now()
	if err := flow(log.dest(), settings, 3*time.Second); err == nil {
		t.Fatal("dialed a server that never answers")
	}
	starts := log.dials()
	if len(starts) != 4 {
		t.Fatalf("4 flows made %d dials", len(starts))
	}
	if late := starts[2].Sub(issued); late > slack {
		t.Errorf("the dial after a lost connection started %v after its flow", late)
	}
	if gap := starts[3].Sub(failed); gap < steps[0]-10*time.Millisecond || gap > steps[0]+slack {
		t.Errorf("the dial after the next failure started %v after it, want the first step %v", gap, steps[0])
	}
}
