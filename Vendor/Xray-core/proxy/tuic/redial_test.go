package tuic

import (
	"context"
	"errors"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	xTLS "github.com/xtls/xray-core/transport/internet/tls"
)

// A censor's rule cuts an address off after a burst of handshakes to it. A client whose server
// did not answer started a handshake for every new flow at once; it now waits after each failed
// handshake, longer after each one in a row.

// slack is how much later than its step a handshake may start on a loaded machine.
const slack = 150 * time.Millisecond

// handshakeLog stands between a client and a server, records when each handshake's first
// datagram arrives (each opens a socket of its own), and drops every datagram while cut.
type handshakeLog struct {
	net.PacketConn
	cut    atomic.Bool
	mu     sync.Mutex
	starts []time.Time
}

func newHandshakeLog(t *testing.T, server net.Addr) *handshakeLog {
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socket.Close() })
	l := &handshakeLog{PacketConn: socket}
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

func (l *handshakeLog) handshakes() []time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.starts)
}

// redialClient is the outbound with its server behind l.
func redialClient(t *testing.T, l *handshakeLog) *Client {
	at := l.LocalAddr().(*net.UDPAddr)
	c := &Client{config: &ClientConfig{Address: xnet.NewIPOrDomain(xnet.IPAddress(at.IP)), Port: uint32(at.Port), Uuid: userID[:], Password: "p", Heartbeat: int64(10 * time.Second)},
		stream: &internet.MemoryStreamConfig{SecuritySettings: &xTLS.Config{ServerName: "localhost", AllowInsecure: true}}}
	t.Cleanup(func() { c.Close() })
	return c
}

// redialFlow opens a TCP flow as Process does, within within, and checks that it echoes.
func redialFlow(c *Client, within time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	conn, err := c.dialTCP(ctx, noGateway{}, xnet.TCPDestination(xnet.LocalHostIP, 80))
	if err != nil {
		return err
	}
	defer conn.Close()
	return echoes(conn)
}

// movedOff sends the socket path signal and waits until new flows no longer get the upstream
// they got before.
func movedOff(t *testing.T, c *Client) {
	t.Helper()
	old := c.currentUpstream()
	internet.SocketPathChanged()
	for deadline := time.Now().Add(2 * time.Second); c.currentUpstream() == old; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the connection stayed in use for new flows after the socket path changed")
		}
	}
}

func (c *Client) currentUpstream() *upstream {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.current
}

// Each failed handshake holds the next one back by its step: 0.5, 1, 2, 4 and then 8 s in
// production. A handshake with no failure before it starts at once.
func TestHandshakesAfterFailuresWaitLongerEachTime(t *testing.T) {
	defer func(d time.Duration) { handshakeTimeout = d }(handshakeTimeout)
	handshakeTimeout = 150 * time.Millisecond
	steps := []time.Duration{100 * time.Millisecond, 300 * time.Millisecond, 500 * time.Millisecond}
	t.Cleanup(internet.SetRedialSteps(steps...))
	log := newHandshakeLog(t, startService(t, echo{}))
	c := redialClient(t, log)
	log.cut.Store(true)
	issued := time.Now()
	var failed []time.Time
	for range 5 {
		if err := redialFlow(c, 3*time.Second); err == nil {
			t.Fatal("connected to a server that never answers")
		}
		failed = append(failed, time.Now())
	}
	starts := log.handshakes()
	if len(starts) != 5 {
		t.Fatalf("5 flows made %d handshakes", len(starts))
	}
	if late := starts[0].Sub(issued); late > slack {
		t.Errorf("the first handshake started %v after its flow", late)
	}
	for i := 1; i < len(starts); i++ {
		step := steps[min(i-1, len(steps)-1)]
		if gap := starts[i].Sub(failed[i-1]); gap < step-10*time.Millisecond || gap > step+slack {
			t.Errorf("handshake %d started %v after the failure before it, step %v", i+1, gap, step)
		}
	}
}

// A flow that comes while the client waits after a failed handshake waits too, and then shares
// the one handshake with every other such flow; the handshake's own time starts when it does.
func TestFlowsDuringTheHandshakeWaitShareOneHandshake(t *testing.T) {
	defer func(d time.Duration) { handshakeTimeout = d }(handshakeTimeout)
	handshakeTimeout = 150 * time.Millisecond
	step := 400 * time.Millisecond // longer than the handshake's own time
	t.Cleanup(internet.SetRedialSteps(step))
	log := newHandshakeLog(t, startService(t, echo{}))
	c := redialClient(t, log)
	log.cut.Store(true)
	if err := redialFlow(c, 3*time.Second); err == nil {
		t.Fatal("connected to a server that never answers")
	}
	failed := time.Now()
	log.cut.Store(false) // the server is back
	results := make(chan error, 3)
	for range 3 {
		go func() { results <- redialFlow(c, 3*time.Second) }()
	}
	for range 3 {
		if err := <-results; err != nil {
			t.Fatalf("a flow during the wait failed: %v", err)
		}
	}
	starts := log.handshakes()
	if len(starts) != 2 {
		t.Fatalf("3 flows during the wait made %d handshakes, want 1", len(starts)-1)
	}
	if gap := starts[1].Sub(failed); gap < step-10*time.Millisecond || gap > step+slack {
		t.Errorf("the handshake started %v after the failure, step %v", gap, step)
	}
}

// A flow waits for the next handshake only until its own deadline. Once every flow that waited
// gave up, no handshake starts at the end of the step: it went to the server with nobody to
// take it.
func TestFlowStopsWaitingForTheHandshakeAtItsDeadline(t *testing.T) {
	defer func(d time.Duration) { handshakeTimeout = d }(handshakeTimeout)
	handshakeTimeout = 150 * time.Millisecond
	step := 400 * time.Millisecond
	t.Cleanup(internet.SetRedialSteps(step))
	log := newHandshakeLog(t, startService(t, echo{}))
	c := redialClient(t, log)
	log.cut.Store(true)
	if err := redialFlow(c, 3*time.Second); err == nil {
		t.Fatal("connected to a server that never answers")
	}
	log.cut.Store(false)
	started := time.Now()
	err := redialFlow(c, 100*time.Millisecond)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a flow past its deadline gave %v", err)
	}
	if took := time.Since(started); took > time.Second {
		t.Errorf("the flow waited %v with a deadline of 100 ms", took)
	}
	time.Sleep(step + slack)
	if n := len(log.handshakes()); n != 1 {
		t.Fatalf("%d handshakes after the only waiting flow gave up, want the failed one alone", n)
	}
	issued := time.Now()
	if err := redialFlow(c, 3*time.Second); err != nil {
		t.Fatal(err)
	}
	if starts := log.handshakes(); len(starts) != 2 || starts[1].Sub(issued) > slack {
		t.Errorf("the flow after the step did not start its handshake at once: %d handshakes", len(starts))
	}
}

// While the client waits after a failed handshake, a new flow that has a working connection
// from before a socket path change takes it at once. It waited for the step and a handshake
// that failed again, and one whose deadline ran out meanwhile got nothing.
func TestFlowsDuringTheHandshakeWaitTakeTheRetiredConnectionAtOnce(t *testing.T) {
	defer func(d time.Duration) { handshakeTimeout = d }(handshakeTimeout)
	handshakeTimeout = 300 * time.Millisecond
	t.Cleanup(internet.SetRedialSteps(5 * time.Second))
	c := tuicClient(t, newRelay(t, startService(t, echo{})))
	flow, old := dialFlow(t, c)
	if err := echoes(flow); err != nil {
		t.Fatal(err)
	}
	newConnectionsGoNowhere(t, c)
	signalMove(t, c)
	first, err := newFlow(c) // the new connection's handshake fails, the old connection takes it
	if err != nil {
		t.Fatalf("a new flow failed while the old connection still answered: %v", err)
	}
	defer first.Close()
	for _, within := range []time.Duration{3 * time.Second, 100 * time.Millisecond} {
		ctx, cancel := context.WithTimeout(context.Background(), within)
		started := time.Now()
		fresh, err := c.dialTCP(ctx, noGateway{}, xnet.TCPDestination(xnet.LocalHostIP, 80))
		took := time.Since(started)
		cancel()
		if err != nil {
			t.Fatalf("a flow with a deadline of %v during the wait failed: %v", within, err)
		}
		defer fresh.Close()
		if took > slack {
			t.Errorf("a flow with a deadline of %v during the wait took %v", within, took)
		}
		if err := echoes(fresh); err != nil {
			t.Fatalf("a flow on the old connection broke: %v", err)
		}
	}
	if current := c.currentUpstream(); current == nil || len(current.sockets.open()) != 0 {
		t.Error("a flow during the wait started a handshake")
	}
	if len(old.sockets.open()) == 0 {
		t.Fatal("the old connection closed")
	}
}

// On another network the server may answer at once: a socket path change ends the wait, for the
// next flow and for one already waiting, which shares its handshake with the flows after the
// change.
func TestPathChangeEndsTheHandshakeWait(t *testing.T) {
	defer func(d time.Duration) { handshakeTimeout = d }(handshakeTimeout)
	handshakeTimeout = 150 * time.Millisecond
	t.Cleanup(internet.SetRedialSteps(5 * time.Second))
	log := newHandshakeLog(t, startService(t, echo{}))
	c := redialClient(t, log)
	fail := func() {
		t.Helper()
		log.cut.Store(true)
		if err := redialFlow(c, 3*time.Second); err == nil {
			t.Fatal("connected to a server that never answers")
		}
		log.cut.Store(false)
	}

	fail()
	signalMove(t, c)
	issued := time.Now()
	if err := redialFlow(c, 3*time.Second); err != nil {
		t.Fatal(err)
	}
	if starts := log.handshakes(); len(starts) != 2 || starts[1].Sub(issued) > slack {
		t.Fatalf("the flow after a path change did not start its handshake at once: %d handshakes", len(starts))
	}

	time.Sleep(probeBound) // the next path change is not coalesced with the last
	signalMove(t, c)       // a fresh upstream
	fail()
	waiting := make(chan error, 1)
	go func() { waiting <- redialFlow(c, 3*time.Second) }()
	time.Sleep(100 * time.Millisecond) // the flow waits for the step
	if n := len(log.handshakes()); n != 3 {
		t.Fatalf("a flow after a failed handshake started one at once: %d handshakes", n)
	}
	time.Sleep(probeBound)
	changed := time.Now()
	movedOff(t, c) // the waiting flow may take a new upstream at once
	if err := redialFlow(c, 3*time.Second); err != nil {
		t.Fatalf("a flow after the path change failed: %v", err)
	}
	if err := <-waiting; err != nil {
		t.Fatalf("the waiting flow failed: %v", err)
	}
	if took := time.Since(changed); took > 2*time.Second {
		t.Errorf("the waiting flow went on %v after the path change", took)
	}
	if n := len(log.handshakes()); n != 4 {
		t.Errorf("the waiting flow and the one after the change made %d handshakes, want 1", n-3)
	}
}

// A handshake that succeeds ends the steps: the next failure waits the first step again.
func TestSuccessfulHandshakeEndsTheSteps(t *testing.T) {
	defer func(d time.Duration) { handshakeTimeout = d }(handshakeTimeout)
	handshakeTimeout = 150 * time.Millisecond
	steps := []time.Duration{300 * time.Millisecond, 900 * time.Millisecond}
	t.Cleanup(internet.SetRedialSteps(steps...))
	log := newHandshakeLog(t, startService(t, echo{}))
	c := redialClient(t, log)
	log.cut.Store(true)
	if err := redialFlow(c, 3*time.Second); err == nil {
		t.Fatal("connected to a server that never answers")
	}
	log.cut.Store(false)
	if err := redialFlow(c, 3*time.Second); err != nil {
		t.Fatal(err)
	}
	c.currentUpstream().CloseIdleConnections() // the connection ends later on its own
	log.cut.Store(true)
	issued := time.Now()
	if err := redialFlow(c, 3*time.Second); err == nil {
		t.Fatal("connected to a server that never answers")
	}
	failed := time.Now()
	if err := redialFlow(c, 3*time.Second); err == nil {
		t.Fatal("connected to a server that never answers")
	}
	starts := log.handshakes()
	if len(starts) != 4 {
		t.Fatalf("4 flows made %d handshakes", len(starts))
	}
	if late := starts[2].Sub(issued); late > slack {
		t.Errorf("the handshake after a lost connection started %v after its flow", late)
	}
	if gap := starts[3].Sub(failed); gap < steps[0]-10*time.Millisecond || gap > steps[0]+slack {
		t.Errorf("the handshake after the next failure started %v after it, want the first step %v", gap, steps[0])
	}
}
