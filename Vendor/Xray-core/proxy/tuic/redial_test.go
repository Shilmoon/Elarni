package tuic

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	quicgo "github.com/sagernet/quic-go"
	quic "github.com/sagernet/sing-quic/tuic"
	M "github.com/sagernet/sing/common/metadata"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport/internet"
	xTLS "github.com/xtls/xray-core/transport/internet/tls"
)

// A censor's rule cuts an address off after a burst of handshakes to it. A client whose server
// did not answer started a handshake for every new flow at once; it now waits after each failed
// handshake, longer after each one in a row.

// slack is how much later than its step a handshake may start on a loaded machine.
const slack = 150 * time.Millisecond

// handshakeLog stands between a client and a server, records when each handshake's first
// Initial packet arrives, and drops every datagram while cut. A handshake is told by the
// connection ID its first Initial packet is sent to, which a client picks anew for each
// connection (a source port can come back); the ID the server gives the client later is not a
// new handshake.
type handshakeLog struct {
	net.PacketConn
	cut    atomic.Bool
	mu     sync.Mutex
	starts []time.Time
}

// quicIDs returns the destination and source connection IDs of a QUIC long-header packet, and
// whether it is an Initial one.
func quicIDs(p []byte) (dcid, scid string, initial, ok bool) {
	if len(p) < 7 || p[0]&0x80 == 0 {
		return "", "", false, false
	}
	version := binary.BigEndian.Uint32(p[1:5])
	kind := p[0] & 0x30 >> 4
	n := int(p[5])
	if len(p) < 7+n || len(p) < 7+n+int(p[6+n]) {
		return "", "", false, false
	}
	return string(p[6 : 6+n]), string(p[7+n : 7+n+int(p[6+n])]), version == 1 && kind == 0 || version == 0x6b3343cf && kind == 1, true
}

func newHandshakeLog(t *testing.T, server net.Addr) *handshakeLog {
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socket.Close() })
	l := &handshakeLog{PacketConn: socket}
	go func() {
		seen := map[string]bool{} // connection IDs of handshakes and those the server gave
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
				if _, scid, _, ok := quicIDs(packet[:n]); ok {
					seen[scid] = true
				}
			} else {
				// a client's first Initial goes to an ID of its own choice, at least 8 bytes long
				if dcid, _, initial, ok := quicIDs(packet[:n]); ok && initial && len(dcid) >= 8 && !seen[dcid] {
					seen[dcid] = true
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

// comingClient is redialClient whose server has a name that names can fail to look up, and the context its
// flows run in. A handshake that must fail does so at once there, and those that must succeed keep their full
// time: a short limit for both ended the second kind too on a loaded machine.
func comingClient(t *testing.T, l *handshakeLog) (c *Client, names *switchableNames, base context.Context) {
	c = redialClient(t, l)
	c.config.Address = xnet.NewIPOrDomain(xnet.DomainAddress("redial-recover.test"))
	c.stream.SocketSettings = &internet.SocketConfig{DomainStrategy: internet.DomainStrategy_FORCE_IP}
	names = &switchableNames{ip: net.IPv4(127, 0, 0, 1)}
	return c, names, internet.ContextWithSystemDialerFeatures(context.Background(), func() (dns.Client, outbound.Manager) { return names, nil })
}

// redialFlow opens a TCP flow as Process does, within within, and checks that it echoes.
func redialFlow(c *Client, within time.Duration) error {
	return redialFlowIn(context.Background(), c, within)
}

func redialFlowIn(base context.Context, c *Client, within time.Duration) error {
	ctx, cancel := context.WithTimeout(base, within)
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

// lastFailure is when the failed handshake the next one waits after was recorded.
func (u *upstream) lastFailure() time.Time {
	return u.handshakes.LastFailure()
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
		failed = append(failed, c.currentUpstream().lastFailure())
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
		if gap := starts[i].Sub(failed[i-1]); gap < step || gap > step+slack {
			t.Errorf("handshake %d started %v after the failure before it, step %v", i+1, gap, step)
		}
		// its own time starts when it does, not with the flow that waited for it
		if took := failed[i].Sub(failed[i-1]); took < step+handshakeTimeout {
			t.Errorf("handshake %d failed %v after the one before it, want the step %v and its own time %v", i+1, took, step, handshakeTimeout)
		}
	}
}

// A flow that comes while the client waits after a failed handshake waits too, and then shares
// the one handshake with every other such flow.
func TestFlowsDuringTheHandshakeWaitShareOneHandshake(t *testing.T) {
	step := 400 * time.Millisecond
	t.Cleanup(internet.SetRedialSteps(step))
	log := newHandshakeLog(t, startService(t, echo{}))
	c, names, base := comingClient(t, log)
	names.fail.Store(true)
	if err := redialFlowIn(base, c, 3*time.Second); err == nil {
		t.Fatal("connected to a name that has no address")
	}
	failed := c.currentUpstream().lastFailure()
	names.fail.Store(false) // the server is back
	results := make(chan error, 3)
	for range 3 {
		go func() { results <- redialFlowIn(base, c, 3*time.Second) }()
	}
	for range 3 {
		if err := <-results; err != nil {
			t.Fatalf("a flow during the wait failed: %v", err)
		}
	}
	starts := log.handshakes()
	if len(starts) != 1 {
		t.Fatalf("3 flows during the wait made %d handshakes, want 1", len(starts))
	}
	if gap := starts[0].Sub(failed); gap < step || gap > step+slack {
		t.Errorf("the handshake started %v after the failure, step %v", gap, step)
	}
}

// A flow waits for the next handshake only until its own deadline. Once every flow that waited
// gave up, no handshake starts at the end of the step: it went to the server with nobody to
// take it.
func TestFlowStopsWaitingForTheHandshakeAtItsDeadline(t *testing.T) {
	step := 400 * time.Millisecond
	t.Cleanup(internet.SetRedialSteps(step))
	log := newHandshakeLog(t, startService(t, echo{}))
	c, names, base := comingClient(t, log)
	names.fail.Store(true)
	if err := redialFlowIn(base, c, 3*time.Second); err == nil {
		t.Fatal("connected to a name that has no address")
	}
	names.fail.Store(false)
	started := time.Now()
	err := redialFlowIn(base, c, 100*time.Millisecond)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a flow past its deadline gave %v", err)
	}
	if took := time.Since(started); took > time.Second {
		t.Errorf("the flow waited %v with a deadline of 100 ms", took)
	}
	time.Sleep(step + slack)
	if n := len(log.handshakes()); n != 0 {
		t.Fatalf("%d handshakes after the only waiting flow gave up, want none", n)
	}
	issued := time.Now()
	if err := redialFlowIn(base, c, 3*time.Second); err != nil {
		t.Fatal(err)
	}
	if starts := log.handshakes(); len(starts) != 1 || starts[0].Sub(issued) > slack {
		t.Errorf("the flow after the step did not start its handshake at once: %d handshakes", len(starts))
	}
}

// While the client waits after a failed handshake, a new flow that has a working connection
// from before a socket path change takes it at once. It waited for the step and a handshake
// that failed again, and one whose deadline ran out meanwhile got nothing.
func TestFlowsDuringTheHandshakeWaitTakeTheRetiredConnectionAtOnce(t *testing.T) {
	t.Cleanup(internet.SetRedialSteps(5 * time.Second))
	c := tuicClient(t, newRelay(t, startService(t, echo{})))
	flow, old := dialFlow(t, c)
	if err := echoes(flow); err != nil {
		t.Fatal(err)
	}
	newConnectionsGoNowhere(t, c)
	shortHandshakes(t)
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
	t.Cleanup(internet.SetRedialSteps(5 * time.Second))
	log := newHandshakeLog(t, startService(t, echo{}))
	c, names, base := comingClient(t, log)
	fail := func() {
		t.Helper()
		names.fail.Store(true)
		if err := redialFlowIn(base, c, 3*time.Second); err == nil {
			t.Fatal("connected to a name that has no address")
		}
		names.fail.Store(false)
	}

	fail()
	signalMove(t, c)
	issued := time.Now()
	if err := redialFlowIn(base, c, 3*time.Second); err != nil {
		t.Fatal(err)
	}
	if starts := log.handshakes(); len(starts) != 1 || starts[0].Sub(issued) > slack {
		t.Fatalf("the flow after a path change did not start its handshake at once: %d handshakes", len(starts))
	}

	time.Sleep(probeBound) // the next path change is not coalesced with the last
	signalMove(t, c)       // a fresh upstream
	fail()
	waiting := make(chan error, 1)
	go func() { waiting <- redialFlowIn(base, c, 3*time.Second) }()
	time.Sleep(100 * time.Millisecond) // the flow waits for the step
	if n := len(log.handshakes()); n != 1 {
		t.Fatalf("a flow after a failed handshake started one at once: %d handshakes", n)
	}
	time.Sleep(probeBound)
	changed := time.Now()
	movedOff(t, c) // the waiting flow may take a new upstream at once
	if err := redialFlowIn(base, c, 3*time.Second); err != nil {
		t.Fatalf("a flow after the path change failed: %v", err)
	}
	if err := <-waiting; err != nil {
		t.Fatalf("the waiting flow failed: %v", err)
	}
	if took := time.Since(changed); took > 2*time.Second {
		t.Errorf("the waiting flow went on %v after the path change", took)
	}
	if n := len(log.handshakes()); n != 2 {
		t.Errorf("the waiting flow and the one after the change made %d handshakes, want 1", n-1)
	}
}

// A handshake that succeeds ends the steps: the next failure waits the first step again.
func TestSuccessfulHandshakeEndsTheSteps(t *testing.T) {
	steps := []time.Duration{300 * time.Millisecond, 900 * time.Millisecond}
	t.Cleanup(internet.SetRedialSteps(steps...))
	log := newHandshakeLog(t, startService(t, echo{}))
	c, names, base := comingClient(t, log)
	fail := func() time.Time {
		t.Helper()
		names.fail.Store(true)
		if err := redialFlowIn(base, c, 3*time.Second); err == nil {
			t.Fatal("connected to a name that has no address")
		}
		names.fail.Store(false)
		return c.currentUpstream().lastFailure()
	}
	fail()
	if err := redialFlowIn(base, c, 3*time.Second); err != nil {
		t.Fatal(err)
	}
	// The connection ends later on its own; it stays while the flow on it still closes.
	u := c.currentUpstream()
	for deadline := time.Now().Add(5 * time.Second); len(u.sockets.open()) > 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the idle connection stayed open")
		}
		u.CloseIdleConnections()
	}
	issued := time.Now()
	third := fail()
	fourth := fail()
	if attempts, n := names.asked.Load(), len(log.handshakes()); attempts != 4 || n != 1 {
		t.Fatalf("4 flows made %d attempts and %d handshakes, want 4 and 1", attempts, n)
	}
	if late := third.Sub(issued); late > slack {
		t.Errorf("the attempt after a lost connection failed %v after its flow", late)
	}
	if gap := fourth.Sub(third); gap < steps[0] || gap > steps[0]+slack {
		t.Errorf("the attempt after the next failure came %v after it, want the first step %v", gap, steps[0])
	}
}

// failingNames is the core's DNS when every lookup fails at once; it counts them.
type failingNames struct{ asked atomic.Int32 }

func (*failingNames) Type() interface{} { return dns.ClientType() }
func (*failingNames) Start() error      { return nil }
func (*failingNames) Close() error      { return nil }
func (n *failingNames) LookupIP(string, dns.IPOption) ([]net.IP, uint32, error) {
	n.asked.Add(1)
	return nil, 0, errors.New("no such name")
}

// unresolvable is an outbound whose server name has no address, and the context its flows run
// in, whose core DNS counts the lookups.
func unresolvable(t *testing.T) (*Client, *failingNames, context.Context) {
	names := &failingNames{}
	c := &Client{config: &ClientConfig{Address: xnet.NewIPOrDomain(xnet.DomainAddress("redial-fail.test")), Port: 443, Uuid: userID[:], Password: "p", Heartbeat: int64(10 * time.Second)},
		stream: &internet.MemoryStreamConfig{SecuritySettings: &xTLS.Config{ServerName: "localhost", AllowInsecure: true},
			SocketSettings: &internet.SocketConfig{DomainStrategy: internet.DomainStrategy_FORCE_IP}}}
	t.Cleanup(func() { c.Close() })
	return c, names, internet.ContextWithSystemDialerFeatures(context.Background(), func() (dns.Client, outbound.Manager) { return names, nil })
}

// nameFlowWithin opens a TCP flow over c within within, in base.
func nameFlowWithin(c *Client, base context.Context, within time.Duration) error {
	ctx, cancel := context.WithTimeout(base, within)
	defer cancel()
	conn, err := c.dialTCP(ctx, noGateway{}, xnet.TCPDestination(xnet.LocalHostIP, 80))
	if err == nil {
		conn.Close()
	}
	return err
}

// A flow during the wait after a failed handshake first asks the connection from before a path
// change, whose check may wait for its verdict longer than the step (here none comes while the
// test runs). It waited for that verdict past its deadline, while the step had ended and the
// server was back; it now takes the fresh handshake when the step ends.
func TestStepEndInterruptsTheFallbackWait(t *testing.T) {
	t.Cleanup(internet.SetRedialSteps(150 * time.Millisecond))
	log := newHandshakeLog(t, startService(t, echo{}))
	c, names, base := comingClient(t, log)
	ctx, cancel := context.WithTimeout(base, 3*time.Second)
	defer cancel()
	flow, err := c.dialTCP(ctx, noGateway{}, xnet.TCPDestination(xnet.LocalHostIP, 80))
	if err != nil {
		t.Fatal(err)
	}
	defer flow.Close() // the old connection stays for it
	if err := echoes(flow); err != nil {
		t.Fatal(err)
	}
	for _, socket := range c.currentUpstream().sockets.open() {
		check := socket.carrier()
		check.Probe = func() bool { <-socket.quic.Load().Context().Done(); return false }
		check.Received = func() uint64 { return 0 }
		socket.watch.Check(check, time.Hour) // it takes over the change below
	}
	signalMove(t, c)
	names.fail.Store(true)
	if err := redialFlowIn(base, c, 50*time.Millisecond); err == nil { // its handshake fails and starts the step
		t.Fatal("connected to a name that has no address")
	}
	names.fail.Store(false)
	// a flow that asks for the verdict to the end does so for probeBound and a second
	if err := redialFlowIn(base, c, probeBound+time.Second); err != nil {
		t.Fatalf("a flow during the wait did not take the fresh handshake after the step: %v", err)
	}
	if n := len(log.handshakes()); n != 2 {
		t.Errorf("%d handshakes, want the first connection's and the one after the step", n)
	}
}

// The flows that wait for one step share the handshake after it, also when it fails at once (a
// lookup that fails): each got that error, not a wait through the next steps.
func TestFlowsOfOneStepShareARetryThatFailsAtOnce(t *testing.T) {
	t.Cleanup(internet.SetRedialSteps(300*time.Millisecond, 5*time.Second))
	c, names, base := unresolvable(t)
	if err := nameFlowWithin(c, base, 3*time.Second); err == nil {
		t.Fatal("connected to a name that has no address")
	}
	results := make(chan error, 3)
	for i := range 3 {
		go func() { results <- nameFlowWithin(c, base, 2500*time.Millisecond) }()
		if i < 2 {
			time.Sleep(50 * time.Millisecond) // they come at different times within the step
		}
	}
	for range 3 {
		if err := <-results; err == nil || !strings.Contains(err.Error(), "no such name") {
			t.Errorf("a flow of the step gave %v, want the failed lookup", err)
		}
	}
	if n := names.asked.Load(); n != 2 {
		t.Errorf("%d lookups, want the first and the one after the step", n)
	}
}

// Flows that come together start one handshake. When it fails at once, one that had found no
// wait running and came to sing-quic after the failure started another inside the next step.
func TestConcurrentFlowsMakeOneAttemptThatFailsAtOnce(t *testing.T) {
	t.Cleanup(internet.SetRedialSteps(5 * time.Second))
	c, names, base := unresolvable(t)
	var flows sync.WaitGroup
	for range 20 {
		flows.Go(func() {
			if err := nameFlowWithin(c, base, 300*time.Millisecond); err == nil {
				t.Error("connected to a name that has no address")
			}
		})
	}
	flows.Wait()
	if n := names.asked.Load(); n != 1 {
		t.Errorf("20 flows together made %d attempts, want 1", n)
	}
}

// A flow that gave up starts no handshake: sing-quic starts one for the upstream, which outlives
// the flow, whatever the flow's context.
func TestAFlowThatGaveUpStartsNoHandshake(t *testing.T) {
	c := tuicClient(t, newRelay(t, startService(t, echo{})))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	started := false
	err := c.open(ctx, noGateway{}, func(context.Context, *quic.Client) error { started = true; return nil })
	if !errors.Is(err, context.Canceled) || started {
		t.Fatalf("a flow that gave up gave %v and started a handshake: %v", err, started)
	}
}

// A 0-RTT dial returns before its server answered, and its result came later from a goroutine.
// When the connection ended first, sing-quic replaced it before that goroutine ran: the
// replacement skipped the step, and when it worked the old connection's failure then held new
// flows back behind a working connection.
func TestAnEarlyConnectionSettlesBeforeItsReplacement(t *testing.T) {
	t.Cleanup(internet.SetRedialSteps(5 * time.Second))
	var h handshakes
	if err := h.admit(); err != nil {
		t.Fatal(err)
	}
	answered := make(chan struct{})
	early, cancel := context.WithCancel(context.Background())
	h.settle(nil, answered, early) // a 0-RTT connection, the server has not answered yet
	if _, running := h.Step(); running {
		t.Fatal("a 0-RTT connection still in its handshake started a step")
	}
	cancel() // it ends unanswered; its replacement comes before the goroutine runs
	if err := h.admit(); !errors.Is(err, errRedialWait) {
		t.Fatalf("the replacement of a connection that ended unanswered was admitted: %v", err)
	}
	if !errors.Is(h.latest(), errEarlyEnded) {
		t.Fatalf("the flows refused meanwhile got %v", h.latest())
	}

	// The replaced connection's own result, when its goroutine gets to it, changes nothing.
	var g handshakes
	if err := g.admit(); err != nil {
		t.Fatal(err)
	}
	replaced := g.open
	g.settle(nil, make(chan struct{}), context.Background())
	if err := g.admit(); !errors.Is(err, errRedialWait) { // sing-quic gave it up unanswered
		t.Fatalf("the replacement of an unanswered connection was admitted: %v", err)
	}
	g.lateResult(replaced, nil) // it answered after all
	if _, running := g.Step(); !running {
		t.Fatal("the late answer of a replaced connection ended the step its failure started")
	}

	// An older connection's end does not override the result of the newer one.
	var k handshakes
	if err := k.admit(); err != nil {
		t.Fatal(err)
	}
	older := k.open
	answered = make(chan struct{})
	k.settle(nil, answered, context.Background())
	close(answered) // it answered: its replacement may come once it ends
	if err := k.admit(); err != nil {
		t.Fatalf("the replacement of a connection that answered was refused: %v", err)
	}
	k.settle(errors.New("refused"), nil, nil)
	k.lateResult(older, errEarlyEnded)
	k.lateResult(older, nil)
	if _, running := k.Step(); !running || !strings.Contains(k.latest().Error(), "refused") {
		t.Fatal("an older connection's result overrode the newer one's")
	}

	// One that the server's certificate ended was refused: the flows that wait take no retired connection.
	var r handshakes
	if err := r.admit(); err != nil {
		t.Fatal(err)
	}
	conn, end := context.WithCancelCause(context.Background())
	r.settle(nil, make(chan struct{}), conn)
	end(&quicgo.TransportError{ErrorCode: 0x100 + 42})
	if err := r.admit(); !errors.Is(err, errRedialWait) || !refused(r.latest()) {
		t.Fatalf("the replacement of a refused connection got %v, after %v", err, r.latest())
	}
}

// quic-go ends a connection's datagrams, upon which sing-quic replaces it, just before it publishes
// why the connection ended. A refusal that came that late was dropped, and the flows of the step
// took the retired connection.
func TestARefusalPublishedAfterTheReplacementCounts(t *testing.T) {
	t.Cleanup(internet.SetRedialSteps(5 * time.Second))
	c := tuicClient(t, newRelay(t, startService(t, echo{})))
	stream, old := dialFlow(t, c)
	if err := echoes(stream); err != nil {
		t.Fatal(err)
	}
	signalMove(t, c)
	for deadline := time.Now().Add(2*probeBound + time.Second); !old.any((*internet.CarrierWatch).Proven); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("healthy retired connection did not answer")
		}
	}
	u, err := c.initialize(context.Background(), noGateway{})
	if err != nil {
		t.Fatal(err)
	}
	h := u.handshakes
	if err := h.admit(); err != nil {
		t.Fatal(err)
	}
	early := h.open
	h.settle(nil, make(chan struct{}), context.Background()) // a 0-RTT connection, the server has not answered yet
	if err := h.admit(); !errors.Is(err, errRedialWait) {
		t.Fatalf("the replacement of a connection that ended unanswered was admitted: %v", err)
	}
	refusal := &quicgo.TransportError{ErrorCode: 0x100 + 42}
	h.lateResult(early, refusal)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	took := false
	if err := c.open(ctx, noGateway{}, func(context.Context, *quic.Client) error { took = true; return nil }); err == nil || took {
		t.Error("a flow after the refusal took the retired connection")
	}

	// It says nothing about a newer handshake.
	h.Reset()
	if err := h.admit(); err != nil {
		t.Fatal(err)
	}
	h.settle(errEarlyEnded, nil, nil)
	h.lateResult(early, refusal)
	if refused(h.latest()) {
		t.Error("an older connection's refusal overrode the newer one's result")
	}
}

// lateResult settles p as its goroutine does.
func (h *handshakes) lateResult(p *handshake, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.settleLocked(p, err)
}

// switchableNames fails lookups while fail is set, and returns ip otherwise.
type switchableNames struct {
	fail  atomic.Bool
	ip    net.IP
	asked atomic.Int32
}

func (*switchableNames) Type() interface{} { return dns.ClientType() }
func (*switchableNames) Start() error      { return nil }
func (*switchableNames) Close() error      { return nil }
func (n *switchableNames) LookupIP(string, dns.IPOption) ([]net.IP, uint32, error) {
	n.asked.Add(1)
	if n.fail.Load() {
		return nil, 0, errors.New("no such name")
	}
	return []net.IP{n.ip}, 60, nil
}

// A path change can retire an upstream whose UDP socket is open while its QUIC handshake is
// still pending; its watch can report Offline so fallback returns it even though sing-quic's
// offer must still wait for that handshake. If the new upstream's first attempt failed at once,
// a flow during its step must bound the retired DialConn/ListenPacket call by the step so it
// starts the retry when the step ends.
func TestStepEndInterruptsRetiredPendingHandshakeOffer(t *testing.T) {
	for _, kind := range []string{"tcp", "udp"} {
		t.Run(kind, func(t *testing.T) {
			defer func(d time.Duration) { handshakeTimeout = d }(handshakeTimeout)
			handshakeTimeout = 2 * time.Second
			t.Cleanup(internet.SetRedialSteps(150 * time.Millisecond))

			r := newRelay(t, startService(t, echo{}))
			offline(t, r)
			c := tuicClient(t, r)

			pendingCtx, cancelPending := context.WithCancel(context.Background())
			pendingDone := make(chan struct{})
			go func() {
				defer close(pendingDone)
				conn, err := c.dialTCP(pendingCtx, noGateway{}, xnet.TCPDestination(xnet.LocalHostIP, 80))
				if err == nil {
					conn.Close()
				}
			}()
			t.Cleanup(func() {
				cancelPending()
				c.Close()
				<-pendingDone
			})

			var old *upstream
			for deadline := time.Now().Add(time.Second); ; time.Sleep(5 * time.Millisecond) {
				if u := c.currentUpstream(); u != nil && len(u.sockets.open()) > 0 {
					old = u
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("the initial upstream did not open its UDP socket")
				}
			}

			// Retire old while its handshake is still pending; its watch marks it Offline.
			signalMove(t, c)
			for deadline := time.Now().Add(time.Second); !old.any((*internet.CarrierWatch).Offline); time.Sleep(5 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("the retired upstream did not report Offline")
				}
			}

			// Point new upstreams at a domain whose first lookup fails immediately, then recovers.
			log := newHandshakeLog(t, startService(t, echo{}))
			names := &switchableNames{ip: net.IPv4(127, 0, 0, 1)}
			names.fail.Store(true)
			c.config.Address = xnet.NewIPOrDomain(xnet.DomainAddress("redial-recover.test"))
			c.config.Port = uint32(log.LocalAddr().(*net.UDPAddr).Port)
			c.stream.SocketSettings = &internet.SocketConfig{DomainStrategy: internet.DomainStrategy_FORCE_IP}
			base := internet.ContextWithSystemDialerFeatures(context.Background(), func() (dns.Client, outbound.Manager) { return names, nil })

			if err := nameFlowWithin(c, base, 50*time.Millisecond); err == nil {
				t.Fatal("connected while lookup failed and the retired handshake was pending")
			}

			names.fail.Store(false) // the new path can now resolve and reach log
			ctx, cancel := context.WithTimeout(base, 500*time.Millisecond)
			defer cancel()
			if kind == "tcp" {
				conn, err := c.dialTCP(ctx, noGateway{}, xnet.TCPDestination(xnet.LocalHostIP, 80))
				if err != nil {
					t.Fatalf("TCP flow during the step did not fall through to the fresh upstream: %v", err)
				}
				defer conn.Close()
				if err := echoes(conn); err != nil {
					t.Fatalf("fresh TCP flow broke: %v", err)
				}
			} else {
				conn, err := c.listenUDP(ctx, noGateway{})
				if err != nil {
					t.Fatalf("UDP flow during the step did not fall through to the fresh upstream: %v", err)
				}
				conn.Close()
			}
			if n := len(log.handshakes()); n != 1 {
				t.Errorf("%d handshakes on the fresh upstream, want 1", n)
			}
		})
	}
}

// A caller context cancellation or short caller deadline during DialContext or tlsAdapter.dial
// must not settle as a server failure (no backoff step, no h.err overwrite), and a refused flow
// that sees a context error in latest() with no active step starts its own handshake.
func TestCallerContextErrorDoesNotSettleAsServerFailure(t *testing.T) {
	t.Cleanup(internet.SetRedialSteps(5 * time.Second))

	// 1. DialContext with a canceled context releases admission without starting a step.
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()

	h := &handshakes{}
	sd := &socketDialer{sockets: make(map[*ownedSocket]struct{}), handshakes: h}
	defer sd.Close()
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := sd.DialContext(canceled, "udp", M.SocksaddrFromNet(silent.LocalAddr())); !errors.Is(err, context.Canceled) {
		t.Fatalf("DialContext with canceled ctx returned %v, want context.Canceled", err)
	}
	if _, running := h.Step(); running {
		t.Fatal("canceled DialContext started a redial backoff step")
	}
	if got := h.latest(); !errors.Is(got, errRedialWait) {
		t.Fatalf("canceled DialContext stored %v in handshakes.err", got)
	}

	// 2. tlsAdapter.Dial with a caller deadline shorter than handshakeTimeout releases admission
	// without starting a step, so the next live flow is admitted immediately.
	h2 := &handshakes{}
	sd2 := &socketDialer{sockets: make(map[*ownedSocket]struct{}), handshakes: h2}
	defer sd2.Close()
	conn, err := sd2.DialContext(context.Background(), "udp", M.SocksaddrFromNet(silent.LocalAddr()))
	if err != nil {
		t.Fatal(err)
	}
	adapter := &tlsAdapter{
		config:     &tls.Config{ServerName: "localhost", InsecureSkipVerify: true, NextProtos: []string{"h3"}},
		timeout:    5 * time.Second,
		handshakes: h2,
	}
	shortCtx, cancelShort := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancelShort()
	if _, err := adapter.Dial(shortCtx, conn, &quicgo.Config{HandshakeIdleTimeout: 5 * time.Second}); err == nil {
		t.Fatal("tlsAdapter.Dial succeeded against silent server")
	}
	conn.Close()
	if _, running := h2.Step(); running {
		t.Fatal("caller deadline in tlsAdapter.Dial started a redial backoff step")
	}
	if got := h2.latest(); !errors.Is(got, errRedialWait) {
		t.Fatalf("caller deadline in tlsAdapter.Dial stored %v in handshakes.err", got)
	}
	if err := h2.admit(); err != nil {
		t.Fatalf("next flow after caller deadline was not admitted: %v", err)
	}
	h2.release()

	// 3. A real handshake timeout (caller ctx still alive) still counts as a server failure.
	conn2, err := sd2.DialContext(context.Background(), "udp", M.SocksaddrFromNet(silent.LocalAddr()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := adapter.Dial(context.Background(), conn2, &quicgo.Config{HandshakeIdleTimeout: 30 * time.Millisecond}); err == nil {
		t.Fatal("tlsAdapter.Dial succeeded against silent server")
	}
	conn2.Close()
	if _, running := h2.Step(); !running {
		t.Fatal("real server handshake timeout did not start a redial backoff step")
	}

	// 4. In open(), if a flow gets errRedialWait while latest() holds a context error and no step
	// is running, it retries and starts its own handshake on the live server.
	r := newRelay(t, startService(t, echo{}))
	c := tuicClient(t, r)
	u, err := c.initialize(context.Background(), noGateway{})
	if err != nil {
		t.Fatal(err)
	}
	u.handshakes.mu.Lock()
	u.handshakes.err = context.DeadlineExceeded
	u.handshakes.mu.Unlock()

	var attempts int
	var gotConn net.Conn
	ctx, cancelLive := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelLive()
	err = c.open(ctx, noGateway{}, func(ctx context.Context, client *quic.Client) error {
		attempts++
		if attempts == 1 {
			return errRedialWait
		}
		var dialErr error
		gotConn, dialErr = client.DialConn(ctx, M.ParseSocksaddr("127.0.0.1:80"))
		return dialErr
	})
	if err != nil {
		t.Fatalf("open did not retry when latest() was a context error: %v", err)
	}
	defer gotConn.Close()
	if attempts != 2 {
		t.Fatalf("open made %d attempts, want 2", attempts)
	}
	if err := echoes(gotConn); err != nil {
		t.Fatalf("flow after retry broke: %v", err)
	}
}
