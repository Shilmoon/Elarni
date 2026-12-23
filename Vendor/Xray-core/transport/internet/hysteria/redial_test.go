package hysteria

import (
	"context"
	gotls "crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/quicvarint"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

// A censor's rule cuts an address off after a burst of handshakes to it. A client whose server
// did not answer dialed again for every new flow at once; it now waits after each failed dial,
// longer after each one in a row.

// slack is how much later than its step a dial may start on a loaded machine.
const slack = 150 * time.Millisecond

// dialLog stands between a client and a server, records when each dial's first Initial packet
// arrives, and drops every datagram while cut. A dial is told by the connection ID its first
// Initial packet is sent to, which a client picks anew for each connection (a source port can
// come back); the ID the server gives the client later is not a new dial.
type dialLog struct {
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

func newDialLog(t *testing.T, server net.Addr) *dialLog {
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socket.Close() })
	l := &dialLog{PacketConn: socket}
	go func() {
		seen := map[string]bool{} // connection IDs of dials and those the server gave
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

func (l *dialLog) dials() []time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.starts)
}

// unanswered runs flows with the server silent and dials that soon give up. The dials after it, which must
// succeed, have their full time: a short limit for both ended the second kind too on a loaded machine.
func (l *dialLog) unanswered(flows func()) {
	defer func(d time.Duration) { dialTimeout = d }(dialTimeout)
	dialTimeout = 300 * time.Millisecond // enough for the first packet, which counts the dial
	l.cut.Store(true)
	defer l.cut.Store(false)
	flows()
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
		if err := flow(log.dest(), settings, 10*time.Second); err == nil || !strings.Contains(err.Error(), "auth failed") {
			t.Fatalf("a dial with a wrong password gave %v", err)
		}
		failed = append(failed, pooled(t, log.dest(), settings).backoff.LastFailure())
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
		if gap := starts[i].Sub(failed[i-1]); gap < step || gap > step+slack {
			t.Errorf("dial %d started %v after the failure before it, step %v", i+1, gap, step)
		}
	}
}

// A flow that comes while the client waits after a failed dial waits too, and then shares the
// one dial with every other such flow.
func TestFlowsDuringTheRedialWaitShareOneDial(t *testing.T) {
	step := 400 * time.Millisecond
	t.Cleanup(internet.SetRedialSteps(step))
	log := newDialLog(t, redialServer(t))
	settings := redialClient(t, "p")
	log.unanswered(func() {
		if err := flow(log.dest(), settings, 3*time.Second); err == nil {
			t.Fatal("dialed a server that never answers")
		}
	})
	failed := pooled(t, log.dest(), settings).backoff.LastFailure()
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
	if gap := starts[1].Sub(failed); gap < step || gap > step+slack {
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
	t.Cleanup(internet.SetRedialSteps(5 * time.Second))
	log := newDialLog(t, redialServer(t))
	settings := redialClient(t, "p")
	fail := func() {
		t.Helper()
		log.unanswered(func() {
			if err := flow(log.dest(), settings, 3*time.Second); err == nil {
				t.Fatal("dialed a server that never answers")
			}
		})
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
	steps := []time.Duration{300 * time.Millisecond, 900 * time.Millisecond}
	t.Cleanup(internet.SetRedialSteps(steps...))
	log := newDialLog(t, redialServer(t))
	settings := redialClient(t, "p")
	fail := func() time.Time {
		t.Helper()
		if err := flow(log.dest(), settings, 3*time.Second); err == nil {
			t.Fatal("dialed a server that never answers")
		}
		return pooled(t, log.dest(), settings).backoff.LastFailure()
	}
	log.unanswered(func() { fail() })
	if err := flow(log.dest(), settings, 3*time.Second); err != nil {
		t.Fatal(err)
	}
	current, _, _ := pooled(t, log.dest(), settings).state()
	current.CloseWithError(closeErrCodeOK, "") // the connection ends later on its own
	issued := time.Now()
	var failed time.Time
	log.unanswered(func() {
		failed = fail()
		// the next dial's own time starts when it does, not with the flow that waited for it
		if took, want := fail().Sub(failed), steps[0]+dialTimeout; took < want {
			t.Errorf("the dial after the next failure failed %v after it, want the step and its own time, %v", took, want)
		}
	})
	starts := log.dials()
	if len(starts) != 4 {
		t.Fatalf("4 flows made %d dials", len(starts))
	}
	if late := starts[2].Sub(issued); late > slack {
		t.Errorf("the dial after a lost connection started %v after its flow", late)
	}
	if gap := starts[3].Sub(failed); gap < steps[0] || gap > steps[0]+slack {
		t.Errorf("the dial after the next failure started %v after it, want the first step %v", gap, steps[0])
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

// redirect points the fresh dials of c, a pooled client, at dest with the password "p".
func redirect(c *client, dest xnet.Destination, sockopt *internet.SocketConfig) {
	c.dest, c.config, c.socketConfig = dest, &Config{Auth: "p"}, sockopt
	c.tlsConfig = (&tls.Config{ServerName: "localhost", AllowInsecure: true}).GetTLSConfig(tls.WithDestination(dest))
}

// firstFlowFails has a flow of c give up on its dial, which nobody answers, and waits until the dial failed,
// which starts the step.
func firstFlowFails(t *testing.T, c *client, log *dialLog) {
	t.Helper()
	log.unanswered(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		if stream, err := c.tcp(ctx); err == nil {
			stream.Close()
			t.Fatal("dialed a server that never answers")
		}
		for deadline := time.Now().Add(2 * time.Second); c.backoff.LastFailure().IsZero(); time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("the dial did not fail")
			}
		}
	})
}

// A flow during the wait after a failed dial first asks the connection from before a path
// change, whose check may wait for its verdict much longer than the step (here none comes while
// the test runs). It waited for that verdict past its deadline, while the step had ended and the
// server was back; it now joins the fresh dial when the step ends.
func TestStepEndInterruptsTheFallbackWait(t *testing.T) {
	t.Cleanup(internet.SetRedialSteps(100 * time.Millisecond))
	log := newDialLog(t, redialServer(t))
	c := pooledClient(t, newRelay(t, echoServer(t).Addr()))
	held, err := c.tcp(context.Background()) // the old connection stays for it
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	redirect(c, log.dest(), nil)
	current, _, _ := c.state()
	check := current.carrier()
	check.Probe = func() bool { <-current.Context().Done(); return false }
	check.Received = func() uint64 { return 0 }
	current.watch.Check(check, time.Hour) // it takes over the change below
	old := retired(t, c)
	firstFlowFails(t, c, log)
	// a flow that asks for the verdict to the end does so for probeBound and a second
	ctx, cancel := context.WithTimeout(context.Background(), probeBound+time.Second)
	defer cancel()
	stream, err := c.tcp(ctx)
	if err != nil {
		t.Fatalf("a flow during the wait did not take the fresh dial after the step: %v", err)
	}
	defer stream.Close()
	if n := old.streams.Load(); n != 1 {
		t.Fatalf("the flow went to the old connection (%d streams there, want the held one)", n)
	}
	if n := len(log.dials()); n != 2 {
		t.Errorf("%d dials, want the failed one and the one after the step", n)
	}
}

// The flows that wait for one step share the dial after it, also when that dial fails at once (a
// lookup that fails): each woke and looked again, and one that came after the dial had failed
// found the next step and waited through it until its deadline instead of getting the error.
func TestFlowsOfOneStepShareARetryThatFailsAtOnce(t *testing.T) {
	t.Cleanup(internet.SetRedialSteps(300*time.Millisecond, 5*time.Second))
	names := &failingNames{}
	base := internet.ContextWithSystemDialerFeatures(context.Background(), func() (dns.Client, outbound.Manager) { return names, nil })
	c := pooledClient(t, newRelay(t, echoServer(t).Addr()))
	c.lock <- struct{}{}
	c.current.close() // a client without a connection, whose dials go to a name with no address
	c.current = nil
	c.unlock()
	redirect(c, xnet.UDPDestination(xnet.DomainAddress("redial-fail.test"), 443), &internet.SocketConfig{DomainStrategy: internet.DomainStrategy_FORCE_IP})
	first, cancel := context.WithTimeout(base, time.Second)
	defer cancel()
	if stream, err := c.tcp(first); err == nil { // its lookup fails and starts the step
		stream.Close()
		t.Fatal("dialed a name that has no address")
	}
	results := make(chan error, 20)
	for range 20 {
		go func() {
			ctx, cancel := context.WithTimeout(base, 2*time.Second)
			defer cancel()
			stream, err := c.tcp(ctx)
			if err == nil {
				stream.Close()
			}
			results <- err
		}()
	}
	for range 20 {
		if err := <-results; err == nil || !strings.Contains(err.Error(), "no such name") {
			t.Errorf("a flow of the step gave %v, want the failed lookup", err)
		}
	}
	if n := names.asked.Load(); n != 2 {
		t.Errorf("%d lookups, want the first and the one after the step", n)
	}
}

// A flow that gave up starts no dial: the client's lock could be taken although the flow's
// context had ended, and the dial went out with nobody to take it.
func TestAFlowThatGaveUpStartsNoDial(t *testing.T) {
	log := newDialLog(t, redialServer(t))
	settings := redialClient(t, "p")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for range 50 {
		if _, err := Dial(ctx, log.dest(), settings); !errors.Is(err, context.Canceled) {
			t.Fatalf("a flow that gave up got %v", err)
		}
	}
	c := pooled(t, log.dest(), settings)
	c.lock <- struct{}{}
	d := c.dialing
	c.unlock()
	if d != nil {
		t.Fatal("a flow that gave up started a dial")
	}
}

// Teardown resets the step so waiting flows leave at once, even while closing a retired
// connection waits for a blocked send to drain. Holding the client lock across CloseWithError
// trapped the awakened waiter on the lock past its own deadline.
func TestTeardownWithBlockedSendsDoesNotBlockWaitingFlow(t *testing.T) {
	defer func(d time.Duration) { dialTimeout = d }(dialTimeout)
	dialTimeout = 100 * time.Millisecond
	t.Cleanup(internet.SetRedialSteps(5 * time.Second))
	r := newRelay(t, echoServer(t).Addr())
	c := failingDialsClient(t, r)
	release := r.holdSends(t)
	r.cut.Store(true)
	old := retired(t, c)
	old.Ping() // queue a write that blocks in gapSocket.WriteTo so CloseWithError waits on it
	first, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if stream, err := c.tcp(first); err == nil { // its dial fails and starts the step
		stream.Close()
		t.Fatal("dialed a server that never answers")
	}
	waiting := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		stream, err := c.tcp(ctx)
		if err == nil {
			stream.Close()
		}
		waiting <- err
	}()
	for deadline := time.Now().Add(time.Second); ; time.Sleep(5 * time.Millisecond) {
		c.lock <- struct{}{}
		ready := c.dialing != nil && c.dialing.waiters == 1
		c.unlock()
		if ready {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the flow did not register as a waiter for the step")
		}
	}
	cleanDone := make(chan struct{})
	go func() {
		c.clean(true)
		close(cleanDone)
	}()
	select {
	case err := <-waiting:
		if err == nil {
			t.Fatal("a waiting flow succeeded after teardown")
		}
	case <-time.After(400 * time.Millisecond):
		release()
		<-cleanDone
		t.Fatal("a waiting flow stayed blocked on the client lock while teardown closed a stalled connection")
	}
	release()
	<-cleanDone
}

// limitedEchoServer is echoServer capped at maxStreams concurrent bidirectional streams.
func limitedEchoServer(t *testing.T, maxStreams int64) *quic.Listener {
	certificate, _ := cert.MustGenerate(nil, cert.DNSNames("localhost"))
	certPEM, keyPEM := certificate.ToPEM()
	pair, err := gotls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := quic.ListenAddr("127.0.0.1:0", &gotls.Config{Certificates: []gotls.Certificate{pair}, NextProtos: []string{"h3"}}, &quic.Config{MaxIncomingStreams: maxStreams})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				for {
					stream, err := conn.AcceptStream(context.Background())
					if err != nil {
						return
					}
					go func() {
						if _, err := quicvarint.Read(quicvarint.NewReader(stream)); err == nil {
							io.Copy(stream, stream)
						}
						stream.Close()
					}()
				}
			}()
		}
	}()
	return listener
}

// A retired connection can answer its PING while all of its bidirectional stream credit is in
// use. Returning it before OpenStreamSync unregistered the waiters, so they stalled on the old
// connection past the end of the step with nobody left to start the fresh dial.
func TestFullRetiredConnectionDoesNotTrapWaitersPastTheStep(t *testing.T) {
	t.Cleanup(internet.SetRedialSteps(150 * time.Millisecond))
	r := newRelay(t, limitedEchoServer(t, 1).Addr())
	c := pooledClient(t, r)
	held, err := c.tcp(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if err := echoes(held); err != nil {
		t.Fatal(err)
	}
	log := newDialLog(t, redialServer(t))
	redirect(c, log.dest(), nil)
	old := retired(t, c)
	for deadline := time.Now().Add(2 * time.Second); !old.watch.Proven(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the retired connection did not answer its probe")
		}
	}
	firstFlowFails(t, c, log) // held keeps the old connection full
	results := make(chan error, 2)
	for range 2 {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			stream, err := c.tcp(ctx)
			if err == nil {
				stream.Close()
			}
			results <- err
		}()
	}
	for range 2 {
		if err := <-results; err != nil {
			t.Fatalf("a flow during the wait did not join the fresh dial after the step: %v", err)
		}
	}
	if n := old.streams.Load(); n != 1 {
		t.Errorf("the old connection has %d streams, want only the held one", n)
	}
	if n := len(log.dials()); n != 2 {
		t.Errorf("%d dials, want the failed one and one shared retry after the step", n)
	}
}
