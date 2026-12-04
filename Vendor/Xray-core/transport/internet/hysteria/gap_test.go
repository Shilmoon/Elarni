package hysteria

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// testGrace shortens quic-go's network-change grace so the gap test does not sleep through the
// 5 s production grace; gapLength outlasts both testGrace and probeBound.
const (
	testGrace = 200 * time.Millisecond
	gapLength = 700 * time.Millisecond
)

// openEchoing opens a stream on c and checks that it echoes.
func openEchoing(t *testing.T, c *client) stat.Connection {
	t.Helper()
	stream, err := c.tcp(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stream.Close() })
	if err := echoes(stream); err != nil {
		t.Fatal(err)
	}
	return stream
}

// echoesAgain checks that stream echoes within bound: after a gap, lost packets come back with the path.
func echoesAgain(stream stat.Connection, bound time.Duration) error {
	stream.SetDeadline(time.Now().Add(bound))
	if _, err := stream.Write([]byte{2}); err != nil {
		return err
	}
	_, err := io.ReadFull(stream, make([]byte, 1))
	return err
}

// Wi-Fi gone, mobile data not up yet: for a few seconds no route leads anywhere. The QUIC connection would
// carry on once the next network is up (its socket follows the routes), but its check heard nothing and
// closed it, and past five seconds of failed sends quic-go closed it too, ending every flow on it.
func TestCarrierSurvivesAGapWithoutARoute(t *testing.T) {
	t.Cleanup(quic.SetNetworkChangeGraceForTest(testGrace))
	r := newRelay(t, echoServer(t).Addr())
	c := pooledClient(t, r)
	stream := openEchoing(t, c)
	r.gap(true)
	old := retired(t, c)
	// Trigger sends both before and after testGrace so quic-go's send-error hold is exercised.
	old.Ping()
	select {
	case <-old.Context().Done():
		t.Fatal("a connection waiting for a network was closed before grace")
	case <-time.After(testGrace + 100*time.Millisecond):
	}
	old.Ping()
	select {
	case <-old.Context().Done():
		t.Fatal("a connection waiting for a network was closed during the gap")
	case <-time.After(gapLength - (testGrace + 100*time.Millisecond)):
	}
	r.gap(false)
	if err := echoesAgain(stream, 5*time.Second); err != nil {
		t.Fatalf("a stream did not go on after the gap: %v", err)
	}
	if !old.active() {
		t.Fatal("the connection was replaced")
	}
}

// The route comes back before the path carries anything (the new network's first moments): the check
// gives it a whole answer window from then, not what was left of one started before the gap.
func TestRestorationGetsAFreshAnswerWindow(t *testing.T) {
	r := newRelay(t, echoServer(t).Addr())
	c := pooledClient(t, r)
	stream := openEchoing(t, c)
	r.gap(true)
	old := retired(t, c)
	time.Sleep(2 * probeBound)
	r.offline.Store(false) // a route again, nothing delivered yet
	time.Sleep(probeBound * 6 / 10)
	r.cut.Store(false)
	time.Sleep(probeBound)
	if !old.active() {
		t.Fatal("a connection whose path came back was closed")
	}
	if err := echoesAgain(stream, 5*time.Second); err != nil {
		t.Fatalf("a stream did not go on after the gap: %v", err)
	}
}

// A connection that answered after one change was never checked again: when a later change left it on a
// dead path, its streams waited for the idle timeout.
func TestALaterChangeRechecksACarrierThatAnsweredBefore(t *testing.T) {
	r := newRelay(t, echoServer(t).Addr())
	c := pooledClient(t, r)
	openEchoing(t, c)
	old := retired(t, c)
	time.Sleep(3 * probeBound) // it answered
	if !old.active() {
		t.Fatal("a connection that answered was closed")
	}
	r.cut.Store(true)
	internet.SocketPathChanged()
	select {
	case <-old.Context().Done():
	case <-time.After(2*probeBound + time.Second):
		t.Fatal("a retired connection left on a dead path by a later change stayed open")
	}
}

// A fresh dial can fail early (no answer within its bound, an ICMP error) while the old connection's
// check still runs on a path that is there but dead: new streams were handed to that connection and hung.
func TestFallbackWaitsForTheVerdictOfACheckingCarrier(t *testing.T) {
	defer func(d time.Duration) { dialTimeout = d }(dialTimeout)
	dialTimeout = probeBound * 6 / 10
	r := newRelay(t, echoServer(t).Addr())
	c := failingDialsClient(t, r)
	r.cut.Store(true)
	retired(t, c)
	started := time.Now()
	if stream, err := c.tcp(context.Background()); err == nil {
		stream.Close()
		t.Fatal("a new stream went to a connection whose path is dead")
	}
	if elapsed := time.Since(started); elapsed > dialTimeout+probeBound+time.Second {
		t.Errorf("a new stream took %v to fail", elapsed)
	}
}

// Step 2's benefit, kept: in the gap a fresh dial cannot get through, and a new stream waits on the old
// connection, which goes on with the next network.
func TestFallbackUsesAnOfflineCarrier(t *testing.T) {
	defer func(d time.Duration) { dialTimeout = d }(dialTimeout)
	dialTimeout = probeBound * 6 / 10
	r := newRelay(t, echoServer(t).Addr())
	c := failingDialsClient(t, r)
	r.gap(true)
	old := retired(t, c)
	stream, err := c.tcp(context.Background())
	if err != nil {
		t.Fatalf("a new stream failed in the gap: %v", err)
	}
	defer stream.Close()
	time.Sleep(2 * probeBound)
	r.gap(false)
	if err := echoesAgain(stream, 5*time.Second); err != nil {
		t.Fatalf("a stream opened in the gap did not go through: %v", err)
	}
	if old.streams.Load() != 1 {
		t.Fatalf("the new stream is not on the old connection (%d streams there)", old.streams.Load())
	}
}

// A check whose window ends without an answer after a newer change was reported looks again for that
// change instead of closing: the connection may have moved with the routes to the network now up.
func TestACheckOutrunByANewerChangeLooksAgain(t *testing.T) {
	r := newRelay(t, echoServer(t).Addr())
	c := pooledClient(t, r)
	stream := openEchoing(t, c)
	r.cut.Store(true)
	old := retired(t, c)
	time.Sleep(probeBound * 7 / 10)
	internet.SocketPathChanged() // the next network, which carries nothing yet
	time.Sleep(probeBound * 8 / 10)
	r.cut.Store(false) // after the first window ended
	time.Sleep(probeBound)
	if !old.active() {
		t.Fatal("a connection was closed by a check of a path a newer change had replaced")
	}
	if err := echoesAgain(stream, 5*time.Second); err != nil {
		t.Fatalf("a stream did not go on: %v", err)
	}
}

// A storm of changes keeps restarting the check of a dead connection; its idle timeout still ends it.
func TestChangeStormDoesNotKeepADeadCarrierPastItsIdleTimeout(t *testing.T) {
	r := newRelay(t, echoServer(t).Addr())
	c := pooledClientWith(t, r, &internet.QuicParams{DisableChromeParrot: true, MaxIdleTimeout: 2, KeepAlivePeriod: 1})
	openEchoing(t, c)
	r.cut.Store(true)
	old := retired(t, c)
	deadline := time.After(2*time.Second + 2*probeBound + time.Second)
	for {
		select {
		case <-old.Context().Done():
			return
		case <-deadline:
			t.Fatal("a dead connection outlived its idle timeout under a storm of changes")
		case <-time.After(probeBound * 6 / 10):
			internet.SocketPathChanged()
		}
	}
}

// The check's PING can wait to go out, behind sends that do not drain for a while. Timed from when it was
// queued, the window ran out before the server could answer, and a connection whose path works was closed
// with its streams.
func TestAnUnsentPingIsNoUnansweredOne(t *testing.T) {
	r := newRelay(t, echoServer(t).Addr())
	c := pooledClient(t, r)
	stream := openEchoing(t, c)
	release := r.holdSends(t)
	old := retired(t, c)
	// Hold the PING for 60% of the window, then release it while cutting replies briefly so the
	// server's answer arrives past start+probeBound but within opened+probeBound.
	time.Sleep(probeBound * 3 / 5)
	r.cut.Store(true)
	release()
	time.Sleep(probeBound * 3 / 5)
	r.cut.Store(false)
	time.Sleep(probeBound)
	if !old.active() {
		t.Fatal("a connection whose PING left late was closed before its answer window ended")
	}
	if err := echoesAgain(stream, 5*time.Second); err != nil {
		t.Fatalf("a stream did not go on: %v", err)
	}
}

// On a dead path whose route is still Available (e.g. a full congestion window / long PTO backoff),
// the PING may never leave within probeBound and nothing arrives. The QUIC carrier must still fail
// within probeBound instead of hanging until MaxIdleTimeout.
func TestStalledPingWithAvailableRouteClosesWithinBound(t *testing.T) {
	r := newRelay(t, echoServer(t).Addr())
	c := pooledClient(t, r)
	openEchoing(t, c)
	r.cut.Store(true)
	release := r.holdSends(t)
	defer release()
	old := retired(t, c)
	deadline := time.Now().Add(probeBound + time.Second)
	for {
		if state, _ := old.watch.State(); state == internet.CarrierFailed {
			break
		}
		if time.Now().After(deadline) {
			state, _ := old.watch.State()
			t.Fatalf("carrier state %v after probeBound; want CarrierFailed when PING stalled on available route", state)
		}
		time.Sleep(10 * time.Millisecond)
	}
	release() // unblock gapSocket.WriteTo so CloseWithError finishes tearing down the transport
	select {
	case <-old.Context().Done():
	case <-time.After(time.Second):
		t.Fatal("failed QUIC carrier did not close after CarrierWatch marked it failed")
	}
}
