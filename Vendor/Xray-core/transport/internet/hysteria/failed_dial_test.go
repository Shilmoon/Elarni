package hysteria

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// flowOfAFailingDial starts a flow that waits for a dial nobody answers, beside a connection from before a path
// change that carries one stream and may carry credit in all. during runs while the dial does. It returns once the
// flow has ended, with what the flow had left of its own 5 s.
func flowOfAFailingDial(t *testing.T, credit int64, prepare func(*client, *connection), during func(*client)) (old *connection, log *dialLog, flow stat.Connection, left time.Duration, err error) {
	t.Helper()
	c := pooledClient(t, newRelay(t, limitedEchoServer(t, credit).Addr()))
	held, err := c.tcp(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { held.Close() })
	if err := echoes(held); err != nil {
		t.Fatal(err)
	}
	log = newDialLog(t, redialServer(t))
	log.cut.Store(true)
	redirect(c, log.dest(), nil)
	old, _, _ = c.state()
	prepare(c, old)
	retired(t, c)

	defer func(d time.Duration) { dialTimeout = d }(dialTimeout)
	dialTimeout = 300 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		flow, err = c.tcp(ctx)
	}()
	for ctx.Err() == nil && len(log.dials()) == 0 {
		time.Sleep(time.Millisecond)
	}
	during(c)
	<-ended
	deadline, _ := ctx.Deadline()
	return old, log, flow, time.Until(deadline), err
}

// A flow whose dial failed asks the connection from before a path change for a stream. With all of that one's
// stream credit in use, the flow hung there until its own end, while the server was back for every other flow.
func TestAFlowWhoseDialFailedLeavesAFullOldConnection(t *testing.T) {
	for _, moves := range []bool{false, true} { // after a path change during the dial no step runs
		t.Run(fmt.Sprintf("pathChangesDuringTheDial=%t", moves), func(t *testing.T) {
			t.Cleanup(internet.SetRedialSteps(150 * time.Millisecond))
			old, log, flow, left, err := flowOfAFailingDial(t, 1, func(*client, *connection) {}, func(c *client) {
				if moves {
					internet.SocketPathChanged()
					c.moved() // now: the manager's own call comes up to probeBound after the last one
				}
			})
			if err == nil {
				flow.Close()
				t.Fatal("got a stream with the new server silent and the old connection full")
			}
			if left <= 0 {
				t.Errorf("the flow waited on the full old connection until its own end: %v", err)
			}
			if n := old.streams.Load(); n != 1 {
				t.Errorf("the old connection has %d streams, want only the held one", n)
			}
			if n := len(log.dials()); n != 1 {
				t.Errorf("%d dials, want only the failed one", n)
			}
		})
	}
}

// An old connection with a free stream takes the flow whose dial failed, also when its check has the answer only
// after the step, as on a slow path or a slow machine.
func TestAFlowWhoseDialFailedTakesAFreeStreamOfTheOldConnection(t *testing.T) {
	for _, slow := range []bool{false, true} {
		t.Run(fmt.Sprintf("slowCheck=%t", slow), func(t *testing.T) {
			t.Cleanup(internet.SetRedialSteps(10 * time.Millisecond))
			old, log, flow, _, err := flowOfAFailingDial(t, 2, func(c *client, old *connection) {
				if !slow {
					return
				}
				check := old.carrier()
				check.Probe = func() bool { return true }
				var answers uint64
				check.Received = func() uint64 {
					if _, running := c.backoff.Step(); !running && !c.backoff.LastFailure().IsZero() {
						answers++
					}
					return answers
				}
				old.watch.Check(check, time.Second) // it takes over the path change
			}, func(*client) {})
			if err != nil {
				t.Fatalf("the flow did not take the free stream of the old connection: %v", err)
			}
			defer flow.Close()
			if err := echoes(flow); err != nil {
				t.Fatal(err)
			}
			if n := old.streams.Load(); n != 2 {
				t.Errorf("the old connection has %d streams, want the held one and the flow's", n)
			}
			if n := len(log.dials()); n != 1 {
				t.Errorf("%d dials, want only the failed one", n)
			}
		})
	}
}
