package splithttp_test

import (
	"context"
	"encoding/binary"
	"io"
	"runtime/debug"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

// A UDP flow (a call, a stream, a game) must not queue behind downloads that
// share XHTTP's connections. The line runs at 20 Mbps with a 50 ms RTT, and
// each connection may hold 4 MB at the server, as much as one HTTP/2 stream
// window. Before the fix the flow waited 6 s behind the downloads.
func TestRealtimeFlowSkipsDownloadQueues(t *testing.T) {
	const mbps = 20
	l := newLineWith(mbps*1e6/8, 25*time.Millisecond, 4<<20)
	tr := xhttpTransport(t, l, "xhttp packet-up, default xmux", `{"path":"/x","mode":"packet-up"}`)

	// Three downloads first, each once the one before keeps its connection busy: a dial prefers a quiet
	// one. So every connection the default xmux (maxConnections 3) gives them has a download.
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	var received atomic.Int64
	for range 3 {
		conn, err := tr.dial(ctx)
		if err != nil {
			t.Fatal(err)
		}
		context.AfterFunc(ctx, func() { conn.Close() })
		req := make([]byte, probeRequest)
		req[0] = 'B'
		if _, err := conn.Write(req); err != nil {
			t.Fatal(err)
		}
		busy := make(chan struct{})
		wg.Go(func() {
			b := make([]byte, 64<<10)
			for own := 0; ; {
				n, err := conn.Read(b)
				received.Add(int64(n))
				if err != nil {
					return
				}
				if own < 256<<10 && own+n >= 256<<10 {
					close(busy)
				}
				own += n
			}
		})
		select {
		case <-busy:
		case <-time.After(30 * time.Second):
			t.Fatal("a download got less than 256 KB in 30 s")
		}
	}
	time.Sleep(time.Second) // the server-side queues fill

	before, began, stood := received.Load(), time.Now(), l.standstill()
	// The delay is how long the line takes for what the downloads got meanwhile: the queue the flow
	// waited behind. A pause of the machine holds the line up as well and does not count.
	queues, sent := realtimeQueues(t, tr, 3*time.Second, &received)
	bulk := float64(received.Load()-before) * 8 / 1e6 / (time.Since(began) - (l.standstill() - stood)).Seconds()
	delays := make([]time.Duration, len(queues))
	for i, queue := range queues {
		delays[i] = time.Duration(float64(queue) * 8 / (mbps * 1e6) * float64(time.Second))
	}
	p95 := percentile(delays, 0.95)
	t.Logf("realtime p50 %v p95 %v, %d of %d echoed | downloads %.1f Mbps", percentile(delays, 0.5), p95, len(delays), sent, bulk)
	limit := 200 * time.Millisecond
	if raceBuild() {
		// The race detector slows every hop, and a busy machine then took 262 ms. The queue is seconds long.
		limit = 600 * time.Millisecond
	}
	if len(delays) < sent || p95 > limit {
		t.Errorf("the UDP flow queued behind the downloads: p95 %v, %d of %d echoes back", p95, len(delays), sent)
	}
	if bulk < 0.9*mbps { // budget: the downloads keep 90% of the line
		t.Errorf("downloads got %.1f Mbps of %d", bulk, mbps)
	}
}

// raceBuild reports whether the test runs with the race detector.
func raceBuild() bool {
	info, _ := debug.ReadBuildInfo()
	return info != nil && slices.Contains(info.Settings, debug.BuildSetting{Key: "-race", Value: "true"})
}

// realtimeQueues sends a 64-byte message every 10 ms for d on a stream dialed for a
// UDP flow and returns, for each echo, how much downloaded grew during its round trip.
func realtimeQueues(t *testing.T, tr transport, d time.Duration, downloaded *atomic.Int64) (queues []int64, sent int) {
	udp := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: net.UDPDestination(net.ParseAddress("192.0.2.1"), 50000)}})
	conn, err := tr.dial(udp)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	req := make([]byte, probeRequest)
	req[0] = 'E'
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}
	echoes := make(chan int64, 1024)
	go func() {
		defer close(echoes)
		msg := make([]byte, 64)
		for {
			if _, err := io.ReadFull(conn, msg); err != nil {
				return
			}
			echoes <- downloaded.Load() - int64(binary.BigEndian.Uint64(msg))
		}
	}()
	for end := time.Now().Add(d); time.Now().Before(end); sent++ {
		msg := make([]byte, 64)
		binary.BigEndian.PutUint64(msg, uint64(downloaded.Load()))
		if _, err := conn.Write(msg); err != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.AfterFunc(500*time.Millisecond, func() { conn.Close() })
	for queue := range echoes {
		queues = append(queues, queue)
	}
	return queues, sent
}
