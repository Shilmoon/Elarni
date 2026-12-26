package internet

import (
	"context"
	"errors"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
)

func TestRequiredControllerPreventsUnboundTraffic(t *testing.T) {
	previous := RequiredSocketController
	defer func() { RequiredSocketController = previous }()
	denied := errors.New("required-interface-unavailable")
	for _, destination := range []net.Destination{
		net.TCPDestination(net.ParseAddress("127.0.0.1"), 443),
		net.UDPDestination(net.ParseAddress("127.0.0.1"), 53),
		net.UDPDestination(net.ParseAddress("::1"), 53),
	} {
		calls := 0
		RequiredSocketController = func(network, address string, conn syscall.RawConn) error {
			calls++
			if address != destination.NetAddr() {
				t.Errorf("controller received %s, expected peer %s", address, destination.NetAddr())
			}
			return denied
		}
		connection, err := (&DefaultSystemDialer{}).Dial(context.Background(), nil, destination, nil)
		if connection != nil {
			connection.Close()
			t.Fatal("traffic escaped required binding")
		}
		if calls != 1 || !errors.Is(err, denied) {
			t.Fatalf("required binding was asked %d times, want once: %v", calls, err)
		}
	}
}

// Platforms report a network change as a burst of signals; each must not cost another dial or rebind.
func TestBurstOfPathChangesRunsOnePassMore(t *testing.T) {
	const gap = 500 * time.Millisecond
	var passes atomic.Int32
	defer WatchSocketPath(gap, func() { passes.Add(1) })()
	// Signals spread over most of one gap, as a path monitor reports a change. A loaded runner
	// oversleeps each step; one sent after the gap would rightly start a third pass.
	signals := 0
	for start := time.Now(); time.Since(start) < gap*9/10; signals++ {
		SocketPathChanged()
		time.Sleep(gap / 10)
	}
	time.Sleep(3 * gap)
	if n := passes.Load(); n < 1 || n > 2 {
		t.Fatalf("a burst of %d signals ran %d passes, want 1 or 2", signals, n)
	}
}
