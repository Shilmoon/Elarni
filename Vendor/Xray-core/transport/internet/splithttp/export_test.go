package splithttp

import (
	"context"
	"testing"
	"time"

	"github.com/apernet/quic-go/http3"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

// SetSetupTimeout lets tests exercise the establishment bound without waiting the real budget.
func SetSetupTimeout(d time.Duration) (restore func()) {
	previous := setupTimeout
	setupTimeout = d
	return func() { setupTimeout = previous }
}

// SetPathChangeTiming shortens how long a connection may stay silent after a network change, and how long changes coalesce.
func SetPathChangeTiming(bound, window time.Duration) (restore func()) {
	previousBound, previousWindow := pathCheckBound.Swap(int64(bound)), pathChangeWindow.Swap(int64(window))
	return func() {
		pathCheckBound.Store(previousBound)
		pathChangeWindow.Store(previousWindow)
	}
}

// SetBeforePathRegister makes every HTTP/3 dial run hook just before its connection registers for checks.
func SetBeforePathRegister(hook func()) (restore func()) {
	beforePathRegister.Store(&hook)
	return func() { beforePathRegister.Store(nil) }
}

// DialQUIC runs the HTTP/3 dial of a new XHTTP client for dest and settings, as its first request
// would, and returns the dial's error. A request bounded by the same setup time fails with its
// own error first.
func DialQUIC(ctx context.Context, dest net.Destination, settings *internet.MemoryStreamConfig) error {
	releaseCtx, release := context.WithCancel(context.Background())
	defer release()
	transport := createHTTPClient(releaseCtx, dest, settings, nil).(*DefaultDialerClient).client.Transport.(*http3.Transport)
	conn, err := transport.Dial(ctx, dest.NetAddr(), transport.TLSClientConfig.Clone(), transport.QUICConfig)
	if conn != nil {
		conn.CloseWithError(0, "")
	}
	return err
}

// OpenDialer returns the dialer of an outbound with settings; it closes when the test ends.
func OpenDialer(t testing.TB, settings *internet.MemoryStreamConfig) internet.Dialer {
	d, err := NewDialer(t.Context(), settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { common.Close(d) })
	return d
}

// XmuxConnClosed reports whether XMUX holds a connection of client for dest that it would retire as closed.
func XmuxConnClosed(client internet.Dialer, dest net.Destination) bool {
	d := client.(*dialer)
	d.mu.Lock()
	defer d.mu.Unlock()
	manager, found := d.xmux[dialerConf{dest, d.settings}]
	if !found {
		return false
	}
	for _, client := range manager.xmuxClients {
		if client.XmuxConn.IsClosed() {
			return true
		}
	}
	return false
}

// XmuxRoundTrip returns the round trip that the connection of client knows.
func XmuxRoundTrip(client internet.Dialer) time.Duration {
	d := client.(*dialer)
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, manager := range d.xmux { // the only one: its key has UDP for HTTP/3
		return manager.xmuxClients[0].roundTrip()
	}
	return 0
}

// XmuxAnswered reports whether the connection of client takes requests, and whether its server answered.
func XmuxAnswered(client internet.Dialer) (warm, answered bool) {
	d := client.(*dialer)
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, manager := range d.xmux { // the only one
		return manager.xmuxClients[0].warm(), manager.xmuxClients[0].answered()
	}
	return false, false
}

// PathCheckState returns the state of the check of the open XHTTP/2 or XHTTP/3 connection to remote, and
// whether one is open.
func PathCheckState(remote string) (internet.CarrierState, bool) {
	livePaths.mu.Lock()
	defer livePaths.mu.Unlock()
	for conn, path := range livePaths.all {
		if c, ok := conn.(interface{ RemoteAddr() net.Addr }); ok && c.RemoteAddr().String() == remote {
			state, _ := path.watch.State()
			return state, true
		}
	}
	return internet.CarrierUnchecked, false
}
