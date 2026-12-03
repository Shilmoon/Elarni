package splithttp

import (
	"context"
	"time"

	"github.com/apernet/quic-go/http3"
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
	transport := createHTTPClient(releaseCtx, dest, settings).(*DefaultDialerClient).client.Transport.(*http3.Transport)
	conn, err := transport.Dial(ctx, dest.NetAddr(), transport.TLSClientConfig.Clone(), transport.QUICConfig)
	if conn != nil {
		conn.CloseWithError(0, "")
	}
	return err
}

// XmuxConnClosed reports whether XMUX holds a connection for dest and settings that it would retire as closed.
func XmuxConnClosed(dest net.Destination, settings *internet.MemoryStreamConfig) bool {
	globalDialerAccess.Lock()
	defer globalDialerAccess.Unlock()
	for _, client := range globalDialerMap[dialerConf{dest, settings}].xmuxClients {
		if client.XmuxConn.IsClosed() {
			return true
		}
	}
	return false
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
