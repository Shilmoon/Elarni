package internet

import (
	"context"
	goerrors "errors"
	stdnet "net"
	"sync/atomic"

	"github.com/xtls/xray-core/common/net"
)

// Elarni: whether a carrier's server can be reached at all right now, which tells a gap without a network,
// where a QUIC connection can wait for the next one, from a path that is there but dead.

// RouteState is what a socket of the same dial would find now on its way to the server.
type RouteState int

const (
	// RouteUnknown: the probe could not tell (a dialer proxy, a controller that refused for another reason).
	// It never holds a carrier.
	RouteUnknown RouteState = iota
	// RouteAvailable: the system has a route to the server (which may still be dead beyond it).
	RouteAvailable
	// RouteMissing: no route, interface or source address leads to the server: no network for now.
	RouteMissing
)

func (s RouteState) String() string {
	switch s {
	case RouteAvailable:
		return "available"
	case RouteMissing:
		return "missing"
	}
	return "unknown"
}

// ErrRouteUnavailable is what RequiredSocketController returns when the system has no route for the
// destination now. Its other errors (an unreadable address, a failed enumeration) are not a missing route.
var ErrRouteUnavailable = goerrors.New("route_unavailable")

// noRoute reports an error that says there is no path to the server now.
func noRoute(err error) bool {
	return isNoRoute(err) || goerrors.Is(err, ErrRouteUnavailable)
}

// RouteStateOf reports whether a UDP socket of a dial to dest from src with sockopt would find a route now:
// a connected UDP socket through the same controllers as the system dialer's (marks, interface binding, the
// required controller), which sends nothing. dest is the address the carrier uses, not its server name. A
// dialer proxy carries the socket elsewhere: unknown.
func RouteStateOf(dest *stdnet.UDPAddr, src net.Address, sockopt *SocketConfig) RouteState {
	if dest == nil || dest.IP == nil || dest.IP.IsUnspecified() {
		return RouteUnknown
	}
	if sockopt != nil && sockopt.DialerProxy != "" {
		return RouteUnknown
	}
	return (*routeStateProbe.Load())(dest, src, sockopt)
}

// routeStateProbe is RouteStateOf's probe; tests can stand in for the system's routes.
var routeStateProbe atomic.Pointer[func(dest *stdnet.UDPAddr, src net.Address, sockopt *SocketConfig) RouteState]

func init() {
	probe := systemRouteState
	routeStateProbe.Store(&probe)
}

func systemRouteState(dest *stdnet.UDPAddr, src net.Address, sockopt *SocketConfig) RouteState {
	dialer := stdnet.Dialer{Control: udpControl(context.Background(), dest, sockopt)}
	if local := resolveSrcAddr(net.Network_UDP, src); local != nil {
		dialer.LocalAddr = local
	}
	conn, err := dialer.Dial("udp", dest.String())
	if err == nil {
		conn.Close()
		return RouteAvailable
	}
	if noRoute(err) {
		return RouteMissing
	}
	return RouteUnknown
}

// SetRouteStateProbeForTest replaces the probe behind RouteStateOf until the returned function restores it.
func SetRouteStateProbeForTest(probe func(dest *stdnet.UDPAddr) RouteState) (restore func()) {
	stand := func(dest *stdnet.UDPAddr, _ net.Address, _ *SocketConfig) RouteState { return probe(dest) }
	saved := routeStateProbe.Swap(&stand)
	return func() { routeStateProbe.Store(saved) }
}

// PacketRouteState returns how to read the route state of a UDP socket that DialSystem(ctx, dest, sockopt)
// opened and that sends to remote, the address the dial settled on: the dial's own source and options.
// A dialer proxy carries the socket elsewhere: unknown.
func PacketRouteState(ctx context.Context, dest net.Destination, sockopt *SocketConfig, remote stdnet.Addr) func() RouteState {
	udp, ok := remote.(*stdnet.UDPAddr)
	if !ok || udp.IP == nil || sockopt != nil && sockopt.DialerProxy != "" {
		return func() RouteState { return RouteUnknown }
	}
	server := *udp
	src, _ := dialSource(ctx, dest, sockopt)
	return func() RouteState { return RouteStateOf(&server, src, sockopt) }
}
