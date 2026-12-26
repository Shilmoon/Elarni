package internet

import (
	"context"
	goerrors "errors"
	gonet "net"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/outbound"
	ctxid "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/flightrecorder"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/probe"
	"github.com/xtls/xray-core/common/session"
)

var (
	Controllers           []func(network, address string, c syscall.RawConn) error
	ControllersLock       sync.Mutex
	effectiveSystemDialer SystemDialer = &DefaultSystemDialer{}
	// systemDialResolver is nil in production (using net.DefaultResolver); tests may install
	// a deterministic resolver to exercise multi-IP hostname dialing without external DNS.
	systemDialResolver *gonet.Resolver
)

// RequiredSocketController is an embedding hook set before starting the core.
// Unlike advisory controllers, its errors abort dialing. UDP receives the peer
// address, allowing a VPN runtime to bind the correct physical interface.
var RequiredSocketController func(network, address string, c syscall.RawConn) error

var socketPathListeners struct {
	sync.Mutex
	next int
	all  map[int]func()
}

// OnSocketPathChange runs f each time the embedder reports through
// SocketPathChanged that RequiredSocketController would now bind sockets to
// another interface. Long-lived sockets reopen there; the result unregisters f.
func OnSocketPathChange(f func()) (remove func()) {
	socketPathListeners.Lock()
	defer socketPathListeners.Unlock()
	if socketPathListeners.all == nil {
		socketPathListeners.all = map[int]func(){}
	}
	id := socketPathListeners.next
	socketPathListeners.next++
	socketPathListeners.all[id] = f
	return func() {
		socketPathListeners.Lock()
		delete(socketPathListeners.all, id)
		socketPathListeners.Unlock()
	}
}

// WatchSocketPath runs pass in a goroutine of its own after the socket path changed: once for a burst of
// changes, at most once per gap. The result ends the watch; a pass under way still finishes (Elarni).
func WatchSocketPath(gap time.Duration, pass func()) (stop func()) {
	moves, done := make(chan struct{}, 1), make(chan struct{})
	remove := OnSocketPathChange(func() {
		select {
		case moves <- struct{}{}:
		default:
		}
	})
	go func() {
		for {
			select {
			case <-moves:
			case <-done:
				return
			}
			pass()
			select {
			case <-time.After(gap):
			case <-done:
				return
			}
		}
	}()
	return func() { remove(); close(done) }
}

// SocketPathChanged runs the functions registered with OnSocketPathChange, after forgetting
// which address of each UDP server name answered last, asking for the check that ends the TCP
// sockets left on a gone path, which runs on its own, and moving the UDP sockets whose interface
// no longer reaches their server where an embedder moves them (Elarni).
func SocketPathChanged() {
	pathGeneration.Add(1)
	forgetUDPWorking()
	requestPathCheck(nil)
	movePacketSockets()
	socketPathListeners.Lock()
	listeners := make([]func(), 0, len(socketPathListeners.all))
	for _, f := range socketPathListeners.all {
		listeners = append(listeners, f)
	}
	socketPathListeners.Unlock()
	for _, f := range listeners {
		f()
	}
}

// udpControl is the control of the system dialer's UDP sockets to destAddr: the external controllers, the
// outbound's socket options and the required controller, which need the destination (ListenPacket supplies
// a local address). Nil when there is nothing to apply. Elarni: shared with RouteStateOf, whose probe must
// take the path a socket of the same dial takes.
func udpControl(ctx context.Context, destAddr *net.UDPAddr, sockopt *SocketConfig) func(network, address string, c syscall.RawConn) error {
	if sockopt == nil && len(Controllers) == 0 && RequiredSocketController == nil {
		return nil
	}
	return func(network, _ string, c syscall.RawConn) error {
		// ListenPacket supplies a local address; dialer controllers need the destination.
		for _, ctl := range Controllers {
			if err := ctl(network, destAddr.String(), c); err != nil {
				return errors.New("failed to apply external controller").Base(err)
			}
		}
		if sockopt != nil {
			var sockErr, controlErr error
			controlErr = c.Control(func(fd uintptr) {
				if sockErr = applyOutboundSocketOptions(network, destAddr.String(), fd, sockopt); sockErr != nil {
					errors.LogInfoInner(ctx, sockErr, "failed to apply socket options")
				}
			})
			if _, ok := sockErr.(*BindError); ok {
				return sockErr
			}
			if controlErr != nil {
				return controlErr
			}
		}
		if RequiredSocketController != nil {
			return RequiredSocketController(network, destAddr.String(), c)
		}
		return nil
	}
}

type SystemDialer interface {
	Dial(ctx context.Context, source net.Address, destination net.Destination, sockopt *SocketConfig) (net.Conn, error)
	DestIpAddress() net.IP
}

type DefaultSystemDialer struct {
	dns dns.Client
	obm outbound.Manager
}

func resolveSrcAddr(network net.Network, src net.Address) net.Addr {
	if src == nil || src == net.AnyIP {
		return nil
	}

	if network == net.Network_TCP {
		return &net.TCPAddr{
			IP:   src.IP(),
			Port: 0,
		}
	}

	return &net.UDPAddr{
		IP:   src.IP(),
		Port: 0,
	}
}

func (d *DefaultSystemDialer) Dial(ctx context.Context, src net.Address, dest net.Destination, sockopt *SocketConfig) (_ net.Conn, dialErr error) {
	if flightrecorder.Enabled() {
		started := time.Now()
		defer func() {
			var native syscall.Errno
			goerrors.As(dialErr, &native)
			flightrecorder.Record(flightrecorder.Event{Name: "socket_dial", Code: probe.Code(dialErr), Session: uint32(ctxid.IDFromContext(ctx)), Values: map[string]int64{"network": int64(dest.Network), "elapsed_ms": time.Since(started).Milliseconds(), "native_error": int64(native)}})
		}()
	}
	// Elarni: a socket of a mask whose server is logical goes to a resolver, which is not named
	if Unnamed(ctx) {
		errors.LogDebug(ctx, "dialing to an unnamed destination")
	} else {
		errors.LogDebug(ctx, "dialing to "+dest.String())
	}

	if dest.Network == net.Network_UDP {
		destAddr, err := net.ResolveUDPAddr("udp", dest.NetAddr())
		if err != nil {
			return nil, err
		}
		if obs := session.ProbeDialObserverFromContext(ctx); obs != nil {
			if err := obs(ctx, "udp", destAddr.String()); err != nil {
				return nil, err
			}
		}
		srcAddr := resolveSrcAddr(net.Network_UDP, src)
		if srcAddr == nil {
			// some OS don't support mapped IPv4 dual stack
			// and need to select 0.0.0.0 or [::] manually based on the destination
			wildcard := net.AnyIP.IP()
			if destAddr.IP.To4() == nil {
				wildcard = net.AnyIPv6.IP()
			}
			srcAddr = &net.UDPAddr{
				IP:   wildcard,
				Port: 0,
			}
		}
		var lc net.ListenConfig
		lc.Control = udpControl(ctx, destAddr, sockopt)
		generation := pathGeneration.Load()
		packetConn, err := listenAnyUDPPort(ctx, &lc, srcAddr.(*net.UDPAddr))
		var bindErr *BindError
		if err != nil && runtime.GOOS == "windows" && goerrors.As(err, &bindErr) {
			// Keep dual-stack UDP when possible. If the interface cannot bind both
			// families, retry a socket that cannot send on the unbound family.
			network := "udp6"
			if destAddr.IP.To4() != nil {
				network = "udp4"
			}
			packetConn, err = lc.ListenPacket(ctx, network, srcAddr.String())
		}
		if err == nil && (runtime.GOOS == "darwin" || runtime.GOOS == "ios") {
			packetConn, err = avoidDarwinTunUDPPort(ctx, packetConn, func() (net.PacketConn, error) {
				return listenAnyUDPPort(ctx, &lc, srcAddr.(*net.UDPAddr))
			})
		}
		packetConn, err = ensureUDPSendCapacity(packetConn, err)
		if err != nil {
			return nil, err
		}
		// Elarni: an embedder that binds sockets to an interface moves them after a network change.
		if err := trackPacketSocket(ctx, packetConn, destAddr, src, sockopt, generation); err != nil {
			return nil, err
		}
		return &net.PacketConnWrapper{
			PacketConn: packetConn,
			Dest:       destAddr,
		}, nil
	}
	// Chrome defaults
	keepAliveConfig := net.KeepAliveConfig{
		Enable:   true,
		Idle:     45 * time.Second,
		Interval: 45 * time.Second,
		Count:    -1,
	}
	keepAlive := time.Duration(0)
	if sockopt != nil {
		if sockopt.TcpKeepAliveIdle*sockopt.TcpKeepAliveInterval < 0 {
			return nil, errors.New("invalid TcpKeepAliveIdle or TcpKeepAliveInterval value: ", sockopt.TcpKeepAliveIdle, " ", sockopt.TcpKeepAliveInterval)
		}
		if sockopt.TcpKeepAliveIdle < 0 || sockopt.TcpKeepAliveInterval < 0 {
			keepAlive = -1
			keepAliveConfig.Enable = false
		}
		if sockopt.TcpKeepAliveIdle > 0 {
			keepAliveConfig.Idle = time.Duration(sockopt.TcpKeepAliveIdle) * time.Second
		}
		if sockopt.TcpKeepAliveInterval > 0 {
			keepAliveConfig.Interval = time.Duration(sockopt.TcpKeepAliveInterval) * time.Second
		}
	}
	dialer := &net.Dialer{
		Timeout:         time.Second * 16,
		LocalAddr:       resolveSrcAddr(dest.Network, src),
		KeepAlive:       keepAlive,
		KeepAliveConfig: keepAliveConfig,
		Resolver:        systemDialResolver,
	}
	scheduledProbe := isScheduledProbe(ctx)
	if scheduledProbe {
		dialer.FallbackDelay = -1
	}

	probeDialObserver := session.ProbeDialObserverFromContext(ctx)
	if sockopt != nil || len(Controllers) > 0 || RequiredSocketController != nil || probeDialObserver != nil || scheduledProbe {
		if sockopt != nil && sockopt.TcpMptcp {
			dialer.SetMultipathTCP(true)
		}
		var probeAttempted atomic.Bool
		dialer.Control = func(network, address string, c syscall.RawConn) error {
			if scheduledProbe && !probeAttempted.CompareAndSwap(false, true) {
				return errors.New("scheduled probe single physical dial attempt exhausted")
			}
			if probeDialObserver != nil {
				if err := probeDialObserver(ctx, network, address); err != nil {
					return err
				}
			}
			for _, ctl := range Controllers {
				if err := ctl(network, address, c); err != nil {
					return errors.New("failed to apply external controller").Base(err)
				}
			}
			if sockopt != nil {
				var sockErr, controlErr error
				controlErr = c.Control(func(fd uintptr) {
					if sockErr = applyOutboundSocketOptions(network, address, fd, sockopt); sockErr != nil {
						errors.LogInfoInner(ctx, sockErr, "failed to apply socket options")
					}
				})
				if _, ok := sockErr.(*BindError); ok {
					return sockErr
				}
				if controlErr != nil {
					return controlErr
				}
			}
			if RequiredSocketController != nil {
				return RequiredSocketController(network, address, c)
			}
			return nil
		}
	}

	generation := pathGeneration.Load()
	conn, err := dialer.DialContext(ctx, dest.Network.SystemString(), dest.NetAddr())
	if err == nil {
		trackPathSocket(ctx, conn, dialer, sockopt, generation)
	}
	return conn, err
}

func (d *DefaultSystemDialer) DestIpAddress() net.IP {
	return nil
}

// avoidDarwinTunUDPPort rebinds once if a wildcard outbound UDP socket on
// Darwin landed on the TUN flow's own source port. Keeping the first socket
// open during the retry forces the kernel to pick a different port so late
// utun replies cannot loop back into this socket after the local app closes.
func avoidDarwinTunUDPPort(ctx context.Context, packetConn net.PacketConn, rebind func() (net.PacketConn, error)) (net.PacketConn, error) {
	inbound := session.InboundFromContext(ctx)
	if inbound == nil || inbound.Name != "tun" || inbound.Source.Network != net.Network_UDP || inbound.Source.Port == 0 {
		return packetConn, nil
	}
	addr, ok := packetConn.LocalAddr().(*net.UDPAddr)
	if !ok || !addr.IP.IsUnspecified() || addr.Port != int(inbound.Source.Port) {
		return packetConn, nil
	}
	next, err := rebind()
	packetConn.Close()
	return next, err
}

type SystemDialerAdapter interface {
	Dial(network string, address string) (net.Conn, error)
}

type SimpleSystemDialer struct {
	adapter SystemDialerAdapter
}

func WithAdapter(dialer SystemDialerAdapter) SystemDialer {
	return &SimpleSystemDialer{
		adapter: dialer,
	}
}

func (v *SimpleSystemDialer) Dial(ctx context.Context, src net.Address, dest net.Destination, sockopt *SocketConfig) (net.Conn, error) {
	if isScheduledProbe(ctx) && dest.Address.Family().IsDomain() {
		resolver := systemDialResolver
		if resolver == nil {
			resolver = gonet.DefaultResolver
		}
		ips, err := resolver.LookupIPAddr(ctx, dest.Address.Domain())
		if err != nil {
			return nil, err
		}
		var chosen gonet.IP
		for _, ip := range ips {
			if len(ip.IP) > 0 {
				chosen = ip.IP
				break
			}
		}
		if len(chosen) == 0 {
			return nil, &gonet.DNSError{
				Err:        "no such host",
				Name:       dest.Address.Domain(),
				IsNotFound: true,
			}
		}
		dest.Address = net.IPAddress(chosen)
	}
	if obs := session.ProbeDialObserverFromContext(ctx); obs != nil {
		if err := obs(ctx, dest.Network.SystemString(), dest.NetAddr()); err != nil {
			return nil, err
		}
	}
	return v.adapter.Dial(dest.Network.SystemString(), dest.NetAddr())
}

func (d *SimpleSystemDialer) DestIpAddress() net.IP {
	return nil
}

// UseAlternativeSystemDialer replaces the current system dialer with a given one.
// Caller must ensure there is no race condition.
//
// xray:api:stable
func UseAlternativeSystemDialer(dialer SystemDialer) {
	if dialer == nil {
		dialer = &DefaultSystemDialer{}
	}
	effectiveSystemDialer = dialer
}

// RegisterDialerController adds a controller to the effective system dialer.
// The controller can be used to operate on file descriptors before they are put into use.
// It receives the network and resolved remote address, as in net.Dialer.Control.
// It only works when effective dialer is the default dialer.
//
// xray:api:beta
func RegisterDialerController(ctl func(network, address string, c syscall.RawConn) error) error {
	if ctl == nil {
		return errors.New("nil listener controller")
	}

	ControllersLock.Lock()
	Controllers = append(Controllers, ctl)
	ControllersLock.Unlock()

	_, ok := effectiveSystemDialer.(*DefaultSystemDialer)
	if !ok {
		return errors.New("RegisterListenerController not supported in custom dialer")
	}

	return nil
}

type FakePacketConn struct {
	net.Conn
}

func (c *FakePacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	n, err = c.Read(p)
	switch a := c.Conn.RemoteAddr().(type) {
	case *net.UDPAddr:
		if a != nil {
			return n, a, err
		}
	case *net.TCPAddr:
		if a != nil {
			return n, &net.UDPAddr{IP: a.IP, Port: a.Port}, err
		}
	}
	return n, &net.UDPAddr{IP: []byte{0, 0, 0, 0}}, err
}

func (c *FakePacketConn) WriteTo(p []byte, _ net.Addr) (n int, err error) {
	return c.Write(p)
}

func (c *FakePacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: []byte{0, 0, 0, 0}}
}
