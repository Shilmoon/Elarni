// Package shadowquic is the outbound for ShadowQUIC servers.
//
// The protocol is spoken by Elarni's copy of the ShadowQUIC client (Rust,
// Vendor/shadowquic), not by this package. The outbound runs one client, which listens
// for SOCKS5 on a loopback port, and hands every flow to it. The client is part of the
// same process where the core is built with cgo and the program has registered it
// (Android, iOS, the macOS network extension); elsewhere it is the `elarni-shadowquic`
// program next to the core, started as a child.
//
// The client owns its socket to the server, so the outbound tells it what the core's
// own sockets get from internet.RequiredSocketController: the routing mark (Linux) or
// the interface (Windows) that keeps the socket out of the tunnel.
package shadowquic

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/socks"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// startRetry is how long a failed start is reported to later flows without another try:
// a missing program or a refused configuration would otherwise be retried per flow.
const startRetry = 2 * time.Second

// lookupRetry is how long after the path to the server could not be read, following a network change,
// new flows keep the running client without another lookup (Elarni): a lookup runs under the outbound's
// lock, and each flow would wait for one that fails.
var lookupRetry = startRetry

// lookupTimeout bounds server resolution in locate and keepsServer so a hanging OS resolver
// cannot stall Client.Close() or keep path replacement wedged indefinitely (Elarni).
var lookupTimeout = 10 * time.Second

type valuesContext struct {
	context.Context
	values context.Context
}

func (c valuesContext) Value(key any) any {
	if v := c.Context.Value(key); v != nil {
		return v
	}
	return c.values.Value(key)
}

type Client struct {
	config   *ClientConfig
	policy   policy.Manager
	up, down stats.Counter

	mu      sync.Mutex
	current *upstream // the client of new flows
	// draining are clients a network change replaced that still carry flows (Elarni): each stops with its
	// last flow, or at a change that leaves its interface without a way to the server.
	draining []*upstream
	failed   error
	failedAt time.Time
	// lookupFailedAt is when the path to the server could last not be read after a change.
	lookupFailedAt time.Time
	// replacing is true while a goroutine runs locateServer/start for a path move outside c.mu.
	replacing bool
	// starting is non-nil while a goroutine performs a cold start (current == nil) outside c.mu.
	starting chan struct{}
	// inFlight tracks active start/replace calls so Close waits for any started client to be stopped.
	inFlight    sync.WaitGroup
	closeCtx    context.Context
	closeCancel context.CancelFunc
	unwatch     func()
	closed      bool
	// moved is set when the sockets of the core may now take another path to the server. It stays set until
	// a lookup read that path (Elarni).
	moved atomic.Bool
}

// upstream is one running ShadowQUIC client.
type upstream struct {
	native  nativeClient
	address string // of its SOCKS5 listener
	login   *protocol.MemoryUser
	server  netip.AddrPort // the address it connects to
	binding binding
	flows   atomic.Int64 // the flows that use it; incremented under Client.mu, decremented atomically
	stopped bool         // taken out of use, to be stopped by whoever did that; under Client.mu
}

// nativeClient is a running ShadowQUIC client, in this process or a child.
type nativeClient interface {
	Port() uint16
	Running() bool
	Stop()
}

// binding is what keeps a socket to the server out of the tunnel. The zero value is a
// socket the system routes by itself.
type binding struct {
	mark  uint32 // Linux routing mark
	index uint32 // Windows interface index
}

// settings is what the ShadowQUIC client reads (native/elarni-shadowquic).
type settings struct {
	Server             string   `json:"server"`
	ServerName         string   `json:"serverName"`
	Username           string   `json:"username"`
	Password           string   `json:"password"`
	ALPN               []string `json:"alpn,omitempty"`
	CongestionControl  string   `json:"congestionControl,omitempty"`
	ZeroRTT            bool     `json:"zeroRtt"`
	UDPOverStream      bool     `json:"udpOverStream"`
	InitialMTU         uint32   `json:"initialMtu,omitempty"`
	MinMTU             uint32   `json:"minMtu,omitempty"`
	FwMark             uint32   `json:"fwMark,omitempty"`
	BindInterfaceIndex uint32   `json:"bindInterfaceIndex,omitempty"`
	ProtectPath        string   `json:"protectPath,omitempty"`
	SocksUsername      string   `json:"socksUsername"`
	SocksPassword      string   `json:"socksPassword"`
}

func NewClient(ctx context.Context, config *ClientConfig) (*Client, error) {
	if config.Address == nil || config.Port == 0 || config.Port > 65535 || config.Username == "" || config.Password == "" || config.ServerName == "" {
		return nil, errors.New("invalid ShadowQUIC client configuration")
	}
	v := core.MustFromContext(ctx)
	closeCtx, closeCancel := context.WithCancel(context.Background())
	c := &Client{
		config:      config,
		policy:      v.GetFeature(policy.ManagerType()).(policy.Manager),
		closeCtx:    closeCtx,
		closeCancel: closeCancel,
	}
	if h := session.FullHandlerFromContext(ctx); h != nil && h.Tag() != "" {
		sm := v.GetFeature(stats.ManagerType()).(stats.Manager)
		c.up = sm.GetCounter("outbound>>>" + h.Tag() + ">>>traffic>>>uplink")
		c.down = sm.GetCounter("outbound>>>" + h.Tag() + ">>>traffic>>>downlink")
	}
	return c, nil
}

var _ proxy.LargePacketCarrier = (*Client)(nil)

// CarriesLargePackets implements proxy.LargePacketCarrier.
func (c *Client) CarriesLargePackets() {}

// Process implements proxy.Outbound. The dialer is unused: the ShadowQUIC client owns
// the socket to the server, and the hop to the client is loopback.
func (c *Client) Process(ctx context.Context, link *transport.Link, _ internet.Dialer) error {
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 || !outbounds[len(outbounds)-1].Target.IsValid() {
		return errors.New("ShadowQUIC target not specified")
	}
	ob := outbounds[len(outbounds)-1]
	ob.Name, ob.CanSpliceCopy = "shadowquic", 3
	target := ob.Target

	conn, up, err := c.connect(ctx)
	if err != nil {
		return errors.New("ShadowQUIC client unavailable").Base(err)
	}
	// Elarni: the flow holds its client until it ends, also when a network change gave new flows another.
	defer c.release(up)
	defer conn.Close()

	request := &protocol.RequestHeader{Version: 5, Command: protocol.RequestCommandTCP, Address: target.Address, Port: target.Port, User: up.login}
	var localUDP *net.UDPConn
	var udpClientBind *xnet.Destination
	if target.Network == xnet.Network_UDP {
		request.Command = protocol.RequestCommandUDP
		// Bind our loopback UDP socket BEFORE UDP ASSOCIATE and advertise its port over the
		// authenticated control connection so another local process cannot claim the relay first.
		localUDP, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return errors.New("failed to bind local UDP socket for ShadowQUIC").Base(err)
		}
		defer localUDP.Close()
		bound := localUDP.LocalAddr().(*net.UDPAddr)
		dest := xnet.UDPDestination(xnet.IPAddress(bound.IP), xnet.Port(bound.Port))
		udpClientBind = &dest
	}
	p := c.policy.ForLevel(0)
	_ = conn.SetDeadline(time.Now().Add(p.Timeouts.Handshake))
	relay, err := socks.ClientHandshakeWithUDPClient(request, conn, conn, udpClientBind)
	if err != nil {
		return errors.New("ShadowQUIC client refused the flow").Base(err)
	}
	_ = conn.SetDeadline(time.Time{})

	var detached context.Context
	var detach context.CancelFunc
	if session.TimeoutOnlyFromContext(ctx) {
		detached, detach = context.WithCancel(context.Background())
	}
	ctx, cancel := context.WithCancel(ctx)
	end := func() {
		cancel()
		if detach != nil {
			detach()
		}
	}
	timer := signal.CancelAfterInactivity(ctx, end, p.Timeouts.ConnectionIdle)

	var reader buf.Reader
	var writer buf.Writer
	if request.Command == protocol.RequestCommandTCP {
		reader, writer = buf.NewReader(conn), buf.NewWriter(conn)
	} else {
		// Reuse the pre-bound loopback socket locked to the ShadowQUIC relay's port.
		datagrams := &boundLoopbackUDPConn{
			UDPConn: localUDP,
			peer:    &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(relay.Port)},
		}
		// Elarni: the association lives as long as its control connection (SOCKS5), which the client closes
		// when it ends: stopped for a lost interface, by Close or after its listener failed, or crashed. Its
		// datagram socket is not told, so an idle flow would wait for its timeout. A client a change only
		// replaced keeps the connection open, and its flows go on.
		go func() {
			var control [1]byte
			for {
				if _, err := conn.Read(control[:]); err != nil {
					end()
					return
				}
			}
		}()
		counted := c.count(datagrams)
		reader, writer = &socks.UDPReader{Reader: counted}, &socks.UDPWriter{Writer: counted, Request: request}
	}
	requestDone := func() error {
		defer timer.SetTimeout(p.Timeouts.DownlinkOnly)
		return buf.Copy(link.Reader, writer, buf.UpdateActivity(timer))
	}
	responseDone := func() error {
		defer timer.SetTimeout(p.Timeouts.UplinkOnly)
		return buf.Copy(reader, link.Writer, buf.UpdateActivity(timer))
	}
	if detached != nil {
		ctx = detached
	}
	if err := task.Run(ctx, requestDone, task.OnSuccess(responseDone, task.Close(link.Writer))); err != nil {
		return errors.New("connection ends").Base(err)
	}
	return nil
}

// boundLoopbackUDPConn adapts a pre-bound net.UDPConn to a single loopback peer so the
// same local port announced in SOCKS5 UDP ASSOCIATE carries every datagram and rejects
// datagrams from any other local port.
type boundLoopbackUDPConn struct {
	*net.UDPConn
	peer *net.UDPAddr
}

func (c *boundLoopbackUDPConn) Read(b []byte) (int, error) {
	for {
		n, addr, err := c.UDPConn.ReadFromUDP(b)
		if err != nil {
			return 0, err
		}
		if addr == nil || !addr.IP.Equal(c.peer.IP) || addr.Port != c.peer.Port {
			continue
		}
		return n, nil
	}
}

func (c *boundLoopbackUDPConn) Write(b []byte) (int, error) {
	return c.UDPConn.WriteToUDP(b, c.peer)
}

func (c *boundLoopbackUDPConn) RemoteAddr() net.Addr {
	return c.peer
}

// count adds a flow's bytes to the outbound's traffic counters, when it has them.
func (c *Client) count(conn net.Conn) net.Conn {
	if c.up == nil && c.down == nil {
		return conn
	}
	return &stat.CounterConnection{Connection: conn, ReadCounter: c.down, WriteCounter: c.up}
}

// connect opens a connection to the listener of the client for a new flow, starting a client first when
// none runs, and counts the flow on that client: the caller gives it back with release. A listener that is
// gone is replaced once.
func (c *Client) connect(ctx context.Context) (net.Conn, *upstream, error) {
	for attempt := 0; ; attempt++ {
		up, err := c.upstream(ctx)
		if err != nil {
			return nil, nil, err
		}
		var dialer net.Dialer
		conn, err := dialer.DialContext(ctx, "tcp4", up.address)
		if err == nil {
			return c.count(conn), up, nil
		}
		c.release(up)
		if attempt > 0 || ctx.Err() != nil {
			return nil, nil, err
		}
		c.discard(up)
	}
}

// upstream returns the client for a new flow, started or replaced as needed, with the flow counted on it.
func (c *Client) upstream(ctx context.Context) (*upstream, error) {
	up, old, err := c.pick(ctx)
	if old != nil {
		old.native.Stop()
	}
	return up, err
}

// pick chooses or starts the client for a new flow. Lookups and client starts run outside c.mu so
// other flows, release(), stopLost() and Close() never stall behind slow DNS or startup.
// old is a client taken out of use (ended by itself or replaced while no flow used it) to stop.
func (c *Client) pick(ctx context.Context) (up *upstream, old *upstream, err error) {
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return nil, nil, os.ErrClosed
		}
		c.watch()
		cur := c.current
		if cur != nil && cur.native.Running() {
			// Elarni: after a lookup failed the move stays pending, and flows keep the client that runs
			// without each waiting for another lookup until lookupRetry passed, or while one runs.
			if !c.moved.Load() || c.replacing || time.Since(c.lookupFailedAt) < lookupRetry {
				cur.flows.Add(1)
				c.mu.Unlock()
				return cur, nil, nil
			}
			c.replacing = true
			c.moved.Store(false)
			c.inFlight.Add(1)
			c.mu.Unlock()
			return c.replaceAfterMove(ctx, cur)
		}
		if cur != nil {
			c.current = nil
			if cur.flows.Load() > 0 && cur.native.Running() {
				c.draining = append(c.draining, cur)
			} else if c.forget(cur) {
				old = cur
			}
		}
		if c.failed != nil && time.Since(c.failedAt) < startRetry {
			err = c.failed
			c.mu.Unlock()
			return nil, old, err
		}
		if wait := c.starting; wait != nil {
			c.mu.Unlock()
			if old != nil {
				old.native.Stop()
				old = nil
			}
			select {
			case <-wait:
				continue
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			}
		}
		wait := make(chan struct{})
		c.starting = wait
		c.moved.Store(false)
		c.inFlight.Add(1)
		c.mu.Unlock()
		return c.startCold(ctx, wait, old)
	}
}

func (c *Client) ownedContext() context.Context {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closeCtx == nil {
		c.closeCtx, c.closeCancel = context.WithCancel(context.Background())
		if c.closed {
			c.closeCancel()
		}
	}
	return c.closeCtx
}

func (c *Client) lookupContext(flow context.Context) (context.Context, context.CancelFunc) {
	base := c.ownedContext()
	if flow != nil {
		base = valuesContext{Context: base, values: flow}
	}
	return context.WithTimeout(base, lookupTimeout)
}

// replaceAfterMove checks whether the server's path actually moved and starts a replacement client,
// all outside c.mu so running flows, release(), and stopLost() are never blocked.
func (c *Client) replaceAfterMove(ctx context.Context, cur *upstream) (up *upstream, old *upstream, err error) {
	defer c.inFlight.Done()
	// The client's socket follows the routes unless it is bound to an interface that is no longer the
	// one to use, or the server's resolved address moved away from the one it connects to.
	locCtx, locCancel := c.lookupContext(ctx)
	now, nowBound, locErr := locateServer(c, locCtx)
	locCancel()
	if locErr != nil {
		c.mu.Lock()
		c.replacing = false
		// An unreadable path keeps the client that runs; a later flow looks again (Elarni).
		c.moved.Store(true)
		c.lookupFailedAt = time.Now()
		if c.closed {
			c.mu.Unlock()
			return nil, nil, os.ErrClosed
		}
		if active := c.current; active != nil && active.native.Running() {
			active.flows.Add(1)
			c.mu.Unlock()
			return active, nil, nil
		}
		c.mu.Unlock()
		return c.pick(ctx)
	}
	if nowBound == cur.binding && c.keepsServer(ctx, cur.server, now) {
		c.mu.Lock()
		c.replacing = false
		if c.closed {
			c.mu.Unlock()
			return nil, nil, os.ErrClosed
		}
		if active := c.current; active != nil && active.native.Running() {
			active.flows.Add(1)
			c.mu.Unlock()
			return active, nil, nil
		}
		c.mu.Unlock()
		return c.pick(ctx)
	}
	// Elarni: the old client is not stopped, which cut every flow on it; see release and stopLost.
	errors.LogInfo(ctx, "the path to the ShadowQUIC server moved; new flows go to a new client, the old one carries its ", cur.flows.Load(), " flows to their end")
	next, startErr := c.start(now, nowBound)
	c.mu.Lock()
	c.replacing = false
	if c.closed {
		c.mu.Unlock()
		if next != nil {
			next.native.Stop()
		}
		return nil, nil, os.ErrClosed
	}
	if startErr != nil {
		c.failed, c.failedAt = startErr, time.Now()
		if previous := c.current; previous != nil {
			c.current = nil
			if previous.flows.Load() > 0 && previous.native.Running() {
				c.draining = append(c.draining, previous)
			} else if c.forget(previous) {
				old = previous
			}
		}
		c.mu.Unlock()
		return nil, old, startErr
	}
	if previous := c.current; previous != nil {
		c.current = nil
		if previous.flows.Load() > 0 && previous.native.Running() {
			c.draining = append(c.draining, previous)
		} else if c.forget(previous) {
			old = previous
		}
	}
	next.flows.Store(1)
	c.failed, c.current = nil, next
	c.mu.Unlock()
	return next, old, nil
}

// startCold performs an initial (or post-stop) lookup and client start outside c.mu.
func (c *Client) startCold(ctx context.Context, wait chan struct{}, old *upstream) (*upstream, *upstream, error) {
	defer func() {
		c.mu.Lock()
		if c.starting == wait {
			c.starting = nil
		}
		c.mu.Unlock()
		close(wait)
		c.inFlight.Done()
	}()
	locCtx, locCancel := c.lookupContext(ctx)
	server, bound, err := locateServer(c, locCtx)
	locCancel()
	if err != nil {
		err = errors.New("failed to resolve the ShadowQUIC server").Base(err)
	}
	var up *upstream
	if err == nil {
		up, err = c.start(server, bound)
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		if up != nil {
			up.native.Stop()
		}
		return nil, old, os.ErrClosed
	}
	if err != nil {
		c.failed, c.failedAt = err, time.Now()
		c.mu.Unlock()
		return nil, old, err
	}
	up.flows.Store(1)
	c.failed, c.current = nil, up
	c.mu.Unlock()
	return up, old, nil
}

// keepsServer reports whether the running client's server address is still valid after a change:
// identical, or still among the domain's resolved records of the same family (avoiding churn on
// round-robin DNS records).
func (c *Client) keepsServer(ctx context.Context, current, next netip.AddrPort) bool {
	if current == next {
		return true
	}
	if current.Port() != next.Port() || current.Addr().Is6() != next.Addr().Is6() {
		return false
	}
	addr := c.config.Address.AsAddress()
	if !addr.Family().IsDomain() {
		return false
	}
	lookupCtx, cancel := c.lookupContext(ctx)
	defer cancel()
	ips, err := lookupServerAddrs(lookupCtx, addr.Domain())
	if err != nil {
		return false
	}
	for _, ip := range ips {
		if ip.Unmap() == current.Addr() {
			return true
		}
	}
	return false
}

// release gives back the client a flow used. A client a change replaced stops with its last flow.
func (c *Client) release(up *upstream) {
	if up.flows.Add(-1) > 0 {
		return
	}
	c.mu.Lock()
	last := up.flows.Load() == 0 && up != c.current && c.forget(up)
	c.mu.Unlock()
	if last {
		up.native.Stop()
	}
}

// forget takes a client out of use and reports whether the caller is the one to stop it; under c.mu.
func (c *Client) forget(up *upstream) bool {
	if up.stopped {
		return false
	}
	up.stopped = true
	if c.current == up {
		c.current = nil
	}
	c.draining = slices.DeleteFunc(c.draining, func(d *upstream) bool { return d == up })
	return true
}

// watch follows the network changes once a client runs; under c.mu.
func (c *Client) watch() {
	if c.unwatch != nil {
		return
	}
	changes, done, ended := make(chan struct{}, 1), make(chan struct{}), make(chan struct{})
	remove := internet.OnSocketPathChange(func() {
		c.moved.Store(true)
		select {
		case changes <- struct{}{}:
		default:
		}
	})
	go func() {
		defer close(ended)
		for {
			select {
			case <-changes:
				c.stopLost()
			case <-done:
				return
			}
		}
	}()
	c.unwatch = func() {
		remove()
		close(done)
		<-ended
	}
}

// stopLost stops, after a network change, each client whose interface no longer reaches the server
// (Elarni): its flows cannot go on, so they end at once instead of when they time out, and a new flow gets
// a client where the server is reached. A client that reaches it keeps its flows.
func (c *Client) stopLost() {
	// The checks run outside the lock; a change during them may have brought an interface back, and its own
	// stopLost, which follows this one, decides instead.
	generation := internet.PathGeneration()
	c.mu.Lock()
	running := slices.Clone(c.draining)
	if c.current != nil {
		running = append(running, c.current)
	}
	c.mu.Unlock()
	var lost []*upstream
	for _, up := range running {
		if bindingLost(up.binding, up.server) {
			lost = append(lost, up)
		}
	}
	if len(lost) == 0 {
		return
	}
	c.mu.Lock()
	if internet.PathGeneration() != generation {
		c.mu.Unlock()
		return
	}
	lost = slices.DeleteFunc(lost, func(up *upstream) bool { return !c.forget(up) })
	c.mu.Unlock()
	for _, up := range lost {
		errors.LogInfo(context.Background(), "the interface of a ShadowQUIC client no longer reaches ", up.server, "; stopping it with its flows")
		up.native.Stop()
	}
}

func (c *Client) start(server netip.AddrPort, binding binding) (*upstream, error) {
	var secret [32]byte
	common.Must2(rand.Read(secret[:]))
	username, password := hex.EncodeToString(secret[:16]), hex.EncodeToString(secret[16:])
	protect, err := protectSocketPath()
	if err != nil {
		return nil, errors.New("cannot protect the sockets of the ShadowQUIC client").Base(err)
	}
	description, err := json.Marshal(settings{Server: server.String(), ServerName: c.config.ServerName,
		Username: c.config.Username, Password: c.config.Password, ALPN: c.config.Alpn,
		CongestionControl: c.config.CongestionControl, ZeroRTT: c.config.ZeroRtt, UDPOverStream: c.config.UdpOverStream,
		InitialMTU: c.config.InitialMtu, MinMTU: c.config.MinMtu, FwMark: binding.mark, BindInterfaceIndex: binding.index,
		ProtectPath: protect, SocksUsername: username, SocksPassword: password})
	if err != nil {
		return nil, err
	}
	native, err := startClient(description)
	if err != nil {
		return nil, err
	}
	return &upstream{native: native, address: net.JoinHostPort("127.0.0.1", strconv.Itoa(int(native.Port()))),
		login:  &protocol.MemoryUser{Account: &socks.Account{Username: username, Password: password}},
		server: server, binding: binding}, nil
}

// locate resolves the server the way the core's own sockets do and reads, from a socket
// the core would use for it, what keeps that socket out of the tunnel.
func (c *Client) locate(ctx context.Context) (netip.AddrPort, binding, error) {
	lookupCtx, cancel := c.lookupContext(ctx)
	defer cancel()
	destination := xnet.UDPDestination(c.config.Address.AsAddress(), xnet.Port(c.config.Port))
	conn, err := internet.DialSystem(lookupCtx, destination, nil)
	if err != nil {
		return netip.AddrPort{}, binding{}, err
	}
	defer conn.Close()
	wrapper, ok := conn.(*xnet.PacketConnWrapper)
	if !ok {
		return netip.AddrPort{}, binding{}, errors.New("unexpected socket type")
	}
	resolved, ok := wrapper.Dest.(*net.UDPAddr)
	if !ok {
		return netip.AddrPort{}, binding{}, errors.New("unexpected address type")
	}
	server := resolved.AddrPort()
	server = netip.AddrPortFrom(server.Addr().Unmap().WithZone(""), server.Port())
	var bound binding
	if socket, ok := wrapper.PacketConn.(interface {
		SyscallConn() (syscall.RawConn, error)
	}); ok {
		if raw, err := socket.SyscallConn(); err == nil {
			bound = readBinding(raw, server.Addr().Is6())
		}
	}
	return server, bound, nil
}

// discard stops a client whose listener no longer accepts.
func (c *Client) discard(up *upstream) {
	c.mu.Lock()
	stop := c.forget(up)
	c.mu.Unlock()
	if stop {
		up.native.Stop()
	}
}

// Close stops every client: the one of new flows and, Elarni, those that still carried flows after a change.
// A start under way holds the lock, so its client is among them.
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	cancel := c.closeCancel
	all := slices.Clone(c.draining)
	if c.current != nil {
		all = append(all, c.current)
	}
	all = slices.DeleteFunc(all, func(up *upstream) bool { return !c.forget(up) })
	unwatch := c.unwatch
	c.unwatch = nil
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if unwatch != nil {
		unwatch()
	}
	// A client program may take programStopTimeout to end; they end side by side.
	// Also wait for any in-flight start/replace to notice c.closed and stop its client.
	var stopping sync.WaitGroup
	for _, up := range all {
		stopping.Go(up.native.Stop)
	}
	stopping.Wait()
	c.inFlight.Wait()
	return nil
}

// startClient is how the outbound starts its client; tests pick one of the two ways.
var startClient = startNative

// locateServer reads the path to the server; tests stand in for a network change.
var locateServer = (*Client).locate

// lookupServerAddrs resolves all IPs for a domain server so round-robin DNS rotation does not
// needlessly replace a running client whose address is still in the record set.
var lookupServerAddrs = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return xnet.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// protectSocketPath names the protect server the client asks to protect its sockets (protect.go), or ""
// where its sockets need no protection (Elarni). Every client gets it, also one that replaces another.
var protectSocketPath = func() (string, error) { return "", nil }

// bindingLost tells whether a client's interface no longer reaches its server (Elarni); tests stand in
// for the platform's rule.
var bindingLost = interfaceLost

// startNative runs a client that is part of this process, or else the client program.
func startNative(description []byte) (nativeClient, error) {
	if client, err := startLinked(description); err != errNotLinked {
		return client, err
	}
	return startProgram(description)
}

var errNotLinked = errors.New("the ShadowQUIC client is not part of this program")

// logLine passes a warning or an error of the client to the core's log.
func logLine(line string) {
	errors.LogWarning(context.Background(), "shadowquic: ", line)
}

func init() {
	common.Must(common.RegisterConfig((*ClientConfig)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return NewClient(ctx, config.(*ClientConfig))
	}))
}
