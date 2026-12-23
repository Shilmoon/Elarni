// Package tuic integrates the TUIC v5 client with Xray's socket and lifecycle owners.
package tuic

import (
	"context"
	"crypto/tls"
	goerrors "errors"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	quicgo "github.com/sagernet/quic-go"
	qtls "github.com/sagernet/sing-quic"
	quic "github.com/sagernet/sing-quic/tuic"
	M "github.com/sagernet/sing/common/metadata"
	ST "github.com/sagernet/sing/common/tls"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/probe"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	xTLS "github.com/xtls/xray-core/transport/internet/tls"
	"github.com/xtls/xray-core/transport/pipe"
)

type Client struct {
	mu       sync.Mutex
	config   *ClientConfig
	stream   *internet.MemoryStreamConfig
	policy   policy.Manager
	up, down stats.Counter
	current  *upstream   // takes new flows
	retired  []*upstream // keep their flows after a socket path change
	unwatch  func()
	closed   bool
}

// upstream is one sing-quic client, which holds one connection, and the sockets it dialed.
type upstream struct {
	*quic.Client
	sockets *socketDialer
	cancel  context.CancelFunc
	// handshakes spaces the client's handshakes after failed ones (see open). Each upstream has
	// its own: the first handshake after a socket path change starts at once.
	handshakes *handshakes
}

func (u *upstream) close() {
	u.cancel()
	u.handshakes.Reset() // the flows waiting to dial learn at once that it is closed
	u.CloseWithError(os.ErrClosed)
	u.sockets.Close()
}

// probeBound is how long a connection may stay silent after a socket path change.
var probeBound = 5 * time.Second

// handshakeTimeout bounds the QUIC handshake, over all addresses of a server name together.
var handshakeTimeout = 10 * time.Second

var errRetired = goerrors.New("TUIC connection retired")

func NewClient(ctx context.Context, config *ClientConfig) (*Client, error) {
	if config.Address == nil || config.Port == 0 || config.Port > 65535 || len(config.Uuid) != 16 || config.Heartbeat <= 0 {
		return nil, errors.New("invalid TUIC client configuration")
	}
	stream, ok := session.StreamSettingsFromContext(ctx).(*internet.MemoryStreamConfig)
	if !ok || xTLS.ConfigFromStreamSettings(stream) == nil {
		return nil, errors.New("TUIC requires TLS")
	}
	v := core.MustFromContext(ctx)
	c := &Client{config: config, stream: stream, policy: v.GetFeature(policy.ManagerType()).(policy.Manager)}
	if h := session.FullHandlerFromContext(ctx); h != nil && h.Tag() != "" {
		sm := v.GetFeature(stats.ManagerType()).(stats.Manager)
		c.up = sm.GetCounter("outbound>>>" + h.Tag() + ">>>traffic>>>uplink")
		c.down = sm.GetCounter("outbound>>>" + h.Tag() + ">>>traffic>>>downlink")
	}
	return c, nil
}

// initialize keeps shared offers owned by this outbound, never by one stream.
func (c *Client) initialize(ctx context.Context, dialer internet.Dialer) (*upstream, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, os.ErrClosed
	}
	if c.current != nil {
		return c.current, nil
	}
	if c.unwatch == nil {
		moves, done := make(chan struct{}, 1), make(chan struct{})
		remove := internet.OnSocketPathChange(func() {
			select {
			case moves <- struct{}{}:
			default:
			}
		})
		c.unwatch = func() { remove(); close(done) }
		go coalesce(moves, done, c.moved)
	}
	destination := xnet.UDPDestination(c.config.Address.AsAddress(), xnet.Port(c.config.Port))
	owner := &session.Outbound{Target: destination, Name: "tuic"}
	dialer.SetOutboundGateway(ctx, owner)
	// Copy only the physical gateway; the upstream session owns no foreground request.
	ownerCtx := session.ContextWithOutbounds(context.WithoutCancel(ctx), []*session.Outbound{owner})
	ownerCtx, cancel := context.WithCancel(ownerCtx)
	tlsSettings := xTLS.ConfigFromStreamSettings(c.stream)
	tlsConfig := tlsSettings.GetTLSConfig(xTLS.WithDestination(destination))
	if len(tlsSettings.NextProtocol) == 0 {
		tlsConfig.NextProtos = []string{"h3"}
	}
	tlsConfig.MinVersion = tls.VersionTLS13
	var id [16]byte
	copy(id[:], c.config.Uuid)
	sockets := &socketDialer{sockopt: c.stream.SocketSettings, sockets: make(map[*ownedSocket]struct{})}
	sockets.handshakes = &handshakes{}
	client, err := quic.NewClient(quic.ClientOptions{Context: ownerCtx, Dialer: sockets,
		ServerAddress: M.ParseSocksaddr(destination.NetAddr()), TLSConfig: &tlsAdapter{config: tlsConfig, timeout: handshakeTimeout, handshakes: sockets.handshakes},
		UUID: id, Password: c.config.Password, CongestionControl: c.config.CongestionControl,
		UDPStream: c.config.UdpStream, Heartbeat: time.Duration(c.config.Heartbeat), ZeroRTTHandshake: c.config.ZeroRttHandshake,
		QUICOptions: clientQUICOptions})
	if err != nil {
		cancel()
		return nil, errors.New("invalid TUIC options")
	}
	c.current = &upstream{Client: client, sockets: sockets, cancel: cancel, handshakes: sockets.handshakes}
	return c.current, nil
}

// moved hands new flows to a new connection and checks the old ones that still carry flows: one
// whose path is there and dead is closed, one that answers keeps its flows and closes after the
// last, and one without any route waits for a network (see internet.CarrierWatch). A connection
// that answered after one change is checked again after the next.
func (c *Client) moved() {
	c.mu.Lock()
	var drained []*upstream
	c.retired = slices.DeleteFunc(c.retired, func(u *upstream) bool {
		if len(u.sockets.open()) == 0 {
			drained = append(drained, u)
			return true
		}
		return false
	})
	old := c.current
	if old != nil {
		c.current = nil
		// Elarni: its client must not dial the server again: no check would watch that connection.
		old.sockets.retire()
		c.retired = append(c.retired, old)
	}
	live := slices.Clone(c.retired)
	c.mu.Unlock()
	for _, u := range drained {
		u.close()
	}
	for _, u := range live {
		u.check()
	}
	if old != nil {
		// the flows waiting for its next handshake take the new upstream's, which starts at once
		old.handshakes.Reset()
		old.SetKeepIdleConnections(false)
		// a dial that finished meanwhile has no flow left
		time.AfterFunc(probeBound, old.CloseIdleConnections)
	}
}

// check checks the upstream's connections after the latest network change.
func (u *upstream) check() {
	for _, socket := range u.sockets.open() {
		socket.watch.Check(socket.carrier(), probeBound)
	}
}

// any reports whether one of the upstream's connections meets ok.
func (u *upstream) any(ok func(*internet.CarrierWatch) bool) bool {
	for _, socket := range u.sockets.open() {
		if ok(&socket.watch) {
			return true
		}
	}
	return false
}

// liveAnswered reports whether u has an open QUIC connection proven alive since the move.
func (u *upstream) liveAnswered() bool {
	for _, socket := range u.sockets.open() {
		if !socket.watch.Proven() {
			continue
		}
		if conn := socket.quic.Load(); conn != nil && conn.Context().Err() == nil {
			return true
		}
	}
	return false
}

// canFallback reports whether a fresh dial failed because the new path could not reach the server,
// rather than because the server rejected TLS/auth or the caller gave up.
// One address of the server's name that refused the dial is enough to refuse, whichever address failed
// last. A local failure of another kind decides nothing beside an address that was out of reach.
func canFallback(ctx context.Context, err error) bool {
	return err != nil && ctx.Err() == nil && !refused(err) && slices.ContainsFunc(internet.UDPDialFailures(err), unreachable)
}

// refused reports whether an address that the failed dial err tried answered, and the answer failed the
// dial. A refused certificate is a TransportError; a socket that cannot send fails with its own error.
func refused(err error) bool {
	return slices.ContainsFunc(internet.UDPDialFailures(err), func(err error) bool {
		var transport *quicgo.TransportError
		var application *quicgo.ApplicationError
		var version *quicgo.VersionNegotiationError
		var reset *quicgo.StatelessResetError
		return goerrors.As(err, &transport) || goerrors.As(err, &application) && application.Remote ||
			goerrors.As(err, &version) || goerrors.As(err, &reset)
	})
}

// unreachable reports whether err, the failure of a dial to one address, says that nothing answered there.
func unreachable(err error) bool {
	if internet.IsNoRoute(err) {
		return true
	}
	var dnsErr *net.DNSError
	if goerrors.As(err, &dnsErr) {
		return true
	}
	if goerrors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return goerrors.As(err, &ne) && ne.Timeout()
}

// dialTCP opens a TCP flow on the connection new flows take (see open).
func (c *Client) dialTCP(ctx context.Context, dialer internet.Dialer, target xnet.Destination) (conn net.Conn, err error) {
	err = c.open(ctx, dialer, func(ctx context.Context, client *quic.Client) (err error) {
		conn, err = client.DialConn(ctx, M.ParseSocksaddr(target.NetAddr()))
		return err
	})
	return conn, err
}

// listenUDP opens a UDP flow on the connection new flows take (see open).
func (c *Client) listenUDP(ctx context.Context, dialer internet.Dialer) (conn net.PacketConn, err error) {
	err = c.open(ctx, dialer, func(ctx context.Context, client *quic.Client) (err error) {
		conn, err = client.ListenPacket(ctx)
		return err
	})
	return conn, err
}

// open runs flow on the connection new flows take. When a fresh dial fails because the new path
// cannot reach the server, it falls back to a retired connection (see fallback). After a failed
// handshake the next one waits for its step (internet.RedialBackoff): meanwhile a flow takes a
// retired connection at once if one is usable and the server did not refuse that handshake, but
// no longer than the step, else waits within its own deadline. The flows still waiting when the
// step ends share sing-quic's one dial, whose handshake gets its whole timeout from then, and each
// gets that handshake's result (see handshakes); a flow that gave up starts none. When a concurrent
// path change retired the upstream initialize just returned (errRetired), it retries on the new
// current connection before trying fallback.
func (c *Client) open(ctx context.Context, dialer internet.Dialer, flow func(context.Context, *quic.Client) error) error {
	var u *upstream
	var err error
	for range 2 {
		u, err = c.initialize(ctx, dialer)
		if err != nil {
			return err
		}
		if over, running := u.handshakes.Step(); running {
			if !refused(u.handshakes.latest()) {
				asking, stop := internet.ContextUntil(ctx, over)
				retired := c.fallback(asking)
				if retired != nil && flow(asking, retired.Client) == nil {
					stop()
					return nil
				}
				stop()
			}
			select {
			case <-over:
			case <-ctx.Done():
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			// a socket path change ends the wait: the handshake goes on the new path
			if u, err = c.initialize(ctx, dialer); err != nil {
				return err
			}
		}
		if err := ctx.Err(); err != nil { // sing-quic would start a handshake that outlives the flow
			return err
		}
		if err = flow(ctx, u.Client); err == nil {
			return nil
		}
		if goerrors.Is(err, errRetired) {
			continue
		}
		if goerrors.Is(err, errRedialWait) { // the handshake the flow came for failed meanwhile
			latest := u.handshakes.latest()
			if ctx.Err() == nil && (goerrors.Is(latest, context.Canceled) || goerrors.Is(latest, context.DeadlineExceeded)) {
				if _, running := u.handshakes.Step(); !running {
					continue
				}
			}
			err = latest
		}
		break
	}
	if !canFallback(ctx, err) {
		return err
	}
	if retired := c.fallback(ctx); retired == nil || flow(ctx, retired.Client) != nil {
		return err
	}
	return nil
}

// fallback is a retired connection for new flows while a new one cannot be had: one that answered
// after the latest network change, else one waiting for a network (in a handoff's gap no dial
// gets through, and a retired socket follows the route to the new network once it is up), else
// one whose check still runs, once it answered. Never one whose path is there and dead.
func (c *Client) fallback(ctx context.Context) *upstream {
	c.mu.Lock()
	var candidates []*upstream
	if !c.closed {
		for _, u := range slices.Backward(c.retired) {
			if len(u.sockets.open()) > 0 {
				candidates = append(candidates, u)
			}
		}
	}
	c.mu.Unlock()
	for _, u := range candidates {
		if u.any((*internet.CarrierWatch).Proven) {
			return u
		}
	}
	for _, u := range candidates {
		if u.any((*internet.CarrierWatch).Offline) {
			return u
		}
	}
	ctx, cancel := context.WithTimeout(ctx, probeBound+time.Second)
	defer cancel()
	for _, u := range candidates {
		if u.any(func(w *internet.CarrierWatch) bool { return w.Usable(ctx) }) {
			return u
		}
	}
	return nil
}

// coalesce runs pass once for a burst of signals on moves, at most once per probeBound.
func coalesce(moves, done <-chan struct{}, pass func()) {
	for {
		select {
		case <-moves:
		case <-done:
			return
		}
		pass()
		select {
		case <-time.After(probeBound):
		case <-done:
			return
		}
	}
}

func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	all := c.retired
	if c.current != nil {
		all = append(all, c.current)
	}
	c.current, c.retired = nil, nil
	unwatch := c.unwatch
	c.mu.Unlock()
	if unwatch != nil {
		unwatch()
	}
	for _, u := range all {
		u.close()
	}
	return nil
}

var _ proxy.LargePacketCarrier = (*Client)(nil)

// CarriesLargePackets implements proxy.LargePacketCarrier.
func (c *Client) CarriesLargePackets() {}

func (c *Client) Process(ctx context.Context, link *transport.Link, dialer internet.Dialer) error {
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 || !outbounds[len(outbounds)-1].Target.IsValid() {
		return errors.New("TUIC target not specified")
	}
	ob := outbounds[len(outbounds)-1]
	ob.Name, ob.CanSpliceCopy = "tuic", 3
	target := ob.Target
	connection := ctx // ends when the connection is cut; ctx below also when it is idle
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	p := c.policy.ForLevel(0)
	timer := signal.CancelAfterInactivity(ctx, cancel, p.Timeouts.ConnectionIdle)
	defer timer.SetTimeout(0)
	var reader buf.Reader
	var writer buf.Writer
	var closer io.Closer
	var handshake func() error
	if target.Network == xnet.Network_TCP {
		conn, err := c.dialTCP(ctx, dialer, target)
		if err != nil {
			return err
		}
		// sing-quic sends CONNECT with the first payload; a server that speaks
		// first needs it alone once the client stays silent.
		if lazy, ok := conn.(interface{ NeedHandshake() bool }); ok {
			handshake = func() error {
				if !lazy.NeedHandshake() {
					return nil
				}
				_, err := conn.Write(nil)
				return err
			}
		}
		conn = &stat.CounterConnection{Connection: conn, ReadCounter: c.down, WriteCounter: c.up}
		closer, reader, writer = conn, buf.NewReader(conn), buf.NewWriter(conn)
	} else if target.Network == xnet.Network_UDP {
		conn, err := c.listenUDP(ctx, dialer)
		if err != nil {
			return err
		}
		closer = conn
		reader = &packetReader{conn: conn, counter: c.down}
		writer = &packetWriter{conn: conn, target: target, counter: c.up}
	} else {
		return errors.New("TUIC supports TCP and UDP")
	}
	defer closer.Close()
	request := func() error {
		defer timer.SetTimeout(p.Timeouts.DownlinkOnly)
		if handshake != nil {
			// A client that half-closed without data still waits for the server to speak.
			if !session.SkipFirstPayloadWait(ctx, target) { // Elarni: its client waits for the server's greeting
				if err := buf.CopyOnceTimeout(link.Reader, writer, 100*time.Millisecond); err != nil && err != io.EOF && err != buf.ErrNotTimeoutReader && err != buf.ErrReadTimeout {
					return err
				}
			}
			if err := handshake(); err != nil {
				return err
			}
		}
		return buf.Copy(link.Reader, writer, buf.UpdateActivity(timer))
	}
	response := func() error {
		limit := func() { timer.SetTimeout(p.Timeouts.UplinkOnly) }
		if err := buf.Copy(reader, link.Writer, buf.UpdateActivity(timer)); err != nil {
			limit()
			return err
		}
		return pipe.CloseReply(link.Writer, limit)
	}
	err := task.Run(ctx, request, response)
	if ctx.Err() != nil {
		// Here, before the dispatcher lets go of the connection: it ends the connection's context then, and a
		// reply that has ended would pass for one that was cut.
		closer.Close()
		common.Interrupt(link.Reader)
		pipe.FailReply(connection, link.Writer)
	}
	return err
}

// quicSocketBuffer is the size quic-go asks for on sockets it owns.
const quicSocketBuffer = 7 << 20

// DialSystem applies DNS strategy, UDP chaining and the mandatory platform controller.
// sing-quic accepts this packet-oriented net.Conn directly, preserving datagrams.
type socketDialer struct {
	sockopt *internet.SocketConfig
	mu      sync.Mutex
	closed  bool
	retired bool // its upstream takes no new flows: it opens no socket
	sockets map[*ownedSocket]struct{}
	// handshakes, when set, admits each of the client's handshakes (see open).
	handshakes *handshakes
}

// retire makes the dialer refuse new sockets.
func (d *socketDialer) retire() {
	d.mu.Lock()
	d.retired = true
	d.mu.Unlock()
}

func (d *socketDialer) refuses() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return os.ErrClosed
	}
	if d.retired {
		return errRetired
	}
	return nil
}

// DialContext opens the socket to the server. For a server name with several addresses it
// returns a candidateSocket, whose handshake (tlsAdapter.Dial) races a socket per address. The
// lookup is probe work: a sealed probe starts none, and its cleanup waits for one under way.
func (d *socketDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if network != "udp" {
		return nil, errors.New("TUIC upstream requires UDP")
	}
	if err := d.refuses(); err != nil {
		return nil, err
	}
	if d.handshakes == nil {
		return d.dialServer(ctx, destination)
	}
	if err := d.handshakes.admit(); err != nil {
		return nil, err
	}
	conn, err := d.dialServer(ctx, destination)
	if err != nil {
		if isCallerContextErr(ctx, err) {
			d.handshakes.release()
		} else {
			d.handshakes.settle(err, nil, nil)
		}
	}
	return conn, err
}

// dialServer opens the socket to the server, a candidateSocket for a name with several addresses.
func (d *socketDialer) dialServer(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
	server := xnet.UDPDestination(xnet.ParseAddress(destination.AddrString()), xnet.Port(destination.Port))
	done, admitted := probe.Begin(ctx)
	if !admitted {
		return nil, os.ErrClosed
	}
	candidates, err := internet.UDPCandidates(ctx, server, d.sockopt, nil) // TUIC takes no final mask
	done()
	if err != nil {
		return nil, err
	}
	if len(candidates) == 1 && candidates[0] == server {
		socket, err := d.dial(ctx, server)
		if err != nil {
			return nil, err
		}
		return socket, nil
	}
	return &candidateSocket{dialer: d, server: server, candidates: candidates}, nil
}

// dial opens an owned socket to destination.
func (d *socketDialer) dial(ctx context.Context, destination xnet.Destination) (*ownedSocket, error) {
	done, admitted := probe.Begin(ctx)
	if !admitted {
		return nil, os.ErrClosed
	}
	// Elarni: QUIC carries on from another interface: after a network change the socket may move there.
	conn, err := internet.DialSystem(internet.ContextWithMovableSocket(ctx), destination, d.sockopt)
	if err != nil {
		done()
		return nil, err
	}
	if wrapper, ok := conn.(*xnet.PacketConnWrapper); ok {
		if udp, ok := wrapper.PacketConn.(*net.UDPConn); ok {
			// quic-go, which gets the socket through PacketConn, asks for its own size once;
			// set this tested one first: the defaults (768 KiB on macOS) dropped datagrams.
			_ = udp.SetReadBuffer(quicSocketBuffer)
			_ = udp.SetWriteBuffer(quicSocketBuffer)
		}
	}
	owned := &ownedSocket{Conn: conn, closed: make(chan struct{}), route: internet.PacketRouteState(ctx, destination, d.sockopt, conn.RemoteAddr())}
	owned.done = func() { done(); d.mu.Lock(); delete(d.sockets, owned); d.mu.Unlock() }
	d.mu.Lock()
	if d.closed || d.retired {
		err := os.ErrClosed
		if !d.closed {
			err = errRetired
		}
		d.mu.Unlock()
		owned.Close()
		return nil, err
	}
	d.sockets[owned] = struct{}{}
	d.mu.Unlock()
	probe.OwnConnection(ctx, owned)
	if ctx.Err() != nil {
		owned.Close()
		return nil, ctx.Err()
	}
	return owned, nil
}

// candidateSocket is the socket to a server name with several addresses. The handshake races a
// socket of its own per address, closing those that lose, and the connection keeps the socket
// of the address that won: quic-go dials over that socket itself, and sing-quic closes it
// through this one.
type candidateSocket struct {
	dialer     *socketDialer
	server     xnet.Destination
	candidates []xnet.Destination
	mu         sync.Mutex
	current    *ownedSocket
	closed     bool
}

// adopt makes socket, whose handshake won, the one this socket stands for. It reports false
// once this socket is closed.
func (s *candidateSocket) adopt(socket *ownedSocket) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.current = socket
	return true
}

func (s *candidateSocket) socket() *ownedSocket {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.current
}

func (s *candidateSocket) Read(p []byte) (int, error) {
	if socket := s.socket(); socket != nil {
		return socket.Read(p)
	}
	return 0, net.ErrClosed
}

func (s *candidateSocket) Write(p []byte) (int, error) {
	if socket := s.socket(); socket != nil {
		return socket.Write(p)
	}
	return 0, net.ErrClosed
}

func (s *candidateSocket) Close() error {
	s.mu.Lock()
	s.closed = true
	socket := s.current
	s.mu.Unlock()
	if socket != nil {
		return socket.Close()
	}
	return nil
}

func (s *candidateSocket) LocalAddr() net.Addr {
	if socket := s.socket(); socket != nil {
		return socket.LocalAddr()
	}
	return nil
}

func (s *candidateSocket) RemoteAddr() net.Addr {
	if socket := s.socket(); socket != nil {
		return socket.RemoteAddr()
	}
	return nil
}

func (s *candidateSocket) SetDeadline(t time.Time) error {
	if socket := s.socket(); socket != nil {
		return socket.SetDeadline(t)
	}
	return net.ErrClosed
}

func (s *candidateSocket) SetReadDeadline(t time.Time) error {
	if socket := s.socket(); socket != nil {
		return socket.SetReadDeadline(t)
	}
	return net.ErrClosed
}

func (s *candidateSocket) SetWriteDeadline(t time.Time) error {
	if socket := s.socket(); socket != nil {
		return socket.SetWriteDeadline(t)
	}
	return net.ErrClosed
}

func (d *socketDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("TUIC uses connected upstream datagrams")
}

func (d *socketDialer) Close() {
	d.mu.Lock()
	d.closed = true
	d.mu.Unlock()
	for _, socket := range d.open() {
		socket.Close()
	}
}

func (d *socketDialer) open() []*ownedSocket {
	d.mu.Lock()
	defer d.mu.Unlock()
	sockets := make([]*ownedSocket, 0, len(d.sockets))
	for socket := range d.sockets {
		sockets = append(sockets, socket)
	}
	return sockets
}

type ownedSocket struct {
	net.Conn
	once   sync.Once
	done   func()
	closed chan struct{}
	quic   atomic.Pointer[quicgo.Conn]
	route  func() internet.RouteState // whether the server can be reached now
	watch  internet.CarrierWatch      // the check of the connection over it after network changes
}

// PacketConn hands quic-go the unconnected socket behind Xray's wrapper, with its batched
// receive, GSO and ECN; quic-go's connected path would send without an address.
func (c *ownedSocket) PacketConn() net.PacketConn {
	if wrapper, ok := c.Conn.(*xnet.PacketConnWrapper); ok {
		return wrapper.PacketConn
	}
	return nil
}

// SetQUICConn is how quic-go reports the connection it dialed over this socket.
func (c *ownedSocket) SetQUICConn(conn *quicgo.Conn) {
	c.quic.Store(conn)
	// Elarni: in a gap without any network, sends that fail past quic-go's grace no longer close
	// the connection; its idle timeout still does if no network comes.
	conn.SetNetworkGapHold(func() bool { return c.route != nil && c.route() == internet.RouteMissing })
	context.AfterFunc(conn.Context(), func() { c.Close() }) // a socket outlives no connection
}

// carrier is what the connection's check after a network change needs: a PING draws an
// acknowledgement (no datagram queue to wait in), and packets received count as answers. The probe
// went out once the packet with the PING was written, not when it was queued.
func (c *ownedSocket) carrier() internet.CarrierProbe {
	route := c.route
	if route == nil {
		route = func() internet.RouteState { return internet.RouteUnknown }
	}
	return internet.CarrierProbe{
		Probe: func() bool {
			conn := c.quic.Load()
			if conn == nil {
				return false // still dialing: its handshake has a bound of its own
			}
			select {
			case <-conn.PingSent():
				return conn.Context().Err() == nil
			case <-conn.Context().Done():
				return false
			}
		},
		Received: func() uint64 {
			if conn := c.quic.Load(); conn != nil {
				return conn.ConnectionStats().PacketsReceived
			}
			return 0
		},
		Route: route,
		Done:  c.closed,
		Fail: func() {
			if conn := c.quic.Load(); conn != nil {
				conn.CloseWithError(0, "")
			}
			c.Close()
		},
		StallFails: true,
	}
}

func (c *ownedSocket) Close() error {
	var err error
	c.once.Do(func() {
		err = c.Conn.Close()
		if c.closed != nil {
			close(c.closed)
		}
		c.done()
	})
	return err
}

// quic-go starts the connection window at 3 MB, which two stalled downloads filled,
// so every new stream on the connection waited until they were read.
var clientQUICOptions = qtls.QUICOptions{ConnectionReceiveWindow: 16 << 20}

type tlsAdapter struct {
	config  *tls.Config
	timeout time.Duration
	// handshakes, when set, learns how each handshake ended (see open). sing-quic dials every
	// connection of its client through Dial, one at a time.
	handshakes *handshakes
}

func (c *tlsAdapter) ServerName() string                    { return c.config.ServerName }
func (c *tlsAdapter) SetServerName(s string)                { c.config.ServerName = s }
func (c *tlsAdapter) NextProtos() []string                  { return c.config.NextProtos }
func (c *tlsAdapter) SetNextProtos(p []string)              { c.config.NextProtos = p }
func (c *tlsAdapter) HandshakeTimeout() time.Duration       { return c.timeout }
func (c *tlsAdapter) SetHandshakeTimeout(t time.Duration)   { c.timeout = t }
func (c *tlsAdapter) STDConfig() (*tls.Config, error)       { return c.config, nil }
func (c *tlsAdapter) Client(conn net.Conn) (ST.Conn, error) { return tls.Client(conn, c.config), nil }
func (c *tlsAdapter) Clone() ST.Config {
	return &tlsAdapter{config: c.config.Clone(), timeout: c.timeout, handshakes: c.handshakes}
}

var _ qtls.Config = (*tlsAdapter)(nil)

// Dial runs the QUIC handshake over conn as sing-quic does for any other TLS config; over a
// candidateSocket it races the addresses of the server name within the handshake timeout. The
// whole attempt, every address of the race, is one handshake for the back-off.
func (c *tlsAdapter) Dial(ctx context.Context, conn net.Conn, config *quicgo.Config) (*quicgo.Conn, error) {
	return c.dial(ctx, conn, config, quicgo.DialConn)
}

// DialEarly is Dial for a 0-RTT handshake.
func (c *tlsAdapter) DialEarly(ctx context.Context, conn net.Conn, config *quicgo.Config) (*quicgo.Conn, error) {
	return c.dial(ctx, conn, config, quicgo.DialEarlyConn)
}

func (c *tlsAdapter) dial(ctx context.Context, conn net.Conn, config *quicgo.Config, dial func(context.Context, net.Conn, *tls.Config, *quicgo.Config) (*quicgo.Conn, error)) (*quicgo.Conn, error) {
	quicConn, err := c.handshake(ctx, conn, config, dial)
	if c.handshakes != nil {
		if err != nil {
			if isCallerContextErr(ctx, err) {
				c.handshakes.release()
			} else {
				c.handshakes.settle(err, nil, nil)
			}
		} else {
			c.handshakes.settle(nil, quicConn.HandshakeComplete(), quicConn.Context())
		}
	}
	return quicConn, err
}

func (c *tlsAdapter) handshake(ctx context.Context, conn net.Conn, config *quicgo.Config, dial func(context.Context, net.Conn, *tls.Config, *quicgo.Config) (*quicgo.Conn, error)) (*quicgo.Conn, error) {
	socket, ok := conn.(*candidateSocket)
	if !ok {
		return dial(ctx, conn, c.config, config)
	}
	won, err := internet.DialUDPCandidates(ctx, socket.server, socket.candidates, c.timeout, func(ctx context.Context, candidate xnet.Destination) (candidateConn, error) {
		owned, err := socket.dialer.dial(ctx, candidate)
		if err != nil {
			return candidateConn{}, err
		}
		quicConn, err := dial(ctx, owned, c.config, config)
		if err != nil {
			owned.Close()
			return candidateConn{}, err
		}
		return candidateConn{conn: quicConn, socket: owned}, nil
	}, candidateConn.close, candidateConn.handshake)
	if err != nil {
		return nil, err
	}
	if !socket.adopt(won.socket) {
		won.close()
		return nil, net.ErrClosed
	}
	return won.conn, nil
}

// candidateConn is the connection one address's handshake dialed, with its socket.
type candidateConn struct {
	conn   *quicgo.Conn
	socket *ownedSocket
}

// close closes a connection whose address lost the race, and its socket.
func (c candidateConn) close() {
	c.conn.CloseWithError(0, "")
	c.socket.Close()
}

// handshake reports when the server answered: a 0-RTT dial returns before.
func (c candidateConn) handshake() (answered, ended <-chan struct{}) {
	return c.conn.HandshakeComplete(), c.conn.Context().Done()
}

// CreateTransport is not used: TUIC opens no HTTP/3 connection.
func (c *tlsAdapter) CreateTransport(net.Conn, **quicgo.Conn, *quicgo.Config) http.RoundTripper {
	return nil
}

// CreatePacketTransport is not used: TUIC opens no HTTP/3 connection.
func (c *tlsAdapter) CreatePacketTransport(net.PacketConn, net.Addr, **quicgo.Conn, *quicgo.Config) http.RoundTripper {
	return nil
}

type packetWriter struct {
	conn    net.PacketConn
	target  xnet.Destination
	counter stats.Counter
	// The last packet's target and its socket address, built once per peer.
	lastTarget xnet.Destination
	lastAddr   net.Addr
}

func (w *packetWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	defer buf.ReleaseMulti(mb)
	for _, b := range mb {
		target := w.target
		if b.UDP != nil {
			target = *b.UDP
		}
		if target != w.lastTarget || w.lastAddr == nil {
			w.lastTarget, w.lastAddr = target, M.ParseSocksaddr(target.NetAddr())
		}
		n, err := w.conn.WriteTo(b.Bytes(), w.lastAddr)
		if w.counter != nil {
			w.counter.Add(int64(n))
		}
		if err != nil {
			return err
		}
	}
	return nil
}

type packetReader struct {
	conn    net.PacketConn
	counter stats.Counter
	scratch []byte
	// The last datagram's peer and its destination, built once per peer.
	lastPeer M.Socksaddr
	lastDest xnet.Destination
}

func (r *packetReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if r.scratch == nil {
		r.scratch = make([]byte, 65535)
	}
	n, address, err := r.conn.ReadFrom(r.scratch)
	if err != nil {
		return nil, err
	}
	if r.counter != nil {
		r.counter.Add(int64(n))
	}
	// Queued datagrams keep their buffers; size each to its data, as freedom does.
	b := buf.NewWithSize(int32(n))
	b.Write(r.scratch[:n])
	if peer := M.SocksaddrFromNet(address); peer != r.lastPeer || !r.lastDest.IsValid() {
		r.lastPeer, r.lastDest = peer, xnet.UDPDestination(xnet.ParseAddress(peer.AddrString()), xnet.Port(peer.Port))
	}
	destination := r.lastDest // each buffer gets its own copy: later handlers rewrite it
	b.UDP = &destination
	return buf.MultiBuffer{b}, nil
}

func init() {
	common.Must(common.RegisterConfig((*ClientConfig)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return NewClient(ctx, config.(*ClientConfig))
	}))
}

// errRedialWait refuses a handshake that would start within the wait after a failed one.
var errRedialWait = errors.New("TUIC handshake held back after a failed one")

// errEarlyEnded is how a 0-RTT connection failed whose server never answered.
var errEarlyEnded = errors.New("TUIC connection ended before the server answered")

// handshakes spaces the handshakes of one upstream (internet.RedialBackoff) and settles each one
// once, in order. sing-quic runs one at a time per client: socketDialer.DialContext admits it,
// and DialContext or tlsAdapter.dial settles it. The flows a handshake was for get its result from
// sing-quic; one that comes to sing-quic after the handshake failed is refused with errRedialWait
// and takes the result from latest.
type handshakes struct {
	internet.RedialBackoff
	mu      sync.Mutex
	seq     uint64     // handshakes admitted so far
	applied uint64     // the latest one whose result the back-off took
	open    *handshake // admitted and not settled yet
	err     error      // why the latest settled one failed; nil if it worked
}

type handshake struct {
	seq     uint64
	settled bool
	// of a 0-RTT connection returned before its server answered
	answered <-chan struct{}
	conn     context.Context
}

// result is how the handshake of a 0-RTT connection that ended went; a refusal is its cause.
func (p *handshake) result() error {
	if closed(p.answered) {
		return nil
	}
	if p.conn != nil && refused(context.Cause(p.conn)) {
		return context.Cause(p.conn)
	}
	return errEarlyEnded
}

// admit admits a handshake. A 0-RTT one left unsettled is settled first: sing-quic replaces its
// connection only once that ended, and the replacement must not skip the step its failure
// starts. Within a step it refuses with errRedialWait.
func (h *handshakes) admit() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if p := h.open; p != nil {
		h.settleLocked(p, p.result())
	}
	if _, running := h.Step(); running {
		return errRedialWait
	}
	h.seq++
	h.open = &handshake{seq: h.seq}
	return nil
}

// settle settles the admitted handshake with err. A 0-RTT connection, returned before its server
// answered, settles once answered closes or conn, its context, ends.
func (h *handshakes) settle(err error, answered <-chan struct{}, conn context.Context) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p := h.open
	if p == nil {
		return
	}
	if err != nil || closed(answered) {
		h.settleLocked(p, err)
		return
	}
	p.answered, p.conn = answered, conn
	go func() {
		select {
		case <-answered:
		case <-conn.Done():
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		h.settleLocked(p, p.result())
	}()
}

// isCallerContextErr reports whether err came from the caller/dial context ending rather than from
// the server (distinguishing caller deadlines from handshakeTimeout when ctx.Err() == nil).
func isCallerContextErr(ctx context.Context, err error) bool {
	return ctx.Err() != nil || goerrors.Is(err, context.Canceled)
}

// release drops the admitted handshake without recording a server result or starting a back-off
// step (for example when a caller's context ended mid-handshake).
func (h *handshakes) release() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if p := h.open; p != nil && !p.settled {
		p.settled = true
		h.open = nil
	}
}

// settleLocked settles p with err, unless it was settled; an older handshake never overrides the
// result of a newer one. A closed upstream, canceled context or probe tells nothing of the server.
// quic-go lets sing-quic replace a connection just before it says why that ended: the refusal
// follows then, as long as no newer handshake was admitted.
func (h *handshakes) settleLocked(p *handshake, err error) {
	if p.settled {
		if p.seq == h.seq && h.err == errEarlyEnded && refused(err) {
			h.err = err
		}
		return
	}
	p.settled = true
	if h.open == p {
		h.open = nil
	}
	if p.seq <= h.applied {
		return
	}
	if goerrors.Is(err, context.Canceled) {
		return
	}
	h.applied, h.err = p.seq, err
	switch {
	case err == nil:
		h.Reset()
	case !goerrors.Is(err, os.ErrClosed) && !goerrors.Is(err, errRetired): // quic-go's timeouts match net.ErrClosed: they count
		h.Failed()
	}
}

// latest is why the latest settled handshake failed.
func (h *handshakes) latest() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.err == nil {
		return errRedialWait
	}
	return h.err
}

func closed(ch <-chan struct{}) bool {
	if ch == nil {
		return false
	}
	select {
	case <-ch:
		return true
	default:
		return false
	}
}
