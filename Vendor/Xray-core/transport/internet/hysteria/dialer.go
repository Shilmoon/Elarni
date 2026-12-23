package hysteria

import (
	"context"
	gotls "crypto/tls"
	goerrors "errors"
	stdnet "net"
	"net/http"
	"net/url"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion/bbr"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

type client struct {
	lock         chan struct{}
	instance     *core.Instance
	forced       bool
	dest         net.Destination
	config       *Config
	tlsConfig    *gotls.Config
	socketConfig *internet.SocketConfig
	finalMask    *finalmask.FinalMask
	quicParams   *internet.QuicParams

	current *connection   // where new streams open
	dialing *dialing      // the dial that callers without a connection share
	retired []*connection // from before a socket path change, kept for their streams
	moves   int           // socket path changes so far
	backoff internet.RedialBackoff
	refused bool // the server refused the dial that the latest step follows
}

// connection is one QUIC connection of a client.
type connection struct {
	*quic.Conn
	tr        *quic.Transport
	pktConn   net.PacketConn
	udpSM     *udpSessionManager
	streams   atomic.Int32               // open TCP streams
	idleAfter time.Time                  // once retired, when it may close for having nothing open
	route     func() internet.RouteState // whether its server can be reached now; nil: unknown
	watch     internet.CarrierWatch      // its check after network changes
}

// dialing is the dial that callers without a connection share. After a failed dial the next one
// waits for the step (internet.RedialBackoff): its callers wait with it, the first of them still
// waiting when the step ends starts it, and every one gets its result.
type dialing struct {
	done    chan struct{}
	cancel  context.CancelFunc // set once it started
	moves   int
	started bool
	waiters int // callers waiting for the step to end
	conn    *connection
	err     error
}

// dialTimeout bounds a dial with its auth request; the server's reply may never come.
var dialTimeout = 10 * time.Second

// probeBound is how long a connection kept after a socket path change may stay silent.
var probeBound = 5 * time.Second

func (c *connection) active() bool {
	return c.Context().Err() == nil
}

func (c *connection) idle() bool {
	return c.streams.Load() == 0 && (c.udpSM == nil || c.udpSM.sessions() == 0)
}

// close closes the packet conn before the transport: a transport stops its read loop through a read
// deadline and waits for it, and the packet conn of a dialerProxy ignores deadlines, so closing the
// transport first would wait until the tunnel under it ended on its own. Callers must not hold c.lock.
func (c *connection) close() {
	c.CloseWithError(closeErrCodeOK, "")
	c.pktConn.Close()
	c.tr.Close()
}

// carrier is what the connection's check after a network change needs: a PING draws an acknowledgement
// (it needs no stream credit, and HTTP/3 servers answer it like any packet), packets received count as
// answers, and with no route to the server the connection waits for a network instead. The probe went
// out once the packet with the PING was written, not when it was queued behind sends that do not drain.
func (c *connection) carrier() internet.CarrierProbe {
	route := c.route
	if route == nil {
		route = func() internet.RouteState { return internet.RouteUnknown }
	}
	return internet.CarrierProbe{
		Probe: func() bool {
			select {
			case <-c.PingSent():
				return c.active()
			case <-c.Context().Done():
				return false
			}
		},
		Received:   func() uint64 { return c.ConnectionStats().PacketsReceived },
		Route:      route,
		Done:       c.Context().Done(),
		Fail:       c.close,
		StallFails: true,
	}
}

// check checks the connection after the latest network change.
func (c *connection) check() {
	c.watch.Check(c.carrier(), probeBound)
}

// newQuicConfig is the client's QUIC configuration for quicParams.
func newQuicConfig(quicParams *internet.QuicParams) *quic.Config {
	quicConfig := &quic.Config{
		InitialStreamReceiveWindow:     quicParams.InitStreamReceiveWindow,
		MaxStreamReceiveWindow:         quicParams.MaxStreamReceiveWindow,
		InitialConnectionReceiveWindow: quicParams.InitConnReceiveWindow,
		MaxConnectionReceiveWindow:     quicParams.MaxConnReceiveWindow,
		MaxIdleTimeout:                 time.Duration(quicParams.MaxIdleTimeout) * time.Second,
		KeepAlivePeriod:                time.Duration(quicParams.KeepAlivePeriod) * time.Second,
		DisablePathMTUDiscovery:        quicParams.DisablePathMtuDiscovery || (runtime.GOOS != "linux" && runtime.GOOS != "android" && runtime.GOOS != "windows" && runtime.GOOS != "darwin"),
		ChromeParrot:                   !quicParams.DisableChromeParrot,
		EnableDatagrams:                true,
		MaxDatagramFrameSize:           MaxDatagramFrameSize,
		OmitMaxDatagramFrameSize:       true,
		DisablePathManager:             true,
	}
	if quicParams.InitStreamReceiveWindow == 0 {
		quicConfig.InitialStreamReceiveWindow = 8388608
	}
	if quicParams.MaxStreamReceiveWindow == 0 {
		quicConfig.MaxStreamReceiveWindow = 8388608
	}
	if quicParams.InitConnReceiveWindow == 0 {
		quicConfig.InitialConnectionReceiveWindow = 8388608 * 5 / 2
	}
	if quicParams.MaxConnReceiveWindow == 0 {
		quicConfig.MaxConnectionReceiveWindow = 8388608 * 5 / 2
	}
	if quicParams.MaxIdleTimeout == 0 {
		quicConfig.MaxIdleTimeout = 30 * time.Second
	}
	// Elarni: without pings a quiet half minute ended the connection and every stream on it
	// (apernet's client pings every 10 s too).
	if quicParams.KeepAlivePeriod == 0 {
		quicConfig.KeepAlivePeriod = 10 * time.Second
	}
	return quicConfig
}

// dial opens a QUIC connection and authenticates on it, racing the addresses of a server name
// within budget. A connection authenticated, so its server answered: its address is remembered
// at once.
func (c *client) dial(ctx context.Context, budget time.Duration) (*connection, error) {
	candidates, err := internet.UDPCandidates(ctx, c.dest, c.socketConfig, c.finalMask)
	if err != nil {
		return nil, errors.New("failed to dial to dest").Base(err)
	}
	return internet.DialUDPCandidates(ctx, c.dest, candidates, budget, c.dialAddress, (*connection).close, nil)
}

// dialAddress opens a QUIC connection to dest and authenticates on it. A refused password
// ends the dial: the server answered.
func (c *client) dialAddress(ctx context.Context, dest net.Destination) (*connection, error) {
	quicParams := c.quicParams
	if quicParams == nil {
		quicParams = &internet.QuicParams{
			BbrProfile: string(bbr.ProfileStandard),
		}
	}
	quicConfig := newQuicConfig(quicParams)

	var pktConn net.PacketConn
	var udpAddr net.Addr
	route := func() internet.RouteState { return internet.RouteUnknown } // a final mask may go elsewhere
	// Elarni: QUIC carries on from another interface: after a network change the socket may move there.
	socketCtx := internet.ContextWithMovableSocket(ctx)
	if c.finalMask != nil {
		conn, err := c.finalMask.DialUDP(socketCtx, dest)
		if err != nil {
			return nil, errors.New("failed to dial to dest").Base(err)
		}
		pktConn = conn.(*net.PacketConnWrapper).PacketConn
		udpAddr = conn.RemoteAddr()
	} else {
		sockopt := c.socketConfig
		conn, err := internet.DialSystem(socketCtx, dest, sockopt)
		if err != nil {
			return nil, errors.New("failed to dial to dest").Base(err)
		}
		switch c := conn.(type) {
		case *net.PacketConnWrapper:
			pktConn = c.PacketConn
			udpAddr = c.RemoteAddr()
			route = internet.PacketRouteState(ctx, dest, sockopt, udpAddr)
		case *cnc.Connection:
			pktConn = &internet.FakePacketConn{Conn: c}
			udpAddr = &net.UDPAddr{IP: []byte{0, 0, 0, 0}}
		default:
			panic(reflect.TypeOf(c))
		}
	}

	tr := &quic.Transport{Conn: pktConn, DisableGSO: quicParams.DisableGSO}

	tlsConfig := c.tlsConfig
	if !quicParams.DisableChromeParrot {
		tr.ConnectionIDGenerator = quic.ZeroLengthConnectionIDGenerator{}
		tlsConfig = tlsConfig.Clone() // a dial from before a path change may still run
		tlsConfig.GetCertificate = nil
	}

	var conn *quic.Conn
	rt := &http3.Transport{
		TLSClientConfig: tlsConfig,
		QUICConfig:      quicConfig,
		Dial: func(ctx context.Context, _ string, tlsCfg *gotls.Config, cfg *quic.Config) (*quic.Conn, error) {
			qc, err := tr.DialEarly(ctx, udpAddr, tlsCfg, cfg)
			if err != nil {
				return nil, err
			}
			conn = qc
			return qc, nil
		},
	}
	req := &http.Request{
		Method: http.MethodPost,
		URL: &url.URL{
			Scheme: "https",
			Host:   URLHost,
			Path:   URLPath,
		},
		Header: http.Header{
			RequestHeaderAuth:   []string{c.config.Auth},
			CommonHeaderCCRX:    []string{strconv.FormatUint(quicParams.BrutalDown, 10)},
			CommonHeaderPadding: []string{AuthRequestPadding.String()},
		},
	}
	resp, err := rt.RoundTrip(req.WithContext(ctx))
	if err != nil {
		_ = rt.Close()
		if conn != nil {
			_ = conn.CloseWithError(closeErrCodeProtocolError, "")
		}
		_ = pktConn.Close()
		_ = tr.Close()
		return nil, err
	}
	_ = resp.Body.Close()

	if resp.StatusCode != StatusAuthOK {
		_ = rt.Close()
		_ = conn.CloseWithError(closeErrCodeProtocolError, "")
		_ = pktConn.Close()
		_ = tr.Close()
		return nil, internet.UDPServerAnswered(authRefused{errors.New("auth failed code ", resp.StatusCode)})
	}

	// udp, _ := strconv.ParseBool(resp.Header.Get(ResponseHeaderUDPEnabled))
	remoteRx, _ := strconv.ParseUint(resp.Header.Get(CommonHeaderCCRX), 10, 64)
	tx := quicParams.BrutalUp
	errors.LogDebug(context.Background(), "ECHAccepted ", conn.ConnectionState().TLS.ECHAccepted)

	switch quicParams.Congestion {
	case "reno":
	case "bbr":
		congestion.UseBBR(conn, bbr.Profile(quicParams.BbrProfile))
	case "", "brutal":
		// as official Hysteria: the client's up rate turns Brutal on, the server's rx only caps it
		if tx == 0 {
			congestion.UseBBR(conn, bbr.Profile(quicParams.BbrProfile))
		} else {
			if remoteRx > 0 {
				tx = min(tx, remoteRx)
			}
			congestion.UseBrutal(conn, tx, quicParams.BrutalDisableLossCompensation)
		}
	case "force-brutal":
		congestion.UseBrutal(conn, quicParams.BrutalUp, quicParams.BrutalDisableLossCompensation)
	default:
		panic(quicParams.Congestion)
	}

	udpSM := &udpSessionManager{
		conn: conn,
		m:    make(map[uint32]*InterConn),
		next: 1,
	}
	go udpSM.run()

	// Elarni: in a gap without any network, failed sends past quic-go's grace no longer close the
	// connection; its idle timeout still does if no network comes.
	conn.SetNetworkGapHold(func() bool { return route() == internet.RouteMissing })
	return &connection{Conn: conn, tr: tr, pktConn: pktConn, udpSM: udpSM, route: route}, nil
}

func (c *client) unlock() {
	<-c.lock
}

// open opens a flow on the connection new streams open on. Concurrent callers share one dial,
// which neither caller's cancellation ends. After a failed dial the next one waits for its step
// (see waitForStep); a caller that gave up starts no dial.
func (c *client) open(ctx context.Context, open func(*connection, context.Context) (stat.Connection, error)) (stat.Connection, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case c.lock <- struct{}{}:
	}
	if err := ctx.Err(); err != nil { // the lock can be had after the caller gave up
		c.unlock()
		return nil, err
	}
	if c.forced {
		c.unlock()
		return nil, errors.New("client is closed")
	}
	if c.current != nil && !c.current.active() {
		dead := c.current
		c.current = nil
		go dead.close()
	}
	if conn := c.current; conn != nil {
		c.unlock()
		return open(conn, ctx)
	}
	d := c.dialing
	if d == nil || d.moves != c.moves { // one from before a path change keeps only its callers
		d = &dialing{done: make(chan struct{}), moves: c.moves}
		c.dialing = d
	}
	if !d.started {
		if over, running := c.backoff.Step(); running {
			return c.waitForStep(ctx, d, over, open)
		}
		c.start(ctx, d)
	}
	c.unlock()
	return c.await(ctx, d, open)
}

// waitForStep waits, with c locked, for d, the dial after the step that runs. Meanwhile the
// caller tries to open on a retired connection at once if one is usable (see fallback) and the
// server did not refuse the dial before the step, staying registered for d until a stream or
// session opens, and no longer than the step: then it joins
// the dial. The first caller still waiting when the step ends starts d, which gets its whole
// budget from then, and every caller of d gets d's result, also one that came back from asking a
// retired connection after d had failed. A step whose callers all gave up ends without a dial.
func (c *client) waitForStep(ctx context.Context, d *dialing, over <-chan struct{}, open func(*connection, context.Context) (stat.Connection, error)) (stat.Connection, error) {
	d.waiters++
	afterRefusal := c.refused
	c.unlock()
	var flow stat.Connection
	if !afterRefusal {
		asking, stop := internet.ContextUntil(ctx, over)
		if conn := c.fallback(asking); conn != nil {
			if got, err := open(conn, asking); err == nil {
				flow = got
			}
		}
		stop()
	}
	if flow == nil {
		select {
		case <-over:
		case <-d.done:
		case <-ctx.Done():
		}
	}
	c.lock <- struct{}{}
	d.waiters--
	leaving := flow != nil || ctx.Err() != nil || c.forced
	if leaving && !d.started && d.waiters == 0 && c.dialing == d {
		c.dialing = nil
	}
	switch {
	case flow != nil:
		c.unlock()
		return flow, nil
	case ctx.Err() != nil:
		c.unlock()
		return nil, ctx.Err()
	case c.forced:
		c.unlock()
		return nil, errors.New("client is closed")
	case !d.started: // the step ended, or a path change ended it and d dials on the new path
		c.start(ctx, d)
	}
	c.unlock()
	return c.await(ctx, d, open)
}

// start starts d, with c locked.
func (c *client) start(ctx context.Context, d *dialing) {
	budget := dialTimeout
	dialCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), budget)
	d.started, d.cancel = true, cancel
	go c.complete(dialCtx, d, budget)
}

// await opens a flow on the result of d, or on a retired connection if d failed (see fallback).
func (c *client) await(ctx context.Context, d *dialing, open func(*connection, context.Context) (stat.Connection, error)) (stat.Connection, error) {
	select {
	case <-d.done:
		if d.err != nil {
			if canFallback(ctx, d.err) {
				if conn := c.fallback(ctx); conn != nil {
					asking, stop := c.untilNextDial(ctx)
					flow, err := open(conn, asking)
					stop()
					if err == nil {
						return flow, nil
					}
				}
			}
			return nil, d.err
		}
		return open(d.conn, ctx)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// untilNextDial is ctx for opening a flow on a retired connection after a dial failed. A free stream comes at
// once; one that another flow has to close first is waited for no longer than the step, or than probeBound when
// none runs (the path changed during the dial, or the step ended while fallback waited for a check). Without
// this end the flow stayed on a full connection, while the server was back for the next dial.
func (c *client) untilNextDial(ctx context.Context) (context.Context, context.CancelFunc) {
	if over, running := c.backoff.Step(); running {
		return internet.ContextUntil(ctx, over)
	}
	return context.WithTimeout(ctx, probeBound)
}

// canFallback reports whether a fresh dial failed because the new path could not reach the server,
// rather than because the server answered with a TLS/auth rejection or the caller gave up.
// One address of the server's name that refused the dial is enough to refuse, whichever address failed
// last. A local failure of another kind decides nothing beside an address that was out of reach.
func canFallback(ctx context.Context, err error) bool {
	return err != nil && ctx.Err() == nil && !refused(err) && slices.ContainsFunc(internet.UDPDialFailures(err), unreachable)
}

// refused reports whether an address that the failed dial err tried answered, and the answer failed the
// dial. A refused certificate is any TransportError, the client's own internal one with uTLS; a socket that
// cannot send fails with its own error instead.
func refused(err error) bool {
	return slices.ContainsFunc(internet.UDPDialFailures(err), func(err error) bool {
		var auth authRefused
		var transport *quic.TransportError
		var application *quic.ApplicationError
		var version *quic.VersionNegotiationError
		var reset *quic.StatelessResetError
		var h3 *http3.Error // a request that ran out of time ends as cancelled here
		return goerrors.As(err, &auth) || goerrors.As(err, &transport) || goerrors.As(err, &application) && application.Remote ||
			goerrors.As(err, &version) || goerrors.As(err, &reset) || goerrors.As(err, &h3) && (h3.Remote || h3.ErrorCode != http3.ErrCodeRequestCanceled)
	})
}

// authRefused is the server's refusal of the password.
type authRefused struct{ error }

// unreachable reports whether err, the failure of a dial to one address, says that nothing answered there.
func unreachable(err error) bool {
	if internet.IsNoRoute(err) {
		return true
	}
	var dnsErr *stdnet.DNSError
	if goerrors.As(err, &dnsErr) {
		return true
	}
	if goerrors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne stdnet.Error
	return goerrors.As(err, &ne) && ne.Timeout()
}

// fallback is a retired connection for new streams while a fresh dial fails: one that answered after the
// latest network change, else one waiting for a network (in a handoff's gap no dial gets through, and a
// retired connection's socket follows the route to the new network once it is up), else one whose check
// still runs, once it answered. Never one whose path is there and dead.
func (c *client) fallback(ctx context.Context) *connection {
	c.lock <- struct{}{}
	if c.forced {
		c.unlock()
		return nil
	}
	candidates := make([]*connection, 0, len(c.retired))
	for _, conn := range slices.Backward(c.retired) {
		if conn.active() {
			candidates = append(candidates, conn)
		}
	}
	c.unlock()
	for _, conn := range candidates {
		if conn.watch.Proven() {
			return conn
		}
	}
	for _, conn := range candidates {
		if conn.watch.Offline() {
			return conn
		}
	}
	ctx, cancel := context.WithTimeout(ctx, probeBound+time.Second)
	defer cancel()
	for _, conn := range candidates {
		if conn.watch.Usable(ctx) && conn.active() {
			return conn
		}
	}
	return nil
}

// complete dials for d. A failed dial, a refused password too (the next dial would be refused as
// well), holds the next one back by its step; one that succeeded ends the steps.
func (c *client) complete(ctx context.Context, d *dialing, budget time.Duration) {
	conn, err := c.dial(ctx, budget)
	d.cancel()
	var discard *connection
	c.lock <- struct{}{}
	if d.moves == c.moves && !c.forced { // a dial from before a path change tells nothing of the new path
		c.refused = refused(err)
		if err != nil {
			c.backoff.Failed()
		} else {
			c.backoff.Reset()
		}
	}
	switch {
	case err != nil:
	case c.forced:
		discard = conn
		conn, err = nil, errors.New("client is closed")
	case c.moves != d.moves:
		c.retire(conn) // its socket may be on the old path: its callers use it, new streams dial again
	default:
		c.current = conn
	}
	if c.dialing == d {
		c.dialing = nil
	}
	d.conn, d.err = conn, err
	c.unlock()
	close(d.done)
	if discard != nil {
		discard.close()
	}
}

func (conn *connection) openTCP(ctx context.Context) (stat.Connection, error) {
	// Elarni: past the server's stream limit, wait for the credit of a closed stream
	// instead of failing; other dials may proceed meanwhile.
	conn.streams.Add(1)
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		conn.streams.Add(-1)
		return nil, err
	}

	return &interConn{
		stream: stream,
		local:  conn.LocalAddr(),
		remote: conn.RemoteAddr(),

		client:  true,
		lock:    make(chan struct{}, 1),
		release: func() { conn.streams.Add(-1) },
	}, nil
}

func (conn *connection) openUDP(ctx context.Context) (stat.Connection, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if conn.udpSM == nil {
		return nil, errors.New("closed")
	}
	return conn.udpSM.udp()
}

func (c *client) tcp(ctx context.Context) (stat.Connection, error) {
	return c.open(ctx, (*connection).openTCP)
}

func (c *client) udp(ctx context.Context) (stat.Connection, error) {
	return c.open(ctx, (*connection).openUDP)
}

// moved retires the connection new streams open on, after the socket path changed, and checks again
// the retired ones that still carry flows: a path that answered after one change may be dead after the next.
// The wait after failed dials ends: the server may answer on the new path, and the callers waiting
// share a dial there with those after the change.
func (c *client) moved() {
	c.lock <- struct{}{}
	c.moves++
	if d := c.dialing; d != nil && !d.started { // it has sent nothing yet: it dials on the new path
		d.moves = c.moves
	}
	c.backoff.Reset()
	for _, conn := range c.retired {
		if conn.active() && !conn.idle() {
			conn.check()
		}
	}
	if c.current != nil {
		c.retire(c.current)
		c.current = nil
	}
	c.unlock()
}

// retire keeps conn for its open streams, and closes it if its path is there and the server stops
// answering; without a route it waits for a network (see internet.CarrierWatch).
func (c *client) retire(conn *connection) {
	conn.idleAfter = time.Now().Add(probeBound)
	c.retired = append(c.retired, conn)
	conn.check()
}

func (c *client) clean(force bool) {
	c.lock <- struct{}{}
	if force {
		c.forced = true
		if c.dialing != nil && c.dialing.started {
			c.dialing.cancel()
		}
		c.backoff.Reset() // the callers waiting to dial learn at once that the client is closed
	}
	var closing []*connection
	if c.current != nil && (force || !c.current.active()) {
		closing = append(closing, c.current)
		c.current = nil
	}
	now := time.Now()
	kept := c.retired[:0]
	for _, conn := range c.retired {
		if force || !conn.active() || now.After(conn.idleAfter) && conn.idle() {
			closing = append(closing, conn)
		} else {
			kept = append(kept, conn)
		}
	}
	clear(c.retired[len(kept):])
	c.retired = kept
	c.unlock()
	for _, conn := range closing {
		conn.close()
	}
}

type dialerConf struct {
	net.Destination
	*internet.MemoryStreamConfig
}

type clientManager struct {
	sync.RWMutex
	m            map[dialerConf]*client
	watchMu      sync.Mutex
	watchPending int
}

func (m *clientManager) clean() {
	ticker := time.NewTicker(idleCleanupInterval)
	for range ticker.C {
		m.RLock()
		entries := make(map[dialerConf]*client, len(m.m))
		for k, c := range m.m {
			entries[k] = c
		}
		m.RUnlock()
		for k, c := range entries {
			force := c.instance != nil && !c.instance.IsRunning()
			c.clean(force)
			if force {
				m.Lock()
				delete(m.m, k)
				m.Unlock()
			}
		}
	}
}

// watchPath retires every client's connection when the socket path changes. A burst of
// signals while the checks run coalesces into one more pass.
func (m *clientManager) watchPath(moves <-chan struct{}) {
	for range moves {
		m.RLock()
		clients := make([]*client, 0, len(m.m))
		for _, c := range m.m {
			clients = append(clients, c)
		}
		m.RUnlock()
		for _, c := range clients {
			c.moved()
		}
		time.Sleep(probeBound)
		m.watchMu.Lock()
		m.watchPending--
		m.watchMu.Unlock()
	}
}

func (m *clientManager) watchPathPending() bool {
	m.watchMu.Lock()
	defer m.watchMu.Unlock()
	return m.watchPending > 0
}

func (m *clientManager) start() {
	moves := make(chan struct{}, 1)
	internet.OnSocketPathChange(func() {
		m.watchMu.Lock()
		select {
		case moves <- struct{}{}:
			m.watchPending++
		default:
		}
		m.watchMu.Unlock()
	})
	go m.clean()
	go m.watchPath(moves)
}

var (
	manager     = &clientManager{m: make(map[dialerConf]*client)}
	initmanager sync.Once
)

// releaseClients closes the QUIC connections dialed for streamSettings,
// including streams in use, and forgets their clients. The cleaner closes a
// stopped core's clients on its next tick only, and an outbound removed from a
// running core keeps them alive with keepalives (XTLS/Xray-core#7100).
// shortcut: a Dial that races the release re-creates its client, which then
// stays in the map as before; remember released configs if that shows up on
// devices.
func releaseClients(streamSettings *internet.MemoryStreamConfig) {
	var released []*client
	manager.Lock()
	for key, c := range manager.m {
		if key.MemoryStreamConfig == streamSettings {
			delete(manager.m, key)
			released = append(released, c)
		}
	}
	manager.Unlock()
	for _, c := range released {
		c.clean(true)
	}
}

func Dial(ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig) (stat.Connection, error) {
	tlsConfig := tls.ConfigFromStreamSettings(streamSettings)
	if tlsConfig == nil {
		return nil, errors.New("tls config is nil")
	}

	datagram := DatagramFromContext(ctx)
	dest.Network = net.Network_UDP

	initmanager.Do(manager.start)

	dialerConfKey := dialerConf{dest, streamSettings}

	manager.RLock()
	c := manager.m[dialerConfKey]
	manager.RUnlock()

	if c == nil {
		manager.Lock()
		c = manager.m[dialerConfKey]
		if c == nil {
			c = &client{
				lock:         make(chan struct{}, 1),
				instance:     core.FromContext(ctx),
				dest:         dest,
				config:       streamSettings.ProtocolSettings.(*Config),
				tlsConfig:    tlsConfig.GetTLSConfig(tls.WithDestination(dest)),
				socketConfig: streamSettings.SocketSettings,
				finalMask:    streamSettings.FinalMask,
				quicParams:   streamSettings.QuicParams,
			}
			manager.m[dialerConfKey] = c
		}
		manager.Unlock()
	}

	if datagram {
		return c.udp(ctx)
	}
	return c.tcp(ctx)
}

func init() {
	common.Must(internet.RegisterTransportDialer(protocolName, Dial))
	common.Must(internet.RegisterTransportReleaser(protocolName, releaseClients))
}
