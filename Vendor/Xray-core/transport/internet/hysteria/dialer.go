package hysteria

import (
	"context"
	gotls "crypto/tls"
	goerrors "errors"
	"maps"
	"net/http"
	"net/url"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	xctx "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion/bbr"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

type client struct {
	ctx        context.Context // the dialer's: its end ends a dial under way
	lock       chan struct{}
	forced     bool
	dest       net.Destination
	config     *Config
	tlsConfig  *gotls.Config
	finalMask  internet.FinalMask
	quicParams *internet.QuicParams

	current *connection   // where new streams open
	dialing *dialing      // the dial that callers without a connection share
	retired []*connection // from before a socket path change, kept for their streams
	moves   int           // socket path changes so far
	backoff internet.RedialBackoff
	refused bool // the server refused the dial that the latest step follows

	replacement internet.CarrierReplacement // of a current connection that stopped passing packets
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
	doubt     *internet.CarrierDoubt     // whether it still passes packets while it takes new flows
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
	c.doubt.Stop()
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
		Quic:       true,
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
	candidates, err := internet.UDPCandidates(ctx, c.dest, c.finalMask.SocketSettings, &c.finalMask)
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

	// Elarni: QUIC carries on from another interface: after a network change the socket may move there.
	rawConn, err := c.finalMask.DialUDP(internet.ContextWithMovableSocket(ctx), dest)
	if err != nil {
		return nil, errors.New("failed to dial to dest").Base(err)
	}
	pktConn, udpAddr := internet.PacketConnFromConn(rawConn)
	route := func() internet.RouteState { return internet.RouteUnknown } // a mask or another outbound may go elsewhere
	if _, ok := rawConn.(*net.PacketConnWrapper); ok && len(c.finalMask.UDPMasks()) == 0 {
		route = internet.PacketRouteState(ctx, dest, c.finalMask.SocketSettings, udpAddr)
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
	remote_rx, _ := strconv.ParseUint(resp.Header.Get(CommonHeaderCCRX), 10, 64)
	tx := quicParams.BrutalUp
	errors.LogDebug(context.Background(), "ECHAccepted ", conn.ConnectionState().TLS.ECHAccepted)

	switch quicParams.Congestion {
	case "reno":
	case "bbr":
		congestion.UseBBR(conn, bbr.Profile(quicParams.BbrProfile))
	case "", "brutal":
		if tx == 0 {
			congestion.UseBBR(conn, bbr.Profile(quicParams.BbrProfile))
		} else {
			if remote_rx > 0 {
				tx = min(tx, remote_rx)
			}
			congestion.UseBrutal(conn, tx, quicParams.BrutalDisableLossCompensation)
		}
	case "force-brutal":
		congestion.UseBrutal(conn, quicParams.BrutalUp, quicParams.BrutalDisableLossCompensation)
	default:
		panic(quicParams.Congestion)
	}

	udpSM := &udpSessionManager{
		ctx:  conn.Context(),
		conn: conn,
		m:    make(map[uint32]*InterConn),
		next: 1,
	}
	go udpSM.run()

	// Elarni: in a gap without any network, failed sends past quic-go's grace no longer close the
	// connection; its idle timeout still does if no network comes.
	conn.SetNetworkGapHold(func() bool { return route() == internet.RouteMissing })
	return (&connection{Conn: conn, tr: tr, pktConn: pktConn, udpSM: udpSM, route: route}).doubted(), nil
}

// doubted starts the watch for a connection that stops passing packets.
func (c *connection) doubted() *connection {
	c.doubt = internet.NewCarrierDoubt(c.carrier(), func() time.Duration { return c.ConnectionStats().SmoothedRTT })
	if c.udpSM != nil {
		c.udpSM.sent = c.doubt.Sent
	}
	return c
}

func (c *client) unlock() {
	<-c.lock
}

// open opens a flow on the connection new streams open on. Concurrent callers share one dial,
// which neither caller's cancellation ends. After a failed dial the next one waits for its step
// (see waitForStep); a caller that gave up starts no dial.
func (c *client) open(ctx context.Context, open func(*connection, context.Context) (stat.Connection, error)) (stat.Connection, error) {
	c.replaceFrozen(ctx)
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

// replaceFrozen has the current connection replaced if it stopped passing packets, and waits for that no longer
// than it makes sense (see internet.CarrierReplacement).
func (c *client) replaceFrozen(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case c.lock <- struct{}{}:
	}
	conn := c.current
	c.unlock()
	if conn != nil && conn.active() && conn.doubt.Frozen() {
		c.replacement.Do(ctx, conn.doubt, func() error { return c.replace(ctx, conn) })
	}
}

// replace dials the connection that takes over from frozen, which stopped passing packets. It is a dial like
// any other, so that flows which find frozen closed meanwhile share it.
func (c *client) replace(ctx context.Context, frozen *connection) error {
	c.lock <- struct{}{}
	if c.current != frozen || c.forced {
		c.unlock()
		return nil
	}
	d := c.dialing
	if d == nil {
		if _, running := c.backoff.Step(); running {
			c.unlock()
			return errors.New("too early after a failed dial")
		}
		d = &dialing{done: make(chan struct{}), moves: c.moves}
		c.dialing = d
		c.start(ctx, d)
	}
	c.unlock()
	<-d.done
	return d.err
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

// start starts d, with c locked. The dial outlives the flow it began with, but not the outbound.
func (c *client) start(ctx context.Context, d *dialing) {
	budget := dialTimeout
	owned, release := xctx.ContextWithParents(context.WithoutCancel(ctx), c.ctx)
	dialCtx, cancel := context.WithTimeout(owned, budget)
	d.started, d.cancel = true, func() { cancel(); release() }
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
	return err != nil && ctx.Err() == nil && !refused(err) && internet.UDPUnreachable(err)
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
		if frozen := c.current; frozen != nil { // it keeps its flows, unchecked: they go on if it is heard again
			frozen.doubt.Stop()
			frozen.idleAfter = time.Now().Add(probeBound)
			c.retired = append(c.retired, frozen)
		}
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
		sent:    conn.doubt.Sent,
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
	conn.doubt.Stop()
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

type dialer struct {
	ctx      context.Context
	cancel   context.CancelFunc
	settings *internet.MemoryStreamConfig

	mu      sync.RWMutex
	closed  bool
	clients map[net.Destination]*client
	unwatch func() // set with the first client: an outbound that never dials needs no watcher and no cleaner (Elarni)
}

func NewDialer(ctx context.Context, streamSettings *internet.MemoryStreamConfig) (internet.Dialer, error) {
	dialCtx, cancel := context.WithCancel(ctx)
	return &dialer{
		ctx:      dialCtx,
		cancel:   cancel,
		settings: streamSettings,
		clients:  make(map[net.Destination]*client),
	}, nil
}

func (d *dialer) all() []*client {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return slices.Collect(maps.Values(d.clients))
}

// start starts, with d locked, what runs until Close.
func (d *dialer) start() {
	d.unwatch = internet.WatchSocketPath(probeBound, d.moved)
	go d.cleanLoop()
}

func (d *dialer) cleanLoop() {
	ticker := time.NewTicker(idleCleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-ticker.C:
			for _, c := range d.all() {
				c.clean(false)
			}
		}
	}
}

// moved retires every client's connection after the socket path changed (Elarni).
func (d *dialer) moved() {
	for _, c := range d.all() {
		c.moved()
	}
}

// Close closes the QUIC connections of the outbound, including those in use, and ends the dials under way.
func (d *dialer) Close() error {
	d.cancel()
	d.mu.Lock()
	d.closed = true
	clients, unwatch := d.clients, d.unwatch
	d.clients, d.unwatch = nil, nil
	d.mu.Unlock()
	if unwatch != nil {
		unwatch()
	}

	for _, c := range clients {
		c.clean(true)
	}
	return nil
}

func (d *dialer) Dial(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	streamSettings := d.settings
	tlsConfig := tls.ConfigFromStreamSettings(streamSettings)
	if tlsConfig == nil {
		return nil, errors.New("tls config is nil")
	}

	datagram := DatagramFromContext(ctx)
	dest.Network = net.Network_UDP

	d.mu.RLock()
	if err := d.ctx.Err(); err != nil {
		d.mu.RUnlock()
		return nil, err
	}
	if d.closed {
		d.mu.RUnlock()
		return nil, errors.New("hysteria dialer closed")
	}
	c := d.clients[dest]
	d.mu.RUnlock()

	if c == nil {
		d.mu.Lock()
		if err := d.ctx.Err(); err != nil {
			d.mu.Unlock()
			return nil, err
		}
		if d.closed {
			d.mu.Unlock()
			return nil, errors.New("hysteria dialer closed")
		}
		c = d.clients[dest]
		if c == nil {
			c = &client{
				ctx:        d.ctx,
				lock:       make(chan struct{}, 1),
				dest:       dest,
				config:     streamSettings.ProtocolSettings.(*Config),
				tlsConfig:  tlsConfig.GetTLSConfig(tls.WithDestination(dest)),
				finalMask:  streamSettings.FinalMask,
				quicParams: streamSettings.QuicParams,
			}
			d.clients[dest] = c
			if d.unwatch == nil {
				d.start()
			}
		}
		d.mu.Unlock()
	}

	if datagram {
		return c.udp(ctx)
	}
	return c.tcp(ctx)
}
