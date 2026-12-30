package splithttp

import (
	"context"
	"crypto/rand"
	gotls "crypto/tls"
	goerrors "errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xctx "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/flightrecorder"
	"github.com/xtls/xray-core/common/http2"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/probe"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal/done"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/browser_dialer"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion/bbr"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

type dialerConf struct {
	net.Destination
	*internet.MemoryStreamConfig
}

// dialer holds the connections of one outbound. Its ctx ends with the outbound's or with Close, and closes
// every connection its clients dialed, also those that carry streams (Elarni).
type dialer struct {
	ctx      context.Context
	release  context.CancelFunc
	settings *internet.MemoryStreamConfig

	mu     sync.Mutex
	closed bool
	xmux   map[dialerConf]*XmuxManager
}

// openDialers are the dialers a network change has to reach (Elarni). Neither its mutex nor a dialer's mu is
// taken while the other is held.
var openDialers struct {
	sync.Mutex
	all map[*dialer]struct{}
}

func NewDialer(ctx context.Context, streamSettings *internet.MemoryStreamConfig) (internet.Dialer, error) {
	ctx, release := context.WithCancel(ctx)
	d := &dialer{
		ctx:      ctx,
		release:  release,
		settings: streamSettings,
		xmux:     make(map[dialerConf]*XmuxManager),
	}
	openDialers.Lock()
	defer openDialers.Unlock()
	if openDialers.all == nil {
		openDialers.all = make(map[*dialer]struct{})
	}
	openDialers.all[d] = struct{}{}
	return d, nil
}

// Close closes every connection of the dialer, including ones with streams in use, and ends its dials.
func (d *dialer) Close() error {
	openDialers.Lock()
	delete(openDialers.all, d)
	openDialers.Unlock()

	d.mu.Lock()
	d.closed = true
	managers := d.xmux
	d.xmux = nil
	var clients []*XmuxClient
	for _, m := range managers {
		clients = append(clients, m.detachClients()...)
	}
	d.mu.Unlock()

	// Elarni: without d.mu (see closeUnused); the end of ctx comes first, as it ends the dials in flight.
	d.release()
	closeXmuxClients(clients)
	return nil
}

func (d *dialer) getHTTPClient(ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig) (DialerClient, *XmuxClient, error) {
	realityConfig := reality.ConfigFromStreamSettings(streamSettings)

	if browser_dialer.HasBrowserDialer() && realityConfig == nil {
		return &BrowserDialerClient{transportConfig: streamSettings.ProtocolSettings.(*Config)}, nil, nil
	}

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil, nil, errors.New("XHTTP dialer closed")
	}
	if err := d.ctx.Err(); err != nil {
		d.mu.Unlock()
		return nil, nil, err
	}

	key := dialerConf{dest, streamSettings}
	xmuxManager, found := d.xmux[key]
	if !found {
		transportConfig := streamSettings.ProtocolSettings.(*Config)
		xmuxConfig := transportConfig.Xmux
		if xmuxConfig == nil {
			xmuxConfig = &XmuxConfig{}
		}

		var h2Config *http.HTTP2Config
		version := decideHTTPVersion(tls.ConfigFromStreamSettings(streamSettings), realityConfig)
		if version == "2" || version == "auto" {
			var err error
			h2Config, err = transportConfig.parseH2Params()
			if err != nil {
				d.mu.Unlock()
				return nil, nil, err
			}
		}

		xmuxManager = NewXmuxManager(xmuxConfig, func() XmuxConn {
			return createHTTPClient(d.ctx, dest, streamSettings, h2Config)
		})
		xmuxManager.preDial = preDial
		if version == "3" {
			xmuxManager.sessionLimit = h3SessionLimit
		}
		d.xmux[key] = xmuxManager
	}

	xmuxClient, removed := xmuxManager.holdXmuxClient(ctx)
	d.mu.Unlock()
	closeUnused(removed)
	return xmuxClient.XmuxConn.(DialerClient), xmuxClient, nil
}

// closeUnused closes the connections of clients XMUX took out of use that carry nothing. Elarni: never
// with the dialer's mu held: closing an HTTP/3 transport waits for its dial in flight, which must not
// be held up by anything that waits for mu (a path change's pass over the dialers).
func closeUnused(clients []*XmuxClient) {
	for _, xmuxClient := range clients {
		xmuxClient.maybeClose()
	}
}

// A request that waits for a free HTTP/3 stream runs into its 16 s response bound, which
// retires the whole connection. quic-go servers, Xray's included, allow 100 streams per
// connection unless configured; a stream-up session takes two, and posts need free ones.
const h3SessionLimit = 50

// After the device's network changes, a connection that does not answer within
// pathCheckBound is closed; changes within pathChangeWindow of a handled one are handled
// once at its end, so a burst of them does not redial every time. Elarni: atomics, which a
// registering connection reads without pathChange, so its dial never waits for a path change's
// pass over the dialers.
var (
	pathCheckBound   = durationOf(5 * time.Second)
	pathChangeWindow = durationOf(2 * time.Second)
)

func durationOf(d time.Duration) *atomic.Int64 {
	v := new(atomic.Int64)
	v.Store(int64(d))
	return v
}

var pathChange struct {
	sync.Mutex
	timer *time.Timer // set while changes are coalesced
	again bool
}

// socketPathChanged moves new sessions to connections dialed on the new path and closes
// the old connections that no longer answer; the others finish their sessions.
func socketPathChanged() {
	pathChange.Lock()
	defer pathChange.Unlock()
	if pathChange.timer != nil {
		pathChange.again = true
		return
	}
	retireForNewPath()
	pathChange.timer = time.AfterFunc(time.Duration(pathChangeWindow.Load()), func() {
		pathChange.Lock()
		defer pathChange.Unlock()
		if !pathChange.again {
			pathChange.timer = nil
			return
		}
		pathChange.again = false
		retireForNewPath()
		pathChange.timer.Reset(time.Duration(pathChangeWindow.Load()))
	})
}

func retireForNewPath() {
	openDialers.Lock()
	dialers := slices.Collect(maps.Keys(openDialers.all))
	openDialers.Unlock()
	var retired []*XmuxClient
	for _, d := range dialers {
		d.mu.Lock()
		for _, manager := range d.xmux {
			retired = append(retired, manager.retire()...)
		}
		d.mu.Unlock()
	}
	closeUnused(retired)
	// Connections retired earlier still carry sessions, so they are checked again.
	livePaths.check(time.Duration(pathCheckBound.Load()))
}

// livePaths holds every open XHTTP/2 and XHTTP/3 connection.
var livePaths pathConns

// beforePathRegister, when set by a test, runs in an HTTP/3 dial just before its connection registers.
var beforePathRegister atomic.Pointer[func()]

// pathConns are HTTP/2 and HTTP/3 connections, each with its check.
type pathConns struct {
	mu  sync.Mutex
	all map[any]*pathConn
}

// pathConn is a connection's check after network changes (see internet.CarrierWatch).
type pathConn struct {
	probe internet.CarrierProbe
	watch internet.CarrierWatch
}

// register adds conn, whose socket was dialed at path generation generation (internet.PathGeneration
// before the dial). Elarni: a change since came while it was set up, and that change's pass over the
// connections missed it, so its check runs now, as the socket registry does for TCP sockets.
func (p *pathConns) register(conn any, probe internet.CarrierProbe, generation uint64) {
	path := &pathConn{probe: probe}
	p.mu.Lock()
	if p.all == nil {
		p.all = map[any]*pathConn{}
	}
	p.all[conn] = path
	p.mu.Unlock()
	if internet.PathGeneration() != generation {
		path.watch.Check(probe, time.Duration(pathCheckBound.Load()))
	}
}

// doubt starts the watch for conn, a registered connection, that stops passing packets; nil if it closed already.
func (p *pathConns) doubt(conn any, rtt func() time.Duration) *internet.CarrierDoubt {
	p.mu.Lock()
	path := p.all[conn]
	p.mu.Unlock()
	if path == nil {
		return nil
	}
	return internet.NewCarrierDoubt(path.probe, rtt)
}

func (p *pathConns) remove(conn any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.all, conn)
}

// check checks every connection after the latest network change: one that receives nothing
// within bound of its probe going out, past the window's first fifth (what the old path had
// delivered is still being read when the change is reported), is closed; one without any route
// waits for a network.
func (p *pathConns) check(bound time.Duration) {
	p.mu.Lock()
	conns := make([]*pathConn, 0, len(p.all))
	for _, conn := range p.all {
		conns = append(conns, conn)
	}
	p.mu.Unlock()
	for _, conn := range conns {
		conn.watch.Check(conn.probe, bound)
	}
}

// releasableConn is closed when its dialer is released.
type releasableConn struct {
	net.Conn
	stopRelease func() bool
}

func (c *releasableConn) Close() error {
	c.stopRelease()
	return c.Conn.Close()
}

func decideHTTPVersion(tlsConfig *tls.Config, realityConfig *reality.Config) string {
	if realityConfig != nil {
		return "2"
	}
	if tlsConfig == nil {
		return "1.1"
	}
	if len(tlsConfig.NextProtocol) == 1 {
		switch tlsConfig.NextProtocol[0] {
		case "h3":
			return "3"
		case "http/1.1":
			if tls.GetFingerprint(tlsConfig.Fingerprint) == nil { // uTLS may offer h2 even when only HTTP/1.1 is configured.
				return "1.1"
			}
		}
	}

	return "auto"
}

func createHTTPClient(releaseCtx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig, h2Config *http.HTTP2Config) DialerClient {
	tlsConfig := tls.ConfigFromStreamSettings(streamSettings)
	realityConfig := reality.ConfigFromStreamSettings(streamSettings)

	httpVersion := decideHTTPVersion(tlsConfig, realityConfig)
	if httpVersion == "3" {
		dest.Network = net.Network_UDP // better to keep this line
	}

	var gotlsConfig *gotls.Config

	if tlsConfig != nil {
		gotlsConfig = tlsConfig.GetTLSConfig(tls.WithDestination(dest))
	}

	transportConfig := streamSettings.ProtocolSettings.(*Config)
	diagnosticID := flightrecorder.NextID()
	if flightrecorder.Enabled() {
		security := int64(0)
		if tlsConfig != nil {
			security = 1
		}
		if realityConfig != nil {
			security = 2
		}
		version := map[string]int64{"1.1": 1, "2": 2, "3": 3, "auto": 4}[httpVersion]
		values := map[string]int64{"http_version": version, "security": security, "setup_timeout_ms": setupTimeout.Milliseconds()}
		if x := transportConfig.Xmux; x != nil {
			values["h_keepalive_seconds"] = int64(x.HKeepAlivePeriod)
			values["max_connections_from"] = int64(x.GetNormalizedMaxConnections().From)
			values["max_connections_to"] = int64(x.GetNormalizedMaxConnections().To)
			values["max_concurrency_from"] = int64(x.GetNormalizedMaxConcurrency().From)
			values["max_concurrency_to"] = int64(x.GetNormalizedMaxConcurrency().To)
			values["request_limit_from"] = int64(x.GetNormalizedHMaxRequestTimes().From)
			values["request_limit_to"] = int64(x.GetNormalizedHMaxRequestTimes().To)
			values["reuse_seconds_from"] = int64(x.GetNormalizedHMaxReusableSecs().From)
			values["reuse_seconds_to"] = int64(x.GetNormalizedHMaxReusableSecs().To)
		}
		flightrecorder.Record(flightrecorder.Event{Name: "xhttp_client_created", Connection: diagnosticID, Values: values})
	}

	dialCtx, endDials := context.WithCancel(releaseCtx) // Close ends the dials, not the connections

	var roundTrip atomic.Int64 // how long the latest TCP dial took
	dialContext := func(ctxInner context.Context) (net.Conn, error) {
		// Elarni: pooled XHTTP sockets outlive the session that opened them; do not pin that
		// session's path-loss callback (and its conn) to the shared socket for the pool's life.
		ctxInner = internet.ContextWithPathLoss(ctxInner, nil)
		ctxInner, cancel := context.WithTimeout(ctxInner, setupTimeout)
		defer cancel()
		// The transports detach connection dials from the request's cancellation. A dial for
		// a closed client, a released dialer or an ended probe must still end, or the probe's
		// cleanup waited for it until the setup timeout.
		defer context.AfterFunc(dialCtx, cancel)()
		defer probe.AfterEnd(ctxInner, cancel)()
		finished, admitted := probe.Begin(ctxInner)
		if !admitted {
			return nil, context.Canceled
		}
		defer finished()
		probe.Emit(ctxInner, "proxy_socket_start", nil, 0)
		started := time.Now()
		conn, err := streamSettings.FinalMask.DialTCP(ctxInner, dest)
		probe.Emit(ctxInner, "proxy_socket_done", err, 0)
		if err != nil {
			return nil, err
		}
		roundTrip.Store(int64(time.Since(started))) // not of the attempt that hedgedDial ended after more than 1 s
		released := &releasableConn{Conn: conn}
		released.stopRelease = context.AfterFunc(releaseCtx, func() {
			released.Conn.Close()
		})
		conn = released
		if flightrecorder.Enabled() {
			conn = flightrecorder.TrackConn(conn, diagnosticID, uint32(xctx.IDFromContext(ctxInner)), "xhttp_socket")
		}
		probe.OwnConnection(ctxInner, conn)
		rawConn := conn
		keep := false
		defer func() {
			if !keep {
				rawConn.Close()
			}
		}()

		if realityConfig != nil {
			probe.Emit(ctxInner, "reality_start", nil, 0)
			secured, err := reality.UClient(conn, realityConfig, ctxInner, dest)
			probe.Emit(ctxInner, "reality_done", err, 0)
			if err != nil {
				// Elarni: UClient closed the socket, unless its crawl of the cover site goes on over it.
				keep = true
				return nil, err
			}
			conn = secured
		} else if gotlsConfig != nil {
			probe.Emit(ctxInner, "tls_start", nil, 0)
			if fingerprint := tls.GetFingerprint(tlsConfig.Fingerprint); fingerprint != nil {
				conn = tls.UClient(conn, gotlsConfig, fingerprint)
			} else {
				conn = tls.Client(conn, gotlsConfig)
			}
			if err := conn.(tls.Interface).HandshakeContext(ctxInner); err != nil {
				probe.Emit(ctxInner, "tls_done", err, 0)
				return nil, err
			}
			probe.Emit(ctxInner, "tls_done", nil, 0)
		}
		if err := ctxInner.Err(); err != nil {
			return nil, err
		}
		keep = true
		return conn, nil
	}

	var keepAlivePeriod time.Duration
	if streamSettings.ProtocolSettings.(*Config).Xmux != nil {
		keepAlivePeriod = time.Duration(streamSettings.ProtocolSettings.(*Config).Xmux.HKeepAlivePeriod) * time.Second
	}

	open := new(atomic.Int32) // connections up
	client := &DefaultDialerClient{
		diagnosticID:    diagnosticID,
		transportConfig: transportConfig,
		open:            open,
		endDials:        endDials,
		tcpDial:         &roundTrip,
	}

	httpConfig := http2.ClientConfig{
		Dial:            dialContext,
		HTTP2:           h2Limits(runtime.GOOS, h2Config),
		IdleConnTimeout: net.ConnIdleTimeout,
		ReadIdleTimeout: max(keepAlivePeriod, 0),
		// Keep-alives break chunked downloads with our custom dialer.
		DisableHTTP1KeepAlives: true,
		Browser:                http2.Chromium, // Until there is a Firefox one, whatever the fingerprint of TLS
	}

	if keepAlivePeriod == 0 {
		httpConfig.ReadIdleTimeout = net.ChromeH2KeepAlivePeriod
	}

	var transport http.RoundTripper

	switch httpVersion {
	case "3":
		quicParams := streamSettings.QuicParams
		if quicParams == nil {
			quicParams = &internet.QuicParams{
				BbrProfile: string(bbr.ProfileStandard),
			}
		}

		quicConfig := &quic.Config{
			InitialStreamReceiveWindow:     quicParams.InitStreamReceiveWindow,
			MaxStreamReceiveWindow:         quicParams.MaxStreamReceiveWindow,
			InitialConnectionReceiveWindow: quicParams.InitConnReceiveWindow,
			MaxConnectionReceiveWindow:     quicParams.MaxConnReceiveWindow,
			MaxIdleTimeout:                 time.Duration(quicParams.MaxIdleTimeout) * time.Second,
			KeepAlivePeriod:                time.Duration(quicParams.KeepAlivePeriod) * time.Second,
			MaxIncomingStreams:             quicParams.MaxIncomingStreams,
			DisablePathMTUDiscovery:        quicParams.DisablePathMtuDiscovery || (runtime.GOOS != "linux" && runtime.GOOS != "android" && runtime.GOOS != "windows" && runtime.GOOS != "darwin"),
			ChromeParrot:                   !quicParams.DisableChromeParrot,
		}
		if quicParams.MaxIdleTimeout == 0 {
			quicConfig.MaxIdleTimeout = net.ConnIdleTimeout
		}
		if quicParams.KeepAlivePeriod == 0 {
			if keepAlivePeriod == 0 {
				quicConfig.KeepAlivePeriod = net.QuicgoH3KeepAlivePeriod
			} else if keepAlivePeriod > 0 {
				quicConfig.KeepAlivePeriod = keepAlivePeriod
			}
		}
		if quicParams.MaxIncomingStreams == 0 {
			// these two are defaults of quic-go/http3. the default of quic-go (no
			// http3) is different, so it is hardcoded here for clarity.
			// https://github.com/quic-go/quic-go/blob/b8ea5c798155950fb5bbfdd06cad1939c9355878/http3/client.go#L36-L39
			quicConfig.MaxIncomingStreams = -1
		}

		// dialAddress opens the QUIC connection to one address of the server.
		dialAddress := func(ctx context.Context, dest net.Destination, tlsCfg *gotls.Config, cfg *quic.Config) (*quic.Conn, error) {
			generation := internet.PathGeneration()
			// Elarni: QUIC carries on from another interface: after a network change the socket may move there.
			rawConn, err := streamSettings.FinalMask.DialUDP(internet.ContextWithMovableSocket(ctx), dest)
			if err != nil {
				return nil, errors.New("failed to dial to dest").Base(err)
			}
			pktConn, udpAddr := internet.PacketConnFromConn(rawConn)
			route := func() internet.RouteState { return internet.RouteUnknown } // a final mask may go elsewhere
			if _, ok := rawConn.(*net.PacketConnWrapper); ok && len(streamSettings.FinalMask.UDPMasks()) == 0 {
				route = internet.PacketRouteState(ctx, dest, streamSettings.SocketSettings, udpAddr)
			}

			tr := &quic.Transport{Conn: pktConn, DisableGSO: quicParams.DisableGSO}

			if !quicParams.DisableChromeParrot {
				tr.ConnectionIDGenerator = quic.ZeroLengthConnectionIDGenerator{}
			}

			conn, err := tr.DialEarly(ctx, udpAddr, tlsCfg, cfg)
			if err != nil {
				// the packet conn first: the transport waits for its read loop, which a dialerProxy's
				// packet conn ends only by closing
				pktConn.Close()
				tr.Close()
				return nil, err
			}
			open.Add(1)
			// Elarni: in a gap without any network, sends that fail past quic-go's grace no longer
			// close the connection; its idle timeout still does if no network comes.
			conn.SetNetworkGapHold(func() bool { return route() == internet.RouteMissing })
			if hook := beforePathRegister.Load(); hook != nil {
				(*hook)()
			}
			livePaths.register(conn, internet.CarrierProbe{
				Probe:      func() bool { return pingSent(conn) },
				Received:   func() uint64 { return conn.ConnectionStats().PacketsReceived },
				Route:      route,
				Done:       conn.Context().Done(),
				Fail:       func() { conn.CloseWithError(0, "") },
				StallFails: true,
				Quic:       true,
			}, generation)
			stopRelease := context.AfterFunc(releaseCtx, func() { conn.CloseWithError(0, "") })
			context.AfterFunc(conn.Context(), func() { stopRelease(); open.Add(-1); livePaths.remove(conn); pktConn.Close(); tr.Close() })

			switch quicParams.Congestion {
			case "reno":
			case "", "bbr":
				congestion.UseBBR(conn, bbr.Profile(quicParams.BbrProfile))
			case "force-brutal":
				congestion.UseBrutal(conn, quicParams.BrutalUp, quicParams.BrutalDisableLossCompensation)
			default:
				panic(quicParams.Congestion)
			}

			return conn, nil
		}

		transport = &http3.Transport{
			QUICConfig:      quicConfig,
			TLSClientConfig: gotlsConfig,
			Dial: func(ctx context.Context, addr string, tlsCfg *gotls.Config, cfg *quic.Config) (*quic.Conn, error) {
				// Other requests wait on this dial, so it outlives the request that started it, within the setup bound.
				budget := setupTimeout
				ctx, cancel := context.WithTimeout(ctx, budget)
				defer cancel()
				// Elarni (1.5): abort pending HTTP/3 dials immediately when the dialer is released on core Stop.
				defer context.AfterFunc(releaseCtx, cancel)()
				if err := releaseCtx.Err(); err != nil {
					return nil, err
				}
				if !quicParams.DisableChromeParrot {
					tlsCfg.GetCertificate = nil // before the addresses race on it
				}
				candidates, err := internet.UDPCandidates(ctx, dest, streamSettings.SocketSettings, &streamSettings.FinalMask)
				if err != nil {
					return nil, errors.New("failed to dial to dest").Base(err)
				}
				for {
					// A 0-RTT dial returns before the server answered: its address is remembered once the
					// handshake completes.
					conn, err := internet.DialUDPCandidates(ctx, dest, candidates, budget, func(ctx context.Context, dest net.Destination) (*quic.Conn, error) {
						return dialAddress(ctx, dest, tlsCfg, cfg)
					}, func(conn *quic.Conn) {
						conn.CloseWithError(0, "")
					}, func(conn *quic.Conn) (<-chan struct{}, <-chan struct{}) {
						return conn.HandshakeComplete(), conn.Context().Done()
					})
					if err == nil && client.persistent.Load() {
						select {
						case <-conn.HandshakeComplete():
						case <-conn.Context().Done():
							err = context.Cause(conn.Context())
						}
					}
					if err == nil {
						go client.watchQUIC(conn)
						return conn, nil
					}
					var timeout *quic.IdleTimeoutError // after 5 s without an answer
					if !client.persistent.Load() || !goerrors.As(err, &timeout) || ctx.Err() != nil {
						return nil, err
					}
				}
			},
		}
	case "2", "auto":
		client.preconnect = &preconnect{dial: func(ctxInner context.Context) (net.Conn, error) {
			return hedgedDial(ctxInner, dialContext)
		}}
		httpConfig.Dial = client.watchH2(h2Dial(client.preconnect.transportDial, open, httpVersion == "auto"), &roundTrip)
		if httpVersion == "2" {
			transport = httpConfig.NewHTTP2Transport()
			break
		}
		transport = &http2.ALPNTransport{
			ClientConfig:     httpConfig,
			OnProtocolChange: func() { client.closed.Store(true) },
		}
	default:
		transport = httpConfig.NewHTTP1Transport()
		client.dialUploadConn = dialContext
	}

	client.client = &http.Client{
		Transport: transport,
		// A redirect leads away from the XHTTP server; its status fails the request.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return client
}

// watchQUIC starts the doubt of a connection that a request dialed, once its server answered: until then (0-RTT) the
// bound of the setup holds.
func (c *DefaultDialerClient) watchQUIC(conn *quic.Conn) {
	select {
	case <-conn.HandshakeComplete():
	case <-conn.Context().Done():
		return
	}
	c.quicConn.Store(conn)
	if doubt := livePaths.doubt(conn, func() time.Duration { return conn.ConnectionStats().SmoothedRTT }); doubt != nil {
		c.doubt.Store(doubt)
		c.sent()
	}
}

// watchH2 is dial, and starts the doubt of each HTTP/2 connection, which a request waits for.
func (c *DefaultDialerClient) watchH2(dial http2.DialFunc, roundTrip *atomic.Int64) http2.DialFunc {
	return func(ctx context.Context) (net.Conn, error) {
		conn, err := dial(ctx)
		if doubt := livePaths.doubt(conn, func() time.Duration { return time.Duration(roundTrip.Load()) }); err == nil && doubt != nil {
			c.doubt.Store(doubt)
			c.sent()
		}
		return conn, err
	}
}

// pingSent sends a PING on conn and reports whether it went out. Elarni: the check's answer window starts
// then, not when the PING was queued, behind sends that may not drain for a while.
func pingSent(conn *quic.Conn) bool {
	select {
	case <-conn.PingSent():
		return conn.Context().Err() == nil
	case <-conn.Context().Done():
		return false
	}
}

// Packet-up keeps posting on a connection past its XMUX request limit while the
// next one does its handshake, by at most this many requests across sessions.
// The default limit ends at 900, so this stays under nginx's keepalive_requests of 1000.
const xmuxOvershoot = 64

// Xray's server drops a connection that sends no request within 4 s
// (ReadHeaderTimeout), so an early connection nobody takes is closed before that.
const preconnectTTL = 2 * time.Second

// h2Dial makes dial's (already secured) connections HTTP/2 ones, counted in open when that is set.
// With alpn, one whose ALPN is anything else stays as it is: no PING may go into an HTTP/1.1 stream.
func h2Dial(dial http2.DialFunc, open *atomic.Int32, alpn bool) http2.DialFunc {
	return func(ctxInner context.Context) (net.Conn, error) {
		generation := internet.PathGeneration()
		conn, err := dial(ctxInner)
		if err != nil {
			return nil, err
		}
		if early, ok := conn.(*earlyConn); ok {
			conn, generation = early.Conn, early.generation
		}
		if alpn {
			if secured, ok := conn.(tls.Interface); !ok || secured.NegotiatedProtocol() != http2.NextProtoTLS {
				return conn, nil
			}
		}
		h2 := &h2Conn{Conn: conn, open: open, gone: make(chan struct{}), route: internet.StreamRouteState(conn)}
		if open != nil {
			open.Add(1)
		}
		livePaths.register(h2, h2.carrier(), generation)
		return h2, nil
	}
}

// h2StreamWindow is the largest stream window of a platform's HTTP/2 downloads, 0 for the library's default. A download
// that the app stopped reading keeps its stream's window full, so phones get less than Chromium's 6 MiB.
// 2 MiB still carries 130 Mbit/s per stream at 120 ms, like the WireGuard tunnel's cap; iOS kills the packet tunnel
// above about 50 MB, so there it is 1 MiB, as in the tunnel. A computer has the memory: at 100 ms one stream reached
// 184 Mbit/s with 4 MiB against 138 with 2, and no more with 8.
func h2StreamWindow(goos string) int {
	switch goos {
	case "ios":
		return 1 << 20
	case "android":
		return 2 << 20
	}
	return 0
}

// h2Limits is the profile's h2Params, nil if it has none, within the platform's stream window: a profile
// may lower that but not raise it.
func h2Limits(goos string, profile *http.HTTP2Config) *http.HTTP2Config {
	window := h2StreamWindow(goos)
	if window == 0 {
		return profile
	}
	limited := new(http.HTTP2Config)
	if profile != nil {
		*limited = *profile // the clients of an outbound share it
	}
	if limited.MaxReceiveBufferPerStream <= 0 || limited.MaxReceiveBufferPerStream > window {
		limited.MaxReceiveBufferPerStream = window
	}
	return limited
}

// h2Conn is a connection that carries HTTP/2. It follows the client's frames, so that it can send
// the PING that checks the connection after a network change, and counts what arrives for that check.
type h2Conn struct {
	net.Conn
	open     *atomic.Int32
	closed   atomic.Bool
	received atomic.Int64

	// The client's frame boundaries, where a PING may go.
	wmu     sync.Mutex
	wskip   int     // preface bytes written
	wheader [5]byte // length, type and flags of the frame being written
	wseen   int     // header bytes written so far, 0 again once its payload is
	wleft   int     // payload bytes left in it
	wframes bool    // the SETTINGS frame that must follow the preface was written
	wblock  bool    // inside a header block, which CONTINUATION frames must finish
	pingDue bool
	pinged  chan struct{} // closed when the due PING is written
	gone    chan struct{} // closed with the connection
	// route reads the route state of the TCP socket under the connection (Elarni): in a gap without any
	// route to the server the check waits, as the socket does, and judges it once one is back. Nil: unknown.
	route func() internet.RouteState
}

const h2FrameHeader = 9 // bytes: length, type, flags and stream

func (c *h2Conn) routeState() internet.RouteState {
	if c.route == nil {
		return internet.RouteUnknown
	}
	return c.route()
}

func (c *h2Conn) Close() error {
	if !c.closed.Swap(true) {
		livePaths.remove(c)
		if c.open != nil {
			c.open.Add(-1)
		}
		if c.gone != nil {
			close(c.gone)
		}
	}
	return c.Conn.Close()
}

// carrier is what the connection's check after a network change needs. The PING draws an answer
// from an idle connection; on a slow busy link the answer queues behind data, which arriving shows
// the path works as well. The window starts once the PING is written; a write that stays blocked
// for the whole window (the socket's buffer full on a dead path) fails the check.
func (c *h2Conn) carrier() internet.CarrierProbe {
	return internet.CarrierProbe{
		Probe:      c.ping,
		Received:   func() uint64 { return uint64(c.received.Load()) },
		Route:      c.routeState,
		Done:       c.gone,
		Fail:       func() { c.Close() },
		StallFails: true,
	}
}

// requestPing writes the PING now if the client is between frames, or else marks it due after
// its frame and returns a channel closed once it is written.
func (c *h2Conn) requestPing() (written <-chan struct{}, err error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.betweenFrames() {
		return nil, c.sendPing()
	}
	c.pingDue = true
	if c.pinged == nil {
		c.pinged = make(chan struct{})
	}
	return c.pinged, nil
}

// ping writes a PING and reports whether it went out; a PING due after a frame is waited for,
// until the connection closes.
func (c *h2Conn) ping() bool {
	written, err := c.requestPing()
	if written == nil {
		return err == nil
	}
	select {
	case <-written:
		return !c.closed.Load()
	case <-c.gone:
		return false
	}
}

func (c *h2Conn) betweenFrames() bool {
	return c.wframes && !c.wblock && c.wseen == 0
}

// sendPing needs wmu.
func (c *h2Conn) sendPing() error {
	c.pingDue = false
	if c.pinged != nil {
		defer func() { close(c.pinged); c.pinged = nil }()
	}
	frame := make([]byte, 9+8)
	frame[2], frame[3] = 8, 0x6 // length, PING
	rand.Read(frame[9:])
	_, err := c.Conn.Write(frame)
	return err
}

func (c *h2Conn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	n, err := c.Conn.Write(p)
	for i := 0; i < n; {
		if c.wskip < len(http2.ClientPreface) {
			step := min(len(http2.ClientPreface)-c.wskip, n-i)
			c.wskip += step
			i += step
			continue
		}
		if c.wseen < h2FrameHeader {
			if c.wseen < len(c.wheader) {
				c.wheader[c.wseen] = p[i]
			}
			c.wseen++
			i++
			if c.wseen == h2FrameHeader {
				c.wleft = int(c.wheader[0])<<16 | int(c.wheader[1])<<8 | int(c.wheader[2])
				if t := c.wheader[3]; t == 0x1 || t == 0x9 { // HEADERS, CONTINUATION
					c.wblock = c.wheader[4]&0x4 == 0 // until END_HEADERS
				}
				c.wframes = true
			}
		} else {
			step := min(c.wleft, n-i)
			i += step
			c.wleft -= step
		}
		if c.wseen == h2FrameHeader && c.wleft == 0 {
			c.wseen = 0
		}
	}
	if err == nil && c.pingDue && c.betweenFrames() {
		err = c.sendPing()
	}
	return n, err
}

func (c *h2Conn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.received.Add(int64(n))
	}
	return n, err
}

// ConnectionState is that of the TLS connection below, from which the transport reads the protocol
// ALPN chose; the zero value without one (REALITY).
func (c *h2Conn) ConnectionState() gotls.ConnectionState {
	if secured, ok := c.Conn.(interface{ ConnectionState() gotls.ConnectionState }); ok {
		return secured.ConnectionState()
	}
	return gotls.ConnectionState{}
}

// earlyConn is a connection preconnect dialed ahead, with the path generation from before its dial.
type earlyConn struct {
	net.Conn
	generation uint64
}

// preconnect dials an HTTP/2 client's first connection ahead of its first
// request, so a session can move its uploads to the client once the handshake
// is done. The transport's first dial takes that connection over.
type preconnect struct {
	dial func(context.Context) (net.Conn, error)
	mu   sync.Mutex
	done *done.Instance // closed when the first dial ends; nil until one starts
	conn net.Conn       // the early connection until a dial takes it
}

// start begins the first dial unless one has begun, and returns its end.
func (p *preconnect) start(ctx context.Context) *done.Instance {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.done == nil {
		ready := done.New()
		p.done = ready
		go func() {
			generation := internet.PathGeneration()
			if conn, err := p.dial(ctx); err == nil {
				p.mu.Lock()
				p.conn = &earlyConn{Conn: conn, generation: generation}
				p.mu.Unlock()
				time.AfterFunc(preconnectTTL, func() {
					if conn := p.take(); conn != nil {
						conn.Close()
					}
				})
			}
			ready.Close()
		}()
	}
	return p.done
}

// waiting reports whether an early connection waits for the transport.
func (p *preconnect) waiting() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.conn != nil
}

func (p *preconnect) take() net.Conn {
	p.mu.Lock()
	defer p.mu.Unlock()
	conn := p.conn
	p.conn = nil
	return conn
}

// transportDial takes the early connection, waiting for it while it dials, and
// otherwise dials as before.
func (p *preconnect) transportDial(ctx context.Context) (net.Conn, error) {
	p.mu.Lock()
	first := p.done
	if first == nil {
		// This dial is the first; an early start now waits for it instead.
		first = done.New()
		p.done = first
		p.mu.Unlock()
		defer first.Close()
		return p.dial(ctx)
	}
	p.mu.Unlock()
	select {
	case <-first.Wait():
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if conn := p.take(); conn != nil {
		return conn, nil
	}
	return p.dial(ctx)
}

// connectAhead starts the client's handshake without a request where the
// transport allows it, and returns what closes once its requests need none.
func connectAhead(ctx context.Context, client DialerClient) *done.Instance {
	if ready := preDial(ctx, client); ready != nil {
		return ready
	}
	ready := done.New()
	ready.Close()
	return ready
}

// preDial starts the first handshake of a client that may use HTTP/2 without a
// request; other transports cannot, and get nil.
func preDial(ctx context.Context, conn XmuxConn) *done.Instance {
	if c, ok := conn.(*DefaultDialerClient); ok && c.preconnect != nil {
		return c.preconnect.start(probe.RequestContext(ctx))
	}
	return nil
}

// HTTP/2 makes every request on a client wait for that client's single in-flight
// connection attempt, so one handshake that never gets an answer stalls all of them
// until the request that started it gives up. Race a second attempt once it is late.
const hedgeDelay = time.Second

func hedgedDial(ctx context.Context, dial func(context.Context) (net.Conn, error)) (net.Conn, error) {
	if session.IsProbe(ctx) || session.ProbeDialObserverFromContext(ctx) != nil {
		return dial(ctx)
	}
	ctx, cancel := context.WithCancel(ctx)
	type attempt struct {
		conn net.Conn
		err  error
	}
	results := make(chan attempt, 2)
	start := func() {
		go func() {
			conn, err := dial(ctx)
			results <- attempt{conn, err}
		}()
	}
	start()
	hedge := time.NewTimer(hedgeDelay)
	defer hedge.Stop()
	pending := 1
	for {
		select {
		case <-hedge.C:
			pending++
			start()
		case r := <-results:
			pending--
			if r.err != nil && pending > 0 {
				continue
			}
			cancel()
			if pending > 0 {
				go func() {
					if loser := <-results; loser.conn != nil {
						loser.conn.Close()
					}
				}()
			}
			return r.conn, r.err
		}
	}
}

func init() {
	// One listener for the process: it walks the open dialers of whichever core is running.
	internet.OnSocketPathChange(socketPathChanged)
}

func (d *dialer) Dial(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	streamSettings := d.settings
	tlsConfig := tls.ConfigFromStreamSettings(streamSettings)
	realityConfig := reality.ConfigFromStreamSettings(streamSettings)

	httpVersion := decideHTTPVersion(tlsConfig, realityConfig)
	if httpVersion == "3" {
		dest.Network = net.Network_UDP
	}

	transportConfiguration := streamSettings.ProtocolSettings.(*Config)
	var requestURL url.URL

	if tlsConfig != nil || realityConfig != nil {
		requestURL.Scheme = "https"
	} else {
		requestURL.Scheme = "http"
	}
	requestURL.Host = transportConfiguration.Host
	if requestURL.Host == "" && tlsConfig != nil {
		requestURL.Host = tlsConfig.ServerName
	}
	if requestURL.Host == "" && realityConfig != nil {
		requestURL.Host = realityConfig.ServerName
	}
	if requestURL.Host == "" {
		requestURL.Host = dest.Address.String()
	}
	if browser_dialer.HasBrowserDialer() && realityConfig == nil {
		// For Browser Dialer's optimized IP and non-standard port
		if !(requestURL.Scheme == "http" && dest.Port == 80) && !(requestURL.Scheme == "https" && dest.Port == 443) {
			requestURL.Host += ":" + dest.Port.String()
		}
	}

	requestURL.Path = transportConfiguration.GetNormalizedPath()
	requestURL.RawQuery = transportConfiguration.GetNormalizedQuery()

	httpClient, xmuxClient, err := d.getHTTPClient(ctx, dest, streamSettings)
	if err != nil {
		return nil, err
	}
	if flightrecorder.Enabled() {
		if c, ok := httpClient.(*DefaultDialerClient); ok {
			ctx = flightrecorder.WithConnection(ctx, c.diagnosticID)
		}
	}

	mode := transportConfiguration.Mode
	if mode == "" || mode == "auto" {
		mode = "packet-up"
		if realityConfig != nil {
			mode = "stream-one"
			if transportConfiguration.DownloadSettings != nil {
				mode = "stream-up"
			}
		}
	}

	sessionId := ""
	if flightrecorder.Enabled() {
		id := uint64(0)
		if c, ok := httpClient.(*DefaultDialerClient); ok {
			id = c.diagnosticID
		}
		flightrecorder.Record(flightrecorder.Event{Name: "xhttp_dial", Connection: id, Session: uint32(xctx.IDFromContext(ctx)), Values: map[string]int64{"mode": map[string]int64{"packet-up": 1, "stream-up": 2, "stream-one": 3}[mode]}})
	}
	if mode != "stream-one" {
		sessionId = transportConfiguration.GenerateSessionID()
	}

	errors.LogInfo(ctx, fmt.Sprintf("XHTTP is dialing to %s, mode %s, HTTP version %s, host %s", dest, mode, httpVersion, requestURL.Host))

	requestURL2 := requestURL
	httpClient2 := httpClient
	xmuxClient2 := xmuxClient
	if transportConfiguration.DownloadSettings != nil {
		d.mu.Lock()
		if streamSettings.DownloadSettings == nil {
			streamSettings.DownloadSettings = common.Must2(internet.ToMemoryStreamConfig(transportConfiguration.DownloadSettings))
			streamSettings.DownloadSettings.FinalMask.OwnerCtx = d.ctx
			if streamSettings.SocketSettings != nil && streamSettings.SocketSettings.Penetrate {
				streamSettings.DownloadSettings.SocketSettings = streamSettings.SocketSettings
			}
		}
		d.mu.Unlock()
		memory2 := streamSettings.DownloadSettings
		dest2 := *memory2.Destination // just panic
		tlsConfig2 := tls.ConfigFromStreamSettings(memory2)
		realityConfig2 := reality.ConfigFromStreamSettings(memory2)
		httpVersion2 := decideHTTPVersion(tlsConfig2, realityConfig2)
		if httpVersion2 == "3" {
			dest2.Network = net.Network_UDP
		}
		if tlsConfig2 != nil || realityConfig2 != nil {
			requestURL2.Scheme = "https"
		} else {
			requestURL2.Scheme = "http"
		}
		config2 := memory2.ProtocolSettings.(*Config)
		requestURL2.Host = config2.Host
		if requestURL2.Host == "" && tlsConfig2 != nil {
			requestURL2.Host = tlsConfig2.ServerName
		}
		if requestURL2.Host == "" && realityConfig2 != nil {
			requestURL2.Host = realityConfig2.ServerName
		}
		if requestURL2.Host == "" {
			requestURL2.Host = dest2.Address.String()
		}
		if browser_dialer.HasBrowserDialer() && realityConfig2 == nil {
			// For Browser Dialer's optimized IP and non-standard port
			if !(requestURL2.Scheme == "http" && dest2.Port == 80) && !(requestURL2.Scheme == "https" && dest2.Port == 443) {
				requestURL2.Host += ":" + dest2.Port.String()
			}
		}
		requestURL2.Path = config2.GetNormalizedPath()
		requestURL2.RawQuery = config2.GetNormalizedQuery()
		httpClient2, xmuxClient2, err = d.getHTTPClient(ctx, dest2, memory2)
		if err != nil {
			xmuxClient.release()
			return nil, err
		}
		errors.LogInfo(ctx, fmt.Sprintf("XHTTP is downloading from %s, mode %s, HTTP version %s, host %s", dest2, "stream-down", httpVersion2, requestURL2.Host))
	}

	if xmuxClient != nil {
		xmuxClient.AddRunning()
	}
	if xmuxClient2 != nil && xmuxClient2 != xmuxClient {
		xmuxClient2.AddRunning()
	}
	xmuxClient.release()
	if transportConfiguration.DownloadSettings != nil {
		xmuxClient2.release()
	}
	var closed atomic.Int32

	reader, writer := io.Pipe()
	var uploadResponse io.ReadCloser
	var conn splitConn
	conn = splitConn{
		writer: writer,
		onClose: func() {
			if closed.Add(1) > 1 {
				return
			}
			// Responses first: a stream-one request whose body closed first would fail
			// like a broken connection instead of one its caller ended.
			common.Close(conn.reader)
			reader.Close()
			common.Close(uploadResponse)
			if xmuxClient != nil {
				xmuxClient.DoneRunning()
			}
			if xmuxClient2 != nil && xmuxClient2 != xmuxClient {
				xmuxClient2.DoneRunning()
			}
		},
	}
	dialSucceeded := false
	defer func() {
		if !dialSucceeded {
			conn.onClose()
			common.Close(conn.reader)
			conn.writer.Close()
		}
	}()

	if mode == "stream-one" {
		requestURL.Path = transportConfiguration.GetNormalizedPath()
		if xmuxClient != nil {
			xmuxClient.LeftRequests.Add(-1)
		}
		conn.download = xmuxClient
		conn.reader, conn.remoteAddr, conn.localAddr, err = httpClient.OpenStream(ctx, requestURL.String(), sessionId, reader, false)
		if err != nil {
			return nil, err
		}
		dialSucceeded = true
		return diagnosticConnection(ctx, &conn), nil
	} else { // stream-down
		if xmuxClient2 != nil {
			xmuxClient2.LeftRequests.Add(-1)
		}
		conn.download = xmuxClient2
		conn.reader, conn.remoteAddr, conn.localAddr, err = httpClient2.OpenStream(ctx, requestURL2.String(), sessionId, nil, false)
		if err != nil {
			return nil, err
		}
	}
	if mode == "stream-up" {
		if xmuxClient != nil {
			xmuxClient.LeftRequests.Add(-1)
		}
		uploadResponse, _, _, err = httpClient.OpenStream(ctx, requestURL.String(), sessionId, reader, true)
		if err != nil {
			return nil, err
		}
		dialSucceeded = true
		return diagnosticConnection(ctx, &conn), nil
	}

	scMaxEachPostBytes := transportConfiguration.GetNormalizedScMaxEachPostBytes()
	scMinPostsIntervalMs := transportConfiguration.GetNormalizedScMinPostsIntervalMs()

	if scMaxEachPostBytes.From <= 0 {
		// Elarni: a panic here ended the whole process; the config builder refuses such a range already
		return nil, errors.New("`scMaxEachPostBytes` should be bigger than 0")
	}

	maxUploadSize := scMaxEachPostBytes.rand()
	// WithSizeLimit(0) will still allow single bytes to pass, and a lot of
	// code relies on this behavior. Subtract 1 so that together with
	// uploadWriter wrapper, exact size limits can be enforced
	// uploadPipeReader, uploadPipeWriter := pipe.New(pipe.WithSizeLimit(maxUploadSize - 1))
	uploadPipeReader, uploadPipeWriter := pipe.New(pipe.WithSizeLimit(max(0, maxUploadSize-buf.Size)))

	conn.writer = uploadWriter{
		uploadPipeWriter,
		maxUploadSize,
	}

	go func() {
		var seq int64
		var lastWrite time.Time

		dynamicHTTPClient := httpClient
		dynamicXmuxClient := xmuxClient
		var nextHTTPClient DialerClient
		var nextXmuxClient *XmuxClient
		var nextReady *done.Instance
		// The connection posts go to stays open until the session moves on.
		dynamicXmuxClient.hold()
		defer func() {
			dynamicXmuxClient.release()
			if nextReady != nil {
				nextXmuxClient.release()
			}
		}()
		for {
			// by offloading the uploads into a buffered pipe, multiple conn.Write
			// calls get automatically batched together into larger POST requests.
			// without batching, bandwidth is extremely limited.
			remainder, err := uploadPipeReader.ReadMultiBuffer()
			if err != nil {
				break
			}

			doSplit := atomic.Bool{}
			for doSplit.Store(true); doSplit.Load(); {
				var chunk buf.MultiBuffer
				remainder, chunk = buf.SplitSize(remainder, maxUploadSize)
				if chunk.IsEmpty() {
					break
				}

				wroteRequest := done.New()

				ctx := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
					WroteRequest: func(httptrace.WroteRequestInfo) {
						wroteRequest.Close()
					},
				})

				seqStr := strconv.FormatInt(seq, 10)
				seq += 1

				if scMinPostsIntervalMs.From > 0 {
					time.Sleep(time.Duration(scMinPostsIntervalMs.rand())*time.Millisecond - time.Since(lastWrite))
				}

				lastWrite = time.Now()

				if dynamicXmuxClient != nil {
					left := dynamicXmuxClient.LeftRequests.Add(-1)
					if nextReady == nil && (left <= 0 ||
						(dynamicXmuxClient.UnreusableAt != time.Time{} && lastWrite.After(dynamicXmuxClient.UnreusableAt))) {
						var err error
						nextHTTPClient, nextXmuxClient, err = d.getHTTPClient(ctx, dest, streamSettings)
						if err != nil {
							buf.ReleaseMulti(chunk)
							buf.ReleaseMulti(remainder)
							errors.LogInfoInner(ctx, err, "failed to get upload client")
							uploadPipeReader.Interrupt()
							common.Close(conn.reader) // as after a lost post below
							return
						}
						nextReady = connectAhead(ctx, nextHTTPClient)
					}
					// Make before break: the server cannot deliver later posts before
					// this one, so keep posting here until the next connection's
					// handshake is done, within a bounded overshoot.
					if nextReady != nil && (nextReady.Done() || left <= -xmuxOvershoot) {
						dynamicXmuxClient.release()
						dynamicHTTPClient, dynamicXmuxClient, nextReady = nextHTTPClient, nextXmuxClient, nil
					}
				}

				dynamicXmuxClient.hold()
				go func(hClient DialerClient, xClient *XmuxClient) {
					defer xClient.release()
					err := hClient.PostPacket(
						ctx,
						requestURL.String(),
						sessionId,
						seqStr,
						chunk,
					)
					wroteRequest.Close()
					if err != nil {
						errors.LogInfoInner(ctx, err, "failed to send upload")
						uploadPipeReader.Interrupt()
						// The lost post leaves the server waiting for it, so a reader would wait for the idle timeout.
						common.Close(conn.reader)
						doSplit.Store(false)
					}
				}(dynamicHTTPClient, dynamicXmuxClient)

				if _, ok := dynamicHTTPClient.(*DefaultDialerClient); ok {
					<-wroteRequest.Wait()
				}
			}
		}
	}()

	dialSucceeded = true
	return diagnosticConnection(ctx, &conn), nil
}

func diagnosticConnection(ctx context.Context, conn net.Conn) stat.Connection {
	if flightrecorder.Enabled() {
		return flightrecorder.TrackConn(conn, flightrecorder.Connection(ctx), uint32(xctx.IDFromContext(ctx)), "xhttp_stream")
	}
	return conn
}

// A wrapper around pipe that ensures the size limit is exactly honored.
//
// The MultiBuffer pipe accepts any single WriteMultiBuffer call even if that
// single MultiBuffer exceeds the size limit, and then starts blocking on the
// next WriteMultiBuffer call. This means that ReadMultiBuffer can return more
// bytes than the size limit. We work around this by splitting a potentially
// too large write up into multiple.
type uploadWriter struct {
	*pipe.Writer
	maxLen int32
}

func (w uploadWriter) Write(b []byte) (int, error) {
	/*
		capacity := int(w.maxLen - w.Len())
		if capacity > 0 && capacity < len(b) {
			b = b[:capacity]
		}
	*/

	buffer := buf.MultiBufferContainer{}
	common.Must2(buffer.Write(b))

	var writed int
	for _, buff := range buffer.MultiBuffer {
		length := int(buff.Len()) // The pipe owns the buffer after WriteMultiBuffer.
		err := w.WriteMultiBuffer(buf.MultiBuffer{buff})
		if err != nil {
			return writed, err
		}
		writed += length
	}
	return writed, nil
}
