package splithttp

import (
	"context"
	"crypto/rand"
	gotls "crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"reflect"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"weak"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xctx "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/flightrecorder"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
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
	"github.com/xtls/xray-core/transport/pipe"
	"golang.org/x/net/http2"
)

type dialerConf struct {
	net.Destination
	*internet.MemoryStreamConfig
}

// xmuxDialer is the XMUX manager of one dialerConf; release closes every
// HTTP/1.1 and HTTP/2 connection its clients dialed.
type xmuxDialer struct {
	*XmuxManager
	release context.CancelFunc
}

var (
	globalDialerMap    map[dialerConf]xmuxDialer
	globalDialerAccess sync.Mutex
)

func getHTTPClient(ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig) (DialerClient, *XmuxClient) {
	realityConfig := reality.ConfigFromStreamSettings(streamSettings)

	if browser_dialer.HasBrowserDialer() && realityConfig == nil {
		return &BrowserDialerClient{transportConfig: streamSettings.ProtocolSettings.(*Config)}, nil
	}

	globalDialerAccess.Lock()

	if globalDialerMap == nil {
		globalDialerMap = make(map[dialerConf]xmuxDialer)
	}

	key := dialerConf{dest, streamSettings}

	dialer, found := globalDialerMap[key]

	if !found {
		transportConfig := streamSettings.ProtocolSettings.(*Config)
		xmuxConfig := transportConfig.Xmux
		if xmuxConfig == nil {
			xmuxConfig = &XmuxConfig{}
		}

		releaseCtx, release := context.WithCancel(context.Background())
		manager := NewXmuxManager(xmuxConfig, func() XmuxConn {
			return createHTTPClient(releaseCtx, dest, streamSettings)
		})
		manager.preDial = preDial
		if decideHTTPVersion(tls.ConfigFromStreamSettings(streamSettings), realityConfig) == "3" {
			manager.sessionLimit = h3SessionLimit
		}
		dialer = xmuxDialer{manager, release}
		globalDialerMap[key] = dialer
	}

	xmuxClient, removed := dialer.holdXmuxClient(ctx)
	globalDialerAccess.Unlock()
	closeUnused(removed)
	return xmuxClient.XmuxConn.(DialerClient), xmuxClient
}

// closeUnused closes the connections of clients XMUX took out of use that carry nothing. Elarni: never
// with globalDialerAccess held: closing an HTTP/3 transport waits for its dial in flight, which must not
// be held up by anything that waits for globalDialerAccess (a path change's pass over the dialers).
func closeUnused(clients []*XmuxClient) {
	for _, xmuxClient := range clients {
		xmuxClient.maybeClose()
	}
}

// releaseDialers closes every connection dialed for streamSettings, including
// ones with streams in use, and forgets its XMUX managers.
// shortcut: a dial that races the release re-creates its dialer, which then
// lives until the idle timeout as before; remember released configs if that
// shows up on devices.
func releaseDialers(streamSettings *internet.MemoryStreamConfig) {
	type released struct {
		release context.CancelFunc
		clients []*XmuxClient
	}
	var all []released
	globalDialerAccess.Lock()
	for key, dialer := range globalDialerMap {
		if key.MemoryStreamConfig != streamSettings && key.MemoryStreamConfig != streamSettings.DownloadSettings {
			continue
		}
		delete(globalDialerMap, key)
		clients := append(dialer.xmuxClients, dialer.takeRetired()...)
		all = append(all, released{dialer.release, clients})
		dialer.xmuxClients = nil
	}
	globalDialerAccess.Unlock()
	// Elarni: closed once out of the map, without globalDialerAccess (see closeUnused).
	for _, dialer := range all {
		dialer.release()
		for _, xmuxClient := range dialer.clients {
			xmuxClient.closeNow() // HTTP/3 transports (active and retired/rotated)
		}
	}
}

// A request that waits for a free HTTP/3 stream runs into its 16 s response bound, which
// retires the whole connection. quic-go servers, Xray's included, allow 100 streams per
// connection unless configured; a stream-up session takes two, and posts need free ones.
const h3SessionLimit = 50

// After the device's network changes, a connection that does not answer within
// pathCheckBound is closed; changes within pathChangeWindow of a handled one are handled
// once at its end, so a burst of them does not redial every time. Elarni: atomics, which a
// registering connection reads without pathChange: a path change holds that while it waits
// for globalDialerAccess, which a teardown holds while it waits for the registering dial.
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
	var retired []*XmuxClient
	globalDialerAccess.Lock()
	for _, dialer := range globalDialerMap {
		retired = append(retired, dialer.retire()...)
	}
	globalDialerAccess.Unlock()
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
	if len(tlsConfig.NextProtocol) != 1 {
		return "2"
	}
	if tlsConfig.NextProtocol[0] == "http/1.1" {
		return "1.1"
	}
	if tlsConfig.NextProtocol[0] == "h3" {
		return "3"
	}
	return "2"
}

func createHTTPClient(releaseCtx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig) DialerClient {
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
		version := map[string]int64{"1.1": 1, "2": 2, "3": 3}[httpVersion]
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

	dialContext := func(ctxInner context.Context) (net.Conn, error) {
		// Elarni: pooled XHTTP sockets outlive the session that opened them; do not pin that
		// session's path-loss callback (and its conn) to the shared socket for the pool's life.
		ctxInner = internet.ContextWithPathLoss(ctxInner, nil)
		ctxInner, cancel := context.WithTimeout(ctxInner, setupTimeout)
		defer cancel()
		// net/http detaches connection dials from the request's cancellation. A dial for
		// a released dialer or an ended probe must still end, or the probe's cleanup
		// waited for it until the setup timeout.
		defer context.AfterFunc(releaseCtx, cancel)()
		defer probe.AfterEnd(ctxInner, cancel)()
		finished, admitted := probe.Begin(ctxInner)
		if !admitted {
			return nil, context.Canceled
		}
		defer finished()
		probe.Emit(ctxInner, "proxy_socket_start", nil, 0)
		var conn net.Conn
		var err error
		if streamSettings.FinalMask != nil {
			conn, err = streamSettings.FinalMask.DialTCP(ctxInner, dest)
		} else {
			conn, err = internet.DialSystem(ctxInner, dest, streamSettings.SocketSettings)
		}
		probe.Emit(ctxInner, "proxy_socket_done", err, 0)
		if err != nil {
			return nil, err
		}
		released := &releasableConn{Conn: conn}
		// sync.Pool drops idle HTTP/1.1 upload sockets, which their finalizers then
		// close; the release hook must not keep them reachable.
		weakReleased := weak.Make(released)
		released.stopRelease = context.AfterFunc(releaseCtx, func() {
			if released := weakReleased.Value(); released != nil {
				released.Conn.Close()
			}
		})
		runtime.AddCleanup(released, func(stop func() bool) { stop() }, released.stopRelease)
		conn = released
		if flightrecorder.Enabled() {
			conn = flightrecorder.TrackConn(conn, diagnosticID, uint32(xctx.IDFromContext(ctxInner)), "xhttp_socket")
		}
		probe.OwnConnection(ctxInner, conn)
		rawConn := conn
		deadline, _ := ctxInner.Deadline()
		if err := rawConn.SetDeadline(deadline); err != nil {
			rawConn.Close()
			return nil, err
		}
		canceled := make(chan struct{})
		stopCancel := context.AfterFunc(ctxInner, func() { rawConn.Close(); close(canceled) })
		stopCancellation := sync.OnceFunc(func() {
			if !stopCancel() {
				<-canceled
			}
		})
		keep := false
		defer func() {
			stopCancellation()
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
				rawConn.SetDeadline(time.Time{})
				return nil, err
			}
			conn = secured
		} else if gotlsConfig != nil {
			probe.Emit(ctxInner, "tls_start", nil, 0)
			if fingerprint := tls.GetFingerprint(tlsConfig.Fingerprint); fingerprint != nil {
				conn = tls.UClient(conn, gotlsConfig, fingerprint)
				if err := conn.(*tls.UConn).HandshakeContext(ctxInner); err != nil {
					probe.Emit(ctxInner, "tls_done", err, 0)
					return nil, err
				}
			} else {
				conn = tls.Client(conn, gotlsConfig)
				if err := conn.(*tls.Conn).HandshakeContext(ctxInner); err != nil {
					probe.Emit(ctxInner, "tls_done", err, 0)
					return nil, err
				}
			}
			probe.Emit(ctxInner, "tls_done", nil, 0)
		}
		stopCancellation()
		if err := ctxInner.Err(); err != nil {
			return nil, err
		}
		if err := rawConn.SetDeadline(time.Time{}); err != nil {
			return nil, err
		}
		keep = true
		return conn, nil
	}

	var keepAlivePeriod time.Duration
	if streamSettings.ProtocolSettings.(*Config).Xmux != nil {
		keepAlivePeriod = time.Duration(streamSettings.ProtocolSettings.(*Config).Xmux.HKeepAlivePeriod) * time.Second
	}

	var transport http.RoundTripper
	var pre *preconnect
	open := new(atomic.Int32) // connections up

	if httpVersion == "3" {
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
			var pktConn net.PacketConn
			var udpAddr net.Addr
			route := func() internet.RouteState { return internet.RouteUnknown } // a final mask may go elsewhere
			// Elarni: QUIC carries on from another interface: after a network change the socket may move there.
			socketCtx := internet.ContextWithMovableSocket(ctx)
			if streamSettings.FinalMask != nil {
				conn, err := streamSettings.FinalMask.DialUDP(socketCtx, dest)
				if err != nil {
					return nil, errors.New("failed to dial to dest").Base(err)
				}
				pktConn = conn.(*net.PacketConnWrapper).PacketConn
				udpAddr = conn.RemoteAddr()
			} else {
				conn, err := internet.DialSystem(socketCtx, dest, streamSettings.SocketSettings)
				if err != nil {
					return nil, errors.New("failed to dial to dest").Base(err)
				}
				switch c := conn.(type) {
				case *net.PacketConnWrapper:
					pktConn = c.PacketConn
					udpAddr = c.RemoteAddr()
					route = internet.PacketRouteState(ctx, dest, streamSettings.SocketSettings, udpAddr)
				case *cnc.Connection:
					pktConn = &internet.FakePacketConn{Conn: c}
					udpAddr = &net.UDPAddr{IP: []byte{0, 0, 0, 0}}
				default:
					panic(reflect.TypeOf(c))
				}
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
				candidates, err := internet.UDPCandidates(ctx, dest, streamSettings.SocketSettings, streamSettings.FinalMask)
				if err != nil {
					return nil, errors.New("failed to dial to dest").Base(err)
				}
				// A 0-RTT dial returns before the server answered: its address is remembered once the
				// handshake completes.
				return internet.DialUDPCandidates(ctx, dest, candidates, budget, func(ctx context.Context, dest net.Destination) (*quic.Conn, error) {
					return dialAddress(ctx, dest, tlsCfg, cfg)
				}, func(conn *quic.Conn) {
					conn.CloseWithError(0, "")
				}, func(conn *quic.Conn) (<-chan struct{}, <-chan struct{}) {
					return conn.HandshakeComplete(), conn.Context().Done()
				})
			},
		}
	} else if httpVersion == "2" {
		if keepAlivePeriod == 0 {
			keepAlivePeriod = net.ChromeH2KeepAlivePeriod
		}
		if keepAlivePeriod < 0 {
			keepAlivePeriod = 0
		}
		pre = &preconnect{dial: func(ctxInner context.Context) (net.Conn, error) {
			return hedgedDial(ctxInner, dialContext)
		}}
		transport = h2Transport(pre.transportDial, keepAlivePeriod, open)
	} else {
		httpDialContext := func(ctxInner context.Context, network string, addr string) (net.Conn, error) {
			return dialContext(ctxInner)
		}

		transport = &http.Transport{
			DialTLSContext:  httpDialContext,
			DialContext:     httpDialContext,
			IdleConnTimeout: net.ConnIdleTimeout,
			// chunked transfer download with KeepAlives is buggy with
			// http.Client and our custom dial context.
			DisableKeepAlives: true,
		}
	}

	client := &DefaultDialerClient{
		diagnosticID:    diagnosticID,
		transportConfig: transportConfig,
		client: &http.Client{
			Transport: transport,
			// A redirect leads away from the XHTTP server; its status fails the request.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		httpVersion:    httpVersion,
		dialUploadConn: dialContext,
		preconnect:     pre,
		open:           open,
	}

	return client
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

// preconnect dials an HTTP/2 client's first connection ahead of its first
// request, so a session can move its uploads to the client once the handshake
// is done. The transport's first dial takes that connection over.
// h2Transport is XHTTP's HTTP/2 client over dial's (already secured) connections, which
// it counts in open when that is set.
func h2Transport(dial func(context.Context) (net.Conn, error), keepAlivePeriod time.Duration, open *atomic.Int32) *http2.Transport {
	transport, err := http2.ConfigureTransports(&http.Transport{HTTP2: &http.HTTP2Config{MaxReceiveBufferPerStream: h2StreamWindow(runtime.GOOS)}})
	common.Must(err)
	transport.DialTLSContext = func(ctxInner context.Context, network string, addr string, cfg *gotls.Config) (net.Conn, error) {
		generation := internet.PathGeneration()
		conn, err := dial(ctxInner)
		if err != nil {
			return nil, err
		}
		if early, ok := conn.(*earlyConn); ok {
			conn, generation = early.Conn, early.generation
		}
		clamped := &maxFrameClamp{Conn: conn, open: open, gone: make(chan struct{}), route: internet.StreamRouteState(conn)}
		if open != nil {
			open.Add(1)
		}
		livePaths.register(clamped, clamped.carrier(), generation)
		return clamped, nil
	}
	transport.IdleConnTimeout = net.ConnIdleTimeout
	transport.ReadIdleTimeout = keepAlivePeriod
	return transport
}

// A download that the app stopped reading keeps its stream's window full, so phones get less than Go's 4 MiB default.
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
	return 4 << 20
}

// maxFrameClamp shows the HTTP/2 client every SETTINGS_MAX_FRAME_SIZE as the spec minimum,
// 16 KiB. Go sizes each upload stream's buffer by it, up to 512 KiB, and Go servers advertise
// 1 MB, so iOS extensions crossed their 50 MB limit (Xray-core #6663). The minimum is always
// valid and frames only get smaller; nothing else in the server's stream changes.
// It also sends the PING that checks the connection after a network change.
type maxFrameClamp struct {
	net.Conn
	open     *atomic.Int32
	closed   atomic.Bool
	received atomic.Int64
	header   [9]byte
	seen     int    // header bytes read so far
	left     int    // payload bytes left in the current frame
	settings bool   // the current frame is a SETTINGS frame (not an ack)
	offset   int    // position in the current 6-byte setting
	id       uint16 // the current setting's identifier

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

func (c *maxFrameClamp) routeState() internet.RouteState {
	if c.route == nil {
		return internet.RouteUnknown
	}
	return c.route()
}

func (c *maxFrameClamp) Close() error {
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
func (c *maxFrameClamp) carrier() internet.CarrierProbe {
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
func (c *maxFrameClamp) requestPing() (written <-chan struct{}, err error) {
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
func (c *maxFrameClamp) ping() bool {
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

func (c *maxFrameClamp) betweenFrames() bool {
	return c.wframes && !c.wblock && c.wseen == 0
}

// sendPing needs wmu.
func (c *maxFrameClamp) sendPing() error {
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

func (c *maxFrameClamp) Write(p []byte) (int, error) {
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
		if c.wseen < len(c.header) {
			if c.wseen < len(c.wheader) {
				c.wheader[c.wseen] = p[i]
			}
			c.wseen++
			i++
			if c.wseen == len(c.header) {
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
		if c.wseen == len(c.header) && c.wleft == 0 {
			c.wseen = 0
		}
	}
	if err == nil && c.pingDue && c.betweenFrames() {
		err = c.sendPing()
	}
	return n, err
}

func (c *maxFrameClamp) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.received.Add(int64(n))
	}
	for i := 0; i < n; {
		if c.seen < len(c.header) {
			c.header[c.seen] = p[i]
			c.seen++
			i++
			if c.seen == len(c.header) {
				c.left = int(c.header[0])<<16 | int(c.header[1])<<8 | int(c.header[2])
				c.settings = c.header[3] == 0x4 && c.header[4]&0x1 == 0
				c.offset = 0
			}
		} else if !c.settings {
			step := min(c.left, n-i)
			i += step
			c.left -= step
		} else {
			switch c.offset {
			case 0:
				c.id = uint16(p[i]) << 8
			case 1:
				c.id |= uint16(p[i])
			default:
				if c.id == 0x5 { // SETTINGS_MAX_FRAME_SIZE
					p[i] = byte(uint32(16384) >> (8 * (5 - c.offset)))
				}
			}
			c.offset = (c.offset + 1) % 6
			i++
			c.left--
		}
		if c.seen == len(c.header) && c.left == 0 {
			c.seen = 0
		}
	}
	return n, err
}

// earlyConn is a connection preconnect dialed ahead, with the path generation from before its dial.
type earlyConn struct {
	net.Conn
	generation uint64
}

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

// preDial starts an HTTP/2 client's first handshake without a request; other
// transports cannot, and get nil.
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
	common.Must(internet.RegisterTransportDialer(protocolName, Dial))
	common.Must(internet.RegisterTransportReleaser(protocolName, releaseDialers))
	// One listener for the process: it walks the dialers of whichever core is running.
	internet.OnSocketPathChange(socketPathChanged)
}

func Dial(ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig) (stat.Connection, error) {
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

	httpClient, xmuxClient := getHTTPClient(ctx, dest, streamSettings)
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
		globalDialerAccess.Lock()
		if streamSettings.DownloadSettings == nil {
			streamSettings.DownloadSettings = common.Must2(internet.ToMemoryStreamConfig(transportConfiguration.DownloadSettings))
			if streamSettings.SocketSettings != nil && streamSettings.SocketSettings.Penetrate {
				streamSettings.DownloadSettings.SocketSettings = streamSettings.SocketSettings
			}
		}
		globalDialerAccess.Unlock()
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
		httpClient2, xmuxClient2 = getHTTPClient(ctx, dest2, memory2)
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

	var err error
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
						nextHTTPClient, nextXmuxClient = getHTTPClient(ctx, dest, streamSettings)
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
