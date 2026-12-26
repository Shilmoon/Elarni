package outbound

import (
	"bytes"
	"context"
	gotls "crypto/tls"
	"encoding/base64"
	"io"
	"strings"
	"sync"
	"time"

	proxymanConfig "github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xctx "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/retry"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/xudp"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vless/encoding"
	"github.com/xtls/xray-core/proxy/vless/encryption"
	"github.com/xtls/xray-core/proxy/vless/multiplex"
	"github.com/xtls/xray-core/proxy/vless/reverse"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

func init() {
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return New(ctx, config.(*Config))
	}))
}

// maxVLESSPreConns caps the connections made in advance (Elarni).
const maxVLESSPreConns uint32 = 16

var (
	preConnRetryMin    = 200 * time.Millisecond
	preConnRetryMax    = 10 * time.Second
	preConnSuccessWait = 200 * time.Millisecond
)

// logicalError hides the text of an error on a stream whose server is logical (such as a lazy TLS
// handshake failure naming the requested and certificate hosts), while Unwrap keeps the cause for
// errors.Is, errors.As and errors.Cause (Elarni).
type logicalError struct {
	msg string
	err error
}

func (e logicalError) Error() string { return e.msg }
func (e logicalError) Unwrap() error { return e.err }

func wrapError(logical bool, msg string, err error) error {
	if logical {
		return logicalError{msg: "proxy/vless/outbound: " + msg, err: err}
	}
	return errors.New(msg).Base(err)
}

func isLogicalDialer(dialer internet.Dialer) bool {
	d, ok := dialer.(interface{ UDPMasks() []finalmask.UDPMask })
	return ok && finalmask.LogicalDestination(d.UDPMasks())
}

// logicalReader and logicalWriter are the ends of a carrier whose server is logical: what its sessions log of a
// failure does not name the server either.
type logicalReader struct{ buf.Reader }

func (r logicalReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := r.Reader.ReadMultiBuffer()
	if err != nil && err != io.EOF {
		err = wrapError(true, "failed to read from the server", err)
	}
	return mb, err
}

type logicalWriter struct{ buf.Writer }

func (w logicalWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if err := w.Writer.WriteMultiBuffer(mb); err != nil {
		return wrapError(true, "failed to write to the server", err)
	}
	return nil
}

func (w logicalWriter) Interrupt()   { common.Interrupt(w.Writer) }
func (w logicalWriter) Close() error { return common.Close(w.Writer) }

// Handler is an outbound connection handler for VLess protocol.
type Handler struct {
	server        *protocol.ServerSpec
	policyManager policy.Manager
	encryption    *encryption.ClientInstance
	closeReverse  func()
	ctx           context.Context // Elarni: has the core, and ends with Close
	stop          context.CancelFunc
	multiplex     *multiplex.Client

	testpre  uint32
	preMu    sync.Mutex
	preConns chan *ConnExpire
	preWG    sync.WaitGroup
}

type ConnExpire struct {
	Conn   stat.Connection
	Expire time.Time
}

// New creates a new VLess outbound handler.
func New(ctx context.Context, config *Config) (*Handler, error) {
	if config.Vnext == nil {
		return nil, errors.New(`no vnext found`)
	}
	server, err := protocol.NewServerSpecFromPB(config.Vnext)
	if err != nil {
		return nil, errors.New("failed to get server spec").Base(err)
	}

	muxConfig, err := multiplex.NormalizeConfig(config.Multiplex)
	if err != nil {
		return nil, err
	}
	a := server.User.Account.(*vless.MemoryAccount)
	dialer, _ := session.FullHandlerFromContext(ctx).(internet.Dialer)
	if dialer == nil && (a.Reverse != nil || muxConfig != nil) {
		return nil, errors.New("VLESS Reverse or multiplex requires an outbound dialer")
	}

	v := core.MustFromContext(ctx)
	handler := &Handler{
		server:        server,
		policyManager: v.GetFeature(policy.ManagerType()).(policy.Manager),
	}

	handler.ctx, handler.stop = context.WithCancel(core.ToBackgroundDetachedContext(ctx))

	if a.Encryption != "" && a.Encryption != "none" {
		s := strings.Split(a.Encryption, ".")
		var nfsPKeysBytes [][]byte
		for _, r := range s {
			b, _ := base64.RawURLEncoding.DecodeString(r)
			nfsPKeysBytes = append(nfsPKeysBytes, b)
		}
		handler.encryption = &encryption.ClientInstance{}
		if err := handler.encryption.Init(nfsPKeysBytes, a.XorMode, a.Seconds, a.Padding); err != nil {
			return nil, errors.New("failed to use encryption").Base(err)
		}
	}

	if a.Reverse == nil {
		handler.testpre = min(a.Testpre, maxVLESSPreConns)
	} else {
		rvsCtx := session.ContextWithInbound(ctx, &session.Inbound{
			Tag:           a.Reverse.Tag,
			Name:          "vless-reverse",
			User:          handler.server.User, // TODO: email
			CanSpliceCopy: 3,
		})
		if sc := a.Reverse.Sniffing; sc != nil && sc.Enabled {
			request, err := proxymanConfig.BuildSniffingRequest(sc)
			if err != nil {
				return nil, errors.New("failed to build reverse sniffing request").Base(err)
			}
			rvsCtx = session.ContextWithContent(rvsCtx, &session.Content{
				SniffingRequest: request,
			})
		}
		handler.closeReverse = reverse.StartIntranet(rvsCtx,
			v.GetFeature(routing.DispatcherType()).(routing.Dispatcher).DispatchLink,
			func(ctx context.Context) (context.Context, *transport.Link, error) {
				return handler.process(ctx, nil, dialer, protocol.RequestCommandRvs, false)
			})
	}

	if muxConfig != nil {
		handler.multiplex = multiplex.NewClient(handler.ctx, muxConfig,
			func(ctx context.Context) (context.Context, *transport.Link, error) {
				return handler.process(ctx, nil, dialer, protocol.RequestCommandMux, false)
			})
	}

	return handler, nil
}

// Close implements common.Closable.Close(). It ends the connections made in advance and the carriers.
func (h *Handler) Close() error {
	h.preMu.Lock()
	h.stop()
	h.preMu.Unlock()
	if h.closeReverse != nil {
		h.closeReverse()
	}
	h.preWG.Wait()
	return nil
}

// ensurePreConns starts the connections made in advance, unless h is closed (Elarni).
func (h *Handler) ensurePreConns(dialer internet.Dialer, dest net.Destination) (chan *ConnExpire, bool) {
	h.preMu.Lock()
	defer h.preMu.Unlock()
	if h.ctx.Err() != nil {
		return nil, false
	}
	if h.preConns == nil {
		h.preConns = make(chan *ConnExpire)
		for range min(h.testpre, maxVLESSPreConns) {
			h.preWG.Add(1)
			go h.preConnWorker(h.ctx, h.preConns, dialer, dest)
		}
	}
	return h.preConns, true
}

func (h *Handler) preConnWorker(workerCtx context.Context, ch chan *ConnExpire, dialer internet.Dialer, dest net.Destination) {
	defer h.preWG.Done()
	wait := func(d time.Duration) bool {
		timer := time.NewTimer(d)
		defer timer.Stop()
		select {
		case <-workerCtx.Done():
			return false
		case <-timer.C:
			return true
		}
	}
	backoff := preConnRetryMin
	for workerCtx.Err() == nil {
		dialCtx := xctx.ContextWithID(workerCtx, session.NewID())
		dialCtx = session.ContextWithOutbounds(dialCtx, []*session.Outbound{{
			Name:   "vless",
			Target: dest,
		}})
		conn, err := dialer.Dial(dialCtx, dest)
		if err != nil {
			if workerCtx.Err() != nil {
				return
			}
			if isLogicalDialer(dialer) {
				errors.LogWarning(dialCtx, "pre-connect failed")
			} else {
				errors.LogWarningInner(dialCtx, err, "pre-connect failed")
			}
			if !wait(backoff) {
				return
			}
			backoff = min(backoff*2, preConnRetryMax)
			continue
		}
		backoff = preConnRetryMin
		select {
		case ch <- &ConnExpire{Conn: conn, Expire: time.Now().Add(time.Minute * 2)}: // TODO: customize & randomize
		case <-workerCtx.Done():
			_ = conn.Close()
			return
		}
		if !wait(preConnSuccessWait) { // TODO: customize & randomize
			return
		}
	}
}

// Process implements proxy.Outbound.Process().
func (h *Handler) Process(ctx context.Context, link *transport.Link, dialer internet.Dialer) error {
	if handled, err := h.multiplex.Dispatch(ctx, link); handled {
		return err
	}
	outbounds := session.OutboundsFromContext(ctx)
	flow := h.server.User.Account.(*vless.MemoryAccount).Flow
	vision := flow == vless.XRV || flow == vless.XRV+"-udp443"
	if vision || !proxy.OnePeerRequest(outbounds[len(outbounds)-1].Target) {
		_, _, err := h.process(ctx, link, dialer, 0, true)
		return err
	}
	return proxy.CarryPeers(ctx, link, func(ctx context.Context, link *transport.Link, everyPeer bool) error {
		_, _, err := h.process(ctx, link, dialer, 0, everyPeer)
		return err
	})
}

// process runs one connection, or with a command returns the link of a carrier. The packets of a UDP one carry their
// addresses with everyPeer (proxy/one_peer.go).
func (h *Handler) process(ctx context.Context, link *transport.Link, dialer internet.Dialer, command protocol.RequestCommand, everyPeer bool) (nativeCtx context.Context, nativeLink *transport.Link, err error) {
	native := command != 0
	if native {
		ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: h.server.Destination}})
	}
	dialCtx := ctx // Elarni: a transport may keep using it. The end of the exchange leaves the rest to the connection's Close
	ctx, cancel := context.WithCancel(ctx)
	var rawConn stat.Connection
	var timer *signal.ActivityTimer
	defer func() {
		if !native || err != nil {
			if timer != nil {
				timer.SetTimeout(0)
			}
			cancel()
			if rawConn != nil {
				rawConn.Close()
			}
		}
	}()

	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return nil, nil, errors.New("target not specified")
	}
	ob.Name = "vless"

	rec := h.server
	var conn stat.Connection

	account := rec.User.Account.(*vless.MemoryAccount)

	// Elarni: at once and before the dial, so that a QUIC attempt of an app costs the server no TLS or REALITY
	// handshake, and the app falls back to TCP.
	if !native && ob.Target.Network == net.Network_UDP && ob.Target.Port == 443 && account.Flow == vless.XRV {
		return nil, nil, errors.New("XTLS rejected UDP/443 traffic")
	}

	perFlowGateway := ob.Gateway != nil
	if pg, ok := dialer.(interface{ HasPerFlowGateway() bool }); ok && pg.HasPerFlowGateway() {
		perFlowGateway = true
	}
	if h.testpre > 0 && !perFlowGateway {
		preConns, ok := h.ensurePreConns(dialer, rec.Destination)
		if !ok {
			return nil, nil, errors.New("closed handler")
		}
		for conn == nil {
			select {
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			case <-h.ctx.Done():
				return nil, nil, errors.New("closed handler")
			case connTime := <-preConns:
				if time.Now().Before(connTime.Expire) {
					conn = connTime.Conn
				} else {
					_ = connTime.Conn.Close()
				}
			}
		}
	}

	logical := isLogicalDialer(dialer)
	if conn == nil {
		if err := retry.ExponentialBackoff(5, 200).OnContext(ctx, func() error {
			var err error
			conn, err = dialer.Dial(dialCtx, rec.Destination)
			return err
		}); err != nil {
			return nil, nil, wrapError(logical, "failed to find an available destination", err)
		}
	}
	rawConn = conn
	if native {
		context.AfterFunc(ctx, func() { rawConn.Close() }) // Elarni: with its wrapper, for the account of the server (health.go)
	}

	iConn := stat.TryUnwrapStatsConn(conn)
	target := ob.Target
	// Elarni: the server of an XDNS stream is logical, a name only its resolvers carry questions to
	if logical && native {
		errors.LogInfo(ctx, "opening a multiplex carrier")
	} else if logical {
		errors.LogInfo(ctx, "tunneling request to ", target)
	} else {
		errors.LogInfo(ctx, "tunneling request to ", target, " via ", rec.Destination.NetAddr())
	}

	if h.encryption != nil {
		var err error
		if conn, err = h.encryption.Handshake(conn); err != nil {
			return nil, nil, wrapError(logical, "ML-KEM-768 handshake failed", err)
		}
	}

	request := &protocol.RequestHeader{
		Version: encoding.Version,
		User:    rec.User,
		Command: command,
	}
	if !native {
		request.Command = protocol.RequestCommandTCP
		if target.Network == net.Network_UDP {
			request.Command = protocol.RequestCommandUDP
		}
		request.Address, request.Port = target.Address, target.Port
	}

	requestAddons := &encoding.Addons{
		Flow: account.Flow,
	}

	var input *bytes.Reader
	var rawInput **bytes.Buffer
	switch requestAddons.Flow {
	case vless.XRV + "-udp443":
		requestAddons.Flow = requestAddons.Flow[:16]
		fallthrough
	case vless.XRV:
		ob.CanSpliceCopy = 2
		switch request.Command {
		case protocol.RequestCommandUDP:
		case protocol.RequestCommandTCP, protocol.RequestCommandMux, protocol.RequestCommandRvs:
			var target net.Conn
			if commonConn, ok := conn.(*encryption.CommonConn); ok {
				if _, ok := commonConn.Conn.(*encryption.XorConn); ok || !proxy.IsRAWTransportWithoutSecurity(iConn) {
					ob.CanSpliceCopy = 3 // full-random xorConn / non-RAW transport / another securityConn should not be penetrated
				}
				target = commonConn
			} else if tlsConn, ok := iConn.(*tls.Conn); ok {
				target = tlsConn.Conn
			} else if utlsConn, ok := iConn.(*tls.UConn); ok {
				target = utlsConn.Conn
			} else if realityConn, ok := iConn.(*reality.UConn); ok {
				target = realityConn.Conn
			} else {
				return nil, nil, errors.New("XTLS only supports TLS and REALITY directly for now.")
			}
			input, rawInput = vless.AccessTLSBuffers(target)
			if input == nil || rawInput == nil {
				return nil, nil, errors.New("failed to access XTLS connection buffers")
			}
		default:
			panic("unknown VLESS request command")
		}
	default:
		ob.CanSpliceCopy = 3
	}

	var newCtx context.Context
	var newCancel context.CancelFunc
	if !native && session.TimeoutOnlyFromContext(ctx) {
		newCtx, newCancel = context.WithCancel(context.Background())
	}

	sessionPolicy := h.policyManager.ForLevel(request.User.Level)
	timer = signal.CancelAfterInactivity(ctx, func() {
		cancel()
		if newCancel != nil {
			newCancel()
		}
	}, sessionPolicy.Timeouts.ConnectionIdle)
	exchange := proxy.NewExchange(ctx, timer, sessionPolicy.Timeouts, target)

	if requestAddons.Flow == vless.XRV {
		if outerTLS, ok := iConn.(interface {
			tls.Interface
			ConnectionState() gotls.ConnectionState
		}); ok {
			if err := outerTLS.HandshakeContext(ctx); err != nil {
				return nil, nil, wrapError(logical, "failed outer TLS handshake for Vision", err)
			}
			if version := outerTLS.ConnectionState().Version; version != gotls.VersionTLS13 {
				return nil, nil, errors.New("failed to use "+requestAddons.Flow+", found outer tls version ", version)
			}
		}
	}

	trafficState := proxy.NewTrafficState(account.ID.Bytes())
	singleXUDP := request.Command == protocol.RequestCommandUDP && everyPeer
	if singleXUDP {
		request.Command = protocol.RequestCommandMux
	}

	bufferWriter := buf.NewBufferedWriter(buf.NewWriter(conn))
	if err := encoding.EncodeRequestHeader(bufferWriter, request, requestAddons); err != nil {
		return nil, nil, errors.New("failed to encode request header").Base(err)
	}

	// default: serverWriter := bufferWriter
	serverWriter := encoding.EncodeBodyAddons(bufferWriter, request, requestAddons, trafficState, true, ctx, conn, ob)
	if singleXUDP {
		serverWriter = xudp.NewPacketWriter(serverWriter, target, xudp.GetGlobalID(ctx))
	}

	openResponse := func() (buf.Reader, error) {
		responseAddons, err := encoding.DecodeResponseHeader(conn, request)
		if err != nil {
			return nil, errors.New("failed to decode response header").Base(err)
		}

		// default: serverReader := buf.NewReader(conn)
		serverReader := encoding.DecodeBodyAddons(conn, request, responseAddons)
		if requestAddons.Flow == vless.XRV {
			serverReader = proxy.NewVisionReader(serverReader, trafficState, false, ctx, conn, input, rawInput, ob)
		}
		if singleXUDP {
			if requestAddons.Flow == vless.XRV {
				serverReader = xudp.NewPacketReader(&buf.BufferedReader{Reader: serverReader})
			} else {
				serverReader = xudp.NewPacketReader(conn)
			}
		}

		return serverReader, nil
	}

	if native {
		openLink := openResponse
		if logical {
			serverWriter = logicalWriter{serverWriter}
			openLink = func() (buf.Reader, error) {
				serverReader, err := openResponse()
				if err != nil {
					return nil, wrapError(true, "failed to open the response", err)
				}
				return logicalReader{serverReader}, nil
			}
		}
		bufferWriter.SetFlushNext()
		if request.Command == protocol.RequestCommandRvs {
			timer.Update()
			if requestAddons.Flow == vless.XRV {
				if err := serverWriter.WriteMultiBuffer(buf.MultiBuffer{nil}); err != nil {
					return nil, nil, err
				}
			}
			if err := bufferWriter.SetBuffered(false); err != nil {
				return nil, nil, wrapError(logical, "failed to write the request header", err)
			}
		}
		directLink, openErr := multiplex.OpenLink(ctx, cancel, serverWriter, timer, openLink)
		if openErr != nil {
			return nil, nil, openErr
		}
		return ctx, directLink, nil
	}

	postRequest := func() error {
		clientReader := link.Reader
		timeoutReader, ok := clientReader.(buf.TimeoutReader)
		if ok {
			var multiBuffer buf.MultiBuffer
			var err1 error = buf.ErrReadTimeout
			if !session.SkipFirstPayloadWait(ctx, target) { // Elarni: its client waits for the server's greeting
				multiBuffer, err1 = timeoutReader.ReadMultiBufferTimeout(time.Millisecond * 500)
			}
			if err1 == nil {
				if err := serverWriter.WriteMultiBuffer(multiBuffer); err != nil {
					return buf.WriteError(err) // Elarni: a server may refuse the upload this early
				}
			} else if err1 != buf.ErrReadTimeout && err1 != io.EOF { // a client that half-closed without data still waits for the server to speak
				return err1
			} else if requestAddons.Flow == vless.XRV {
				mb := make(buf.MultiBuffer, 1)
				errors.LogInfo(ctx, "Insert padding with empty content to camouflage VLESS header ", mb.Len())
				if err := serverWriter.WriteMultiBuffer(mb); err != nil {
					return err // ...
				}
			}
		} else {
			errors.LogDebug(ctx, "Reader is not timeout reader, will send out vless header separately from first payload")
		}
		// Flush; bufferWriter.WriteMultiBuffer now is bufferWriter.writer.WriteMultiBuffer
		if err := bufferWriter.SetBuffered(false); err != nil {
			return errors.New("failed to write A request payload").Base(err)
		}

		err := buf.Copy(clientReader, serverWriter, buf.UpdateActivity(timer))
		if err != nil {
			return errors.New("failed to transfer request payload").Base(err)
		}

		return nil
	}

	clientWriter := link.Writer
	getResponse := func() error {
		serverReader, err := openResponse()
		if err != nil {
			return err
		}

		if requestAddons.Flow == vless.XRV {
			err = encoding.XtlsRead(serverReader, clientWriter, timer, conn, trafficState, false, ctx)
		} else {
			// from serverReader.ReadMultiBuffer to clientWriter.WriteMultiBuffer
			err = buf.Copy(serverReader, clientWriter, buf.UpdateActivity(timer))
		}

		if err != nil {
			return errors.New("failed to transfer response payload").Base(err)
		}

		return nil
	}

	if newCtx != nil {
		ctx = newCtx
	}

	if err := exchange.Run(ctx, clientWriter, postRequest, getResponse); err != nil {
		return nil, nil, wrapError(logical, "connection ends", err)
	}

	return nil, nil, nil
}
