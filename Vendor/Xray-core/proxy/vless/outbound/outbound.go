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

	utls "github.com/refraction-networking/utls"
	proxymanConfig "github.com/xtls/xray-core/app/proxyman"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/reverse"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xctx "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/mux"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/retry"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/common/xudp"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vless/encoding"
	"github.com/xtls/xray-core/proxy/vless/encryption"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
	"github.com/xtls/xray-core/transport/pipe"
)

func init() {
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return New(ctx, config.(*Config))
	}))
}

const maxVLESSPreConns uint32 = 16

var (
	preConnRetryMin    = 200 * time.Millisecond
	preConnRetryMax    = 10 * time.Second
	preConnSuccessWait = 200 * time.Millisecond
	reverseStartDelay  = 2 * time.Second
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

// Handler is an outbound connection handler for VLess protocol.
type Handler struct {
	server        *protocol.ServerSpec
	policyManager policy.Manager
	cone          bool
	encryption    *encryption.ClientInstance
	reverse       *Reverse

	testpre    uint32
	baseCtx    context.Context
	preMu      sync.Mutex
	preStarted bool
	preClosed  bool
	preCtx     context.Context
	preCancel  context.CancelFunc
	preConns   chan *ConnExpire
	preWG      sync.WaitGroup

	reverseMu     sync.Mutex
	reverseClosed bool
	reverseCancel context.CancelFunc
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

	v := core.MustFromContext(ctx)
	handler := &Handler{
		server:        server,
		policyManager: v.GetFeature(policy.ManagerType()).(policy.Manager),
		cone:          ctx.Value("cone").(bool),
		baseCtx:       core.ToBackgroundDetachedContext(ctx),
	}

	a := handler.server.User.Account.(*vless.MemoryAccount)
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

	if a.Reverse != nil {
		rvsCtx := session.ContextWithInbound(ctx, &session.Inbound{
			Tag:  a.Reverse.Tag,
			Name: "vless-reverse",
			User: handler.server.User, // TODO: email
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
		handler.reverse = &Reverse{
			tag:        a.Reverse.Tag,
			dispatcher: v.GetFeature(routing.DispatcherType()).(routing.Dispatcher),
			ctx:        rvsCtx,
			handler:    handler,
		}
		handler.reverse.monitorTask = &task.Periodic{
			Execute:  handler.reverse.monitor,
			Interval: time.Second * 2,
		}
		rvsStartCtx, rvsStartCancel := context.WithCancel(context.Background())
		handler.reverseCancel = rvsStartCancel
		go func() {
			timer := time.NewTimer(reverseStartDelay)
			defer timer.Stop()
			select {
			case <-rvsStartCtx.Done():
				return
			case <-timer.C:
			}
			handler.reverseMu.Lock()
			if handler.reverseClosed {
				handler.reverseMu.Unlock()
				return
			}
			_ = handler.reverse.Start()
			handler.reverseMu.Unlock()
		}()
	}

	handler.testpre = min(a.Testpre, maxVLESSPreConns)

	return handler, nil
}

// Close implements common.Closable.Close().
func (h *Handler) Close() error {
	h.preMu.Lock()
	h.preClosed = true
	preCancel := h.preCancel
	h.preMu.Unlock()
	if preCancel != nil {
		preCancel()
	}
	h.preWG.Wait()

	if h.reverseCancel != nil {
		h.reverseCancel()
	}
	if h.reverse != nil {
		h.reverseMu.Lock()
		h.reverseClosed = true
		err := h.reverse.Close()
		h.reverseMu.Unlock()
		return err
	}
	return nil
}

func (h *Handler) ensurePreConns(flowCtx context.Context, dialer internet.Dialer, dest net.Destination) (chan *ConnExpire, context.Context, bool) {
	h.preMu.Lock()
	defer h.preMu.Unlock()
	if h.preClosed {
		return nil, nil, false
	}
	if !h.preStarted {
		h.preStarted = true
		parentCtx := h.baseCtx
		if parentCtx == nil {
			parentCtx = context.Background()
			if flowCtx != nil {
				if features := internet.SystemDialerFeatures(flowCtx); features != nil {
					parentCtx = internet.ContextWithSystemDialerFeatures(parentCtx, features)
				}
			}
		}
		h.preCtx, h.preCancel = context.WithCancel(parentCtx)
		h.preConns = make(chan *ConnExpire)
		workers := min(h.testpre, maxVLESSPreConns)
		for range workers {
			h.preWG.Add(1)
			go h.preConnWorker(h.preCtx, h.preConns, dialer, dest)
		}
	}
	return h.preConns, h.preCtx, true
}

func (h *Handler) preConnWorker(workerCtx context.Context, ch chan *ConnExpire, dialer internet.Dialer, dest net.Destination) {
	defer h.preWG.Done()
	backoff := preConnRetryMin
	for {
		if workerCtx.Err() != nil {
			return
		}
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
			timer := time.NewTimer(backoff)
			select {
			case <-workerCtx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			backoff *= 2
			if backoff > preConnRetryMax {
				backoff = preConnRetryMax
			}
			continue
		}
		backoff = preConnRetryMin
		item := &ConnExpire{Conn: conn, Expire: time.Now().Add(time.Minute * 2)}
		select {
		case ch <- item:
		case <-workerCtx.Done():
			_ = conn.Close()
			return
		}
		if preConnSuccessWait > 0 {
			timer := time.NewTimer(preConnSuccessWait)
			select {
			case <-workerCtx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
	}
}

// Process implements proxy.Outbound.Process().
func (h *Handler) Process(ctx context.Context, link *transport.Link, dialer internet.Dialer) error {
	outbounds := session.OutboundsFromContext(ctx)
	flow := h.server.User.Account.(*vless.MemoryAccount).Flow
	vision := flow == vless.XRV || flow == vless.XRV+"-udp443"
	if vision || !proxy.OnePeerRequest(outbounds[len(outbounds)-1].Target, h.cone) {
		return h.process(ctx, link, dialer, true)
	}
	return proxy.CarryPeers(ctx, link, func(ctx context.Context, link *transport.Link, everyPeer bool) error {
		return h.process(ctx, link, dialer, everyPeer)
	})
}

// process runs one connection. The packets of a UDP one carry their addresses with everyPeer (proxy/one_peer.go).
func (h *Handler) process(ctx context.Context, link *transport.Link, dialer internet.Dialer, everyPeer bool) error {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() && ob.Target.Address.String() != "v1.rvs.cool" {
		return errors.New("target not specified")
	}
	ob.Name = "vless"

	rec := h.server
	var conn stat.Connection

	// Elarni: Vision refuses UDP/443 (QUIC) below; refusing it before the dial spares the server a
	// connection and a TLS/REALITY handshake for every QUIC attempt an app makes.
	if account, ok := rec.User.Account.(*vless.MemoryAccount); ok && account.Flow == vless.XRV &&
		ob.Target.Network == net.Network_UDP && ob.Target.Port == 443 {
		return errors.New("XTLS rejected UDP/443 traffic")
	}

	perFlowGateway := ob.Gateway != nil
	if !perFlowGateway {
		if pg, ok := dialer.(interface{ HasPerFlowGateway() bool }); ok && pg.HasPerFlowGateway() {
			perFlowGateway = true
		}
	}
	if h.testpre > 0 && h.reverse == nil && !perFlowGateway {
		preCh, preCtx, ok := h.ensurePreConns(ctx, dialer, rec.Destination)
		if !ok {
			return errors.New("closed handler")
		}
		for {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-preCtx.Done():
				return errors.New("closed handler")
			case connTime := <-preCh:
				if connTime == nil {
					return errors.New("closed handler")
				}
				if time.Now().Before(connTime.Expire) {
					conn = connTime.Conn
					break
				}
				_ = connTime.Conn.Close()
				continue
			}
			break
		}
	}

	logical := isLogicalDialer(dialer)
	if conn == nil {
		if err := retry.ExponentialBackoff(5, 200).OnContext(ctx, func() error {
			var err error
			conn, err = dialer.Dial(ctx, rec.Destination)
			if err != nil {
				return err
			}
			return nil
		}); err != nil {
			return wrapError(logical, "failed to find an available destination", err)
		}
	}
	defer conn.Close()

	iConn := stat.TryUnwrapStatsConn(conn)
	target := ob.Target
	// Elarni: the server of an XDNS stream is logical, a name only its resolvers carry questions to
	if logical {
		errors.LogInfo(ctx, "tunneling request to ", target)
	} else {
		errors.LogInfo(ctx, "tunneling request to ", target, " via ", rec.Destination.NetAddr())
	}

	if h.encryption != nil {
		var err error
		if conn, err = h.encryption.Handshake(conn); err != nil {
			return wrapError(logical, "ML-KEM-768 handshake failed", err)
		}
	}

	command := protocol.RequestCommandTCP
	if target.Network == net.Network_UDP {
		command = protocol.RequestCommandUDP
	}
	if target.Address.Family().IsDomain() {
		switch target.Address.Domain() {
		case "v1.mux.cool":
			command = protocol.RequestCommandMux
		case "v1.rvs.cool":
			if target.Network != net.Network_Unknown {
				return errors.New("nice try baby")
			}
			command = protocol.RequestCommandRvs
		}
	}

	request := &protocol.RequestHeader{
		Version: encoding.Version,
		User:    rec.User,
		Command: command,
		Address: target.Address,
		Port:    target.Port,
	}

	account := request.User.Account.(*vless.MemoryAccount)

	requestAddons := &encoding.Addons{
		Flow: account.Flow,
	}

	var input *bytes.Reader
	var rawInput **bytes.Buffer
	allowUDP443 := false
	switch requestAddons.Flow {
	case vless.XRV + "-udp443":
		allowUDP443 = true
		requestAddons.Flow = requestAddons.Flow[:16]
		fallthrough
	case vless.XRV:
		ob.CanSpliceCopy = 2
		switch request.Command {
		case protocol.RequestCommandUDP:
			if !allowUDP443 && request.Port == 443 {
				return errors.New("XTLS rejected UDP/443 traffic")
			}
		case protocol.RequestCommandMux:
			fallthrough // let server break Mux connections that contain TCP requests
		case protocol.RequestCommandTCP, protocol.RequestCommandRvs:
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
				return errors.New("XTLS only supports TLS and REALITY directly for now.")
			}
			input, rawInput = vless.AccessTLSBuffers(target)
			if input == nil || rawInput == nil {
				return errors.New("failed to access XTLS connection buffers")
			}
		default:
			panic("unknown VLESS request command")
		}
	default:
		ob.CanSpliceCopy = 3
	}

	var newCtx context.Context
	var newCancel context.CancelFunc
	if session.TimeoutOnlyFromContext(ctx) {
		newCtx, newCancel = context.WithCancel(context.Background())
	}

	sessionPolicy := h.policyManager.ForLevel(request.User.Level)
	ctx, cancel := context.WithCancel(ctx)
	timer := signal.CancelAfterInactivity(ctx, func() {
		cancel()
		if newCancel != nil {
			newCancel()
		}
	}, sessionPolicy.Timeouts.ConnectionIdle)

	clientReader := link.Reader // .(*pipe.Reader)
	clientWriter := link.Writer // .(*pipe.Writer)
	trafficState := proxy.NewTrafficState(account.ID.Bytes())
	if request.Command == protocol.RequestCommandUDP && everyPeer {
		request.Command = protocol.RequestCommandMux
		request.Address = net.DomainAddress("v1.mux.cool")
		request.Port = net.Port(666)
	}

	postRequest := func() error {
		defer timer.SetTimeout(sessionPolicy.Timeouts.DownlinkOnly)

		bufferWriter := buf.NewBufferedWriter(buf.NewWriter(conn))
		if err := encoding.EncodeRequestHeader(bufferWriter, request, requestAddons); err != nil {
			return errors.New("failed to encode request header").Base(err)
		}

		// default: serverWriter := bufferWriter
		serverWriter := encoding.EncodeBodyAddons(bufferWriter, request, requestAddons, trafficState, true, ctx, conn, ob)
		if request.Command == protocol.RequestCommandMux && request.Port == 666 {
			serverWriter = xudp.NewPacketWriter(serverWriter, target, xudp.GetGlobalID(ctx))
		}
		timeoutReader, ok := clientReader.(buf.TimeoutReader)
		if ok {
			var multiBuffer buf.MultiBuffer
			var err1 error = buf.ErrReadTimeout
			if !session.SkipFirstPayloadWait(ctx, request.Destination()) { // Elarni: its client waits for the server's greeting
				multiBuffer, err1 = timeoutReader.ReadMultiBufferTimeout(time.Millisecond * 500)
			}
			if err1 == nil {
				if err := serverWriter.WriteMultiBuffer(multiBuffer); err != nil {
					return err // ...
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

		if requestAddons.Flow == vless.XRV {
			if tlsConn, ok := iConn.(*tls.Conn); ok {
				if tlsConn.ConnectionState().Version != gotls.VersionTLS13 {
					return errors.New(`failed to use `+requestAddons.Flow+`, found outer tls version `, tlsConn.ConnectionState().Version)
				}
			} else if utlsConn, ok := iConn.(*tls.UConn); ok {
				if utlsConn.ConnectionState().Version != utls.VersionTLS13 {
					return errors.New(`failed to use `+requestAddons.Flow+`, found outer tls version `, utlsConn.ConnectionState().Version)
				}
			}
		}
		err := buf.Copy(clientReader, serverWriter, buf.UpdateActivity(timer))
		if err != nil {
			return errors.New("failed to transfer request payload").Base(err)
		}

		// Indicates the end of request payload.
		switch requestAddons.Flow {
		default:
		}
		return nil
	}

	getResponse := func() error {
		defer timer.SetTimeout(sessionPolicy.Timeouts.UplinkOnly)

		responseAddons, err := encoding.DecodeResponseHeader(conn, request)
		if err != nil {
			return errors.New("failed to decode response header").Base(err)
		}

		// default: serverReader := buf.NewReader(conn)
		serverReader := encoding.DecodeBodyAddons(conn, request, responseAddons)
		if requestAddons.Flow == vless.XRV {
			serverReader = proxy.NewVisionReader(serverReader, trafficState, false, ctx, conn, input, rawInput, ob)
		}
		if request.Command == protocol.RequestCommandMux && request.Port == 666 {
			if requestAddons.Flow == vless.XRV {
				serverReader = xudp.NewPacketReader(&buf.BufferedReader{Reader: serverReader})
			} else {
				serverReader = xudp.NewPacketReader(conn)
			}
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

	if err := task.Run(ctx, postRequest, task.OnSuccess(getResponse, task.Close(clientWriter))); err != nil {
		return wrapError(logical, "connection ends", err)
	}

	return nil
}

type Reverse struct {
	tag         string
	dispatcher  routing.Dispatcher
	ctx         context.Context
	handler     *Handler
	workers     []*reverse.BridgeWorker
	monitorTask *task.Periodic
}

func (r *Reverse) monitor() error {
	var activeWorkers []*reverse.BridgeWorker
	for _, w := range r.workers {
		if w.IsActive() {
			activeWorkers = append(activeWorkers, w)
		}
	}
	if len(activeWorkers) != len(r.workers) {
		r.workers = activeWorkers
	}

	var numConnections uint32
	var numWorker uint32
	for _, w := range r.workers {
		if w.IsActive() {
			numConnections += w.Connections()
			numWorker++
		}
	}
	if numWorker == 0 || numConnections/numWorker > 16 {
		reader1, writer1 := pipe.New(pipe.WithSizeLimit(2 * buf.Size))
		reader2, writer2 := pipe.New(pipe.WithSizeLimit(2 * buf.Size))
		link1 := &transport.Link{Reader: reader1, Writer: writer2}
		link2 := &transport.Link{Reader: reader2, Writer: writer1}
		w := &reverse.BridgeWorker{
			Tag:        r.tag,
			Dispatcher: r.dispatcher,
		}
		worker, err := mux.NewServerWorker(session.ContextWithIsReverseMux(r.ctx, true), w, link1)
		if err != nil {
			errors.LogWarningInner(r.ctx, err, "failed to create mux server worker")
			return nil
		}
		w.Worker = worker
		r.workers = append(r.workers, w)
		go func() {
			ctx := session.ContextWithOutbounds(r.ctx, []*session.Outbound{{
				Target: net.Destination{Address: net.DomainAddress("v1.rvs.cool")},
			}})
			r.handler.Process(ctx, link2, session.FullHandlerFromContext(ctx).(*proxyman.Handler))
			common.Interrupt(reader1)
			common.Interrupt(reader2)
		}()
	}
	return nil
}

func (r *Reverse) Start() error {
	return r.monitorTask.Start()
}

func (r *Reverse) Close() error {
	return r.monitorTask.Close()
}
