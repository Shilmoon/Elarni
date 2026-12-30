package outbound

import (
	"context"
	"crypto/rand"
	goerrors "errors"
	"io"
	"math/big"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/dice"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/flightrecorder"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/probe"
	"github.com/xtls/xray-core/common/retry"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core/configpb"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"google.golang.org/protobuf/proto"
)

func getStatCounter(policyManager *policy.Instance, statsManager *stats.Instance, tag string) (stats.Counter, stats.Counter) {
	var uplinkCounter stats.Counter
	var downlinkCounter stats.Counter

	if len(tag) > 0 && policyManager.ForSystem().Stats.OutboundUplink {
		name := "outbound>>>" + tag + ">>>traffic>>>uplink"
		c, _ := statsManager.GetOrRegisterCounter(name)
		if c != nil {
			uplinkCounter = c
		}
	}
	if len(tag) > 0 && policyManager.ForSystem().Stats.OutboundDownlink {
		name := "outbound>>>" + tag + ">>>traffic>>>downlink"
		c, _ := statsManager.GetOrRegisterCounter(name)
		if c != nil {
			downlinkCounter = c
		}
	}

	return uplinkCounter, downlinkCounter
}

type handlerKey struct{}

// FromContext returns the parent handler during outbound construction.
func FromContext(ctx context.Context) *Handler {
	h, _ := ctx.Value(handlerKey{}).(*Handler)
	return h
}

// logicalError hides the text of an error on a handler whose server is logical (such as a lazy TLS
// handshake failure naming the requested and certificate hosts), while Unwrap keeps the cause for
// errors.Is, errors.As and errors.Cause (Elarni).
type logicalError struct {
	msg string
	err error
}

func (e logicalError) Error() string { return e.msg }
func (e logicalError) Unwrap() error { return e.err }

// Handler implements outbound.Handler.
type Handler struct {
	Ctx             context.Context
	closeOnce       func() error
	tag             string
	senderSettings  *proxyman.SenderConfig
	StreamSettings  *internet.MemoryStreamConfig
	Transport       internet.Dialer
	proxyConfig     proto.Message
	Proxy           proxy.Outbound
	UplinkCounter   stats.Counter
	DownlinkCounter stats.Counter
	remote          bool // Elarni: hands the target to a server, see localProxies
	// Elarni: what the handler's connections say about its server, once someone asked (health.go).
	health atomic.Pointer[Health]
}

// Health is the handler's account of its server, kept from the first call on (Elarni).
func (h *Handler) Health() *Health {
	if health := h.health.Load(); health != nil {
		return health
	}
	h.health.CompareAndSwap(nil, &Health{})
	return h.health.Load()
}

// Outbounds that connect or answer on this device rather than hand the target to a server.
var localProxies = map[string]bool{
	"xray.proxy.freedom.Config":         true,
	"xray.proxy.dns.Config":             true,
	"xray.proxy.loopback.Config":        true,
	"xray.proxy.wireguard.DeviceConfig": true,
}

// CreateProxy builds an outbound proxy and returns the decoded proxy config.
type CreateProxy func(context.Context, *serial.TypedMessage) (proxy.Outbound, proto.Message, error)

// NewHandler creates a new Handler based on the given configuration.
func NewHandler(ctx context.Context, config *configpb.OutboundHandlerConfig, pm *policy.Instance, sm *stats.Instance, create CreateProxy) (outbound.Handler, error) {
	uplinkCounter, downlinkCounter := getStatCounter(pm, sm, config.Tag)
	h := &Handler{
		tag:             config.Tag,
		UplinkCounter:   uplinkCounter,
		DownlinkCounter: downlinkCounter,
	}

	var streamSettings *internet.StreamConfig
	if config.SenderSettings != nil {
		senderSettings, err := config.SenderSettings.GetInstance()
		if err != nil {
			return nil, err
		}
		switch s := senderSettings.(type) {
		case *proxyman.SenderConfig:
			if s.Via != nil && s.ViaCidr != "" {
				if ParseRandomIP(s.Via.AsAddress(), s.ViaCidr) == nil {
					return nil, errors.New("invalid sendThrough CIDR: ", s.Via.AsAddress(), "/", s.ViaCidr)
				}
			}
			h.senderSettings = s
			streamSettings = s.StreamSettings
		default:
			return nil, errors.New("settings is not SenderConfig")
		}
	}
	mss, err := internet.ToMemoryStreamConfig(streamSettings)
	if err != nil {
		return nil, errors.New("failed to parse stream settings").Base(err)
	}
	transport := internet.Transports[mss.ProtocolName]
	if transport.NewDialer == nil {
		return nil, errors.New(mss.ProtocolName, " dialer not registered")
	}
	h.StreamSettings = mss

	handlerCtx, cancel := context.WithCancel(context.WithValue(ctx, handlerKey{}, h))
	h.Ctx = handlerCtx
	// Elarni: the stopped timers of HTTP/2 and gRPC keep a closed transport, with its ctx, for up to 30 min. h.Ctx reaches
	// the core; this one has only its system dialer's features, which hold the core weakly.
	transportCtx, release := context.WithCancel(internet.ContextWithSystemDialerFeatures(context.Background(), internet.SystemDialerFeatures(h.Ctx)))
	mss.FinalMask.OwnerCtx = transportCtx
	transportDialer, err := transport.NewDialer(transportCtx, mss)
	if err != nil {
		cancel()
		release()
		return nil, err
	}
	h.Transport = transportDialer
	proxyHandler, proxyConfig, err := create(h.Ctx, config.ProxySettings)
	if err != nil {
		cancel()
		release()
		_ = common.Close(transportDialer)
		return nil, err
	}
	h.Proxy = proxyHandler
	h.proxyConfig = proxyConfig
	h.remote = !localProxies[config.ProxySettings.GetType()]
	h.closeOnce = sync.OnceValue(func() error {
		cancel()
		release()
		return errors.Combine(common.Close(h.Proxy), common.Close(h.Transport))
	})
	context.AfterFunc(h.Ctx, func() { _ = h.Close() })
	return h, nil
}

// Tag implements outbound.Handler.
func (h *Handler) Tag() string {
	return h.tag
}

// PreferredIPStrategy returns this outbound's configured per-member IP preference strategy
// (Elarni F6), inspecting sockopt.domainStrategy, targetStrategy, and protocol domain_strategy
// (e.g. WireGuard).
func (h *Handler) PreferredIPStrategy() internet.DomainStrategy {
	if h.StreamSettings.SocketSettings != nil &&
		h.StreamSettings.SocketSettings.DomainStrategy != internet.DomainStrategy_AS_IS {
		return h.StreamSettings.SocketSettings.DomainStrategy
	}
	if h.senderSettings != nil && h.senderSettings.TargetStrategy != internet.DomainStrategy_AS_IS {
		return h.senderSettings.TargetStrategy
	}
	if h.proxyConfig != nil {
		ref := h.proxyConfig.ProtoReflect()
		if fd := ref.Descriptor().Fields().ByName("domain_strategy"); fd != nil && fd.Enum() != nil {
			if ev := fd.Enum().Values().ByNumber(ref.Get(fd).Enum()); ev != nil {
				switch string(ev.Name()) {
				case "FORCE_IP4", "USE_IP4":
					return internet.DomainStrategy_FORCE_IP4
				case "FORCE_IP6", "USE_IP6":
					return internet.DomainStrategy_FORCE_IP6
				}
			}
		}
	}
	return internet.DomainStrategy_AS_IS
}

// Dispatch implements outbound.Handler.
func (h *Handler) Dispatch(ctx context.Context, link *buf.Link) {
	// Elarni: a connection given to the server is use of it, also before the first bytes of it are
	// counted.
	if health := h.health.Load(); health != nil {
		health.noteDispatch(ctx)
	}
	// Migrating flows can outlive their original stream, but never their outbound.
	if session.TimeoutOnlyFromContext(ctx) {
		ctx = session.ContextWithTimeoutOnly(context.WithoutCancel(ctx), false)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	reader, writer := link.Reader, link.Writer
	abort := sync.OnceFunc(func() {
		cancel()
		common.Interrupt(reader)
		common.Interrupt(writer)
	})
	if h.Ctx.Err() != nil || ctx.Err() != nil {
		abort()
		return
	}
	stop := context.AfterFunc(h.Ctx, abort)
	defer stop()

	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	// Elarni: a server routes by name, and its own path may not reach the address the app picked
	// (YouTube over IPv6 behind an IPv4-only exit), so it gets the sniffed name, when that is a
	// name of the address: the profile's DNS gave the app that address for it. A name the app
	// sends can belong to another host (Telegram sends a TLS hello naming an unrelated site to
	// its own data centers and MTProto proxies; a request to the app's own HTTP proxy names the
	// site behind it), and a server given that name would connect to that host. Direct and other
	// local outbounds keep the IP; UDP keeps it so replies still match the address the app sent
	// to. A name the profile's DNS hosts record keeps its IP too: the server would not know the
	// record.
	if h.remote && ob.Target.Network == net.Network_TCP && ob.Target.Address != nil && ob.Target.Address.Family().IsIP() &&
		ob.RouteTarget.Address != nil && ob.RouteTarget.Address.Family().IsDomain() &&
		internet.SniffedNameIs(ctx, ob.RouteTarget.Address.Domain(), ob.Target.Address.IP()) &&
		!internet.HostsRecordContext(ctx, ob.RouteTarget.Address.Domain()) {
		ob.Target.Address = ob.RouteTarget.Address
	}
	if h.senderSettings != nil && h.senderSettings.TargetStrategy.HasStrategy() && ob.Target.Address.Family().IsDomain() {
		if session.SkipDNSResolveFromContext(ctx) {
			errors.LogInfo(ctx, "bypassing targetStrategy ", h.senderSettings.TargetStrategy, " for ", ob.Target, "; preserving target domain")
		} else {
			strategy := h.senderSettings.TargetStrategy
			if ob.Target.Network == net.Network_UDP && ob.OriginalTarget.Address != nil {
				strategy = strategy.GetDynamicStrategy(ob.OriginalTarget.Address.Family())
			}
			ips, err := internet.LookupForIP(ctx, ob.Target.Address.Domain(), strategy, nil)
			if err != nil {
				if flightrecorder.Enabled() {
					probe.Emit(ctx, "outbound_dns", err, 0)
				}
				errors.LogInfoInner(ctx, err, "failed to resolve ip for target ", ob.Target.Address.Domain())
				if h.senderSettings.TargetStrategy.ForceIP() || dns.IsTerminalContextError(err) {
					err := errors.New("failed to resolve ip for target ", ob.Target.Address.Domain()).Base(err)
					session.SubmitOutboundErrorToOriginator(ctx, err)
					if stop() {
						abort()
					}
					return
				}
			} else {
				unchangedDomain := ob.Target.Address.Domain()
				ob.Target.Address = net.IPAddress(ips[dice.Roll(len(ips))])
				errors.LogInfo(ctx, "target: ", unchangedDomain, " resolved to: ", ob.Target.Address.String())
			}
		}
	}
	if h.senderSettings != nil && h.senderSettings.Via != nil {
		h.SetOutboundGateway(ctx, ob)
	}
	if ob.Target.Network == net.Network_UDP && ob.OriginalTarget.Address != nil && ob.OriginalTarget.Address != ob.Target.Address {
		link.Reader = buf.NewEndpointOverrideReader(link.Reader, ob.Target.Address, ob.OriginalTarget.Address)
		// Elarni: an inbound that notes its flow's route also maps replies back itself. Replies keep
		// their real address so that it can give each one the address the app sent to at its port: a
		// relabel by address alone would hide which port's service on that host answered.
		if flow := routing.FlowRouteFromContext(ctx); flow == nil || !ob.Target.Address.Family().IsIP() || !flow.Resolve(ob.Target.Address) {
			link.Writer = &buf.EndpointOverrideWriter{Writer: link.Writer, Dest: ob.Target.Address, OriginalDest: ob.OriginalTarget.Address}
		}
	}
	if _, large := h.Proxy.(proxy.LargePacketCarrier); ob.Target.Network == net.Network_UDP && !large {
		// Standard peers accept datagrams up to buf.Size; larger ones would be
		// truncated, split, end the whole mux connection or crash an encoder.
		link.Reader = buf.NewPacketSizeLimitReader(link.Reader, buf.Size)
	}
	err := h.Proxy.Process(ctx, link)
	var completion interface{ DeferWriterClose() bool }
	deferred := goerrors.As(err, &completion) && completion.DeferWriterClose()
	// Elarni: the proxy tells whether the reply that is still being written came whole or was cut.
	failure, ok := completion.(interface{ Failed() bool })
	cut := ok && failure.Failed()
	if flightrecorder.Enabled() {
		outcome := err
		if deferred && !cut {
			outcome = nil
		}
		probe.Emit(ctx, "outbound_done", outcome, 0)
	}
	if !stop() {
		abort() // Elarni: h was closed. The reply is cut before the inbound goes on, as below.
		return
	}
	if deferred {
		if cut {
			// Elarni: before the inbound goes on. It would close the app's connection first, with a FIN that
			// passes for the end of the reply. This does not wait for the write under way, Close can.
			pipe.FailReply(ctx, writer)
		} else {
			go common.Close(writer)
		}
		common.Interrupt(reader)
		return
	}
	var errC error
	if err != nil {
		errC = errors.Cause(err)
		if goerrors.Is(errC, io.EOF) || goerrors.Is(errC, io.ErrClosedPipe) || goerrors.Is(errC, context.Canceled) {
			err = nil
		}
	}
	if err != nil {
		// Ensure outbound ray is properly closed.
		var outErr error = errors.New("failed to process outbound traffic").Base(err)
		if internet.LogicalDestination(h.UDPMasks()) {
			outErr = logicalError{msg: "failed to process outbound traffic", err: err}
		}
		session.SubmitOutboundErrorToOriginator(ctx, outErr)
		errors.LogInfo(ctx, outErr.Error())
		pipe.FailReply(ctx, writer) // Elarni: what came before the failure is still read
	} else {
		if errC != nil && goerrors.Is(errC, io.ErrClosedPipe) {
			pipe.FailReply(ctx, writer) // Elarni: what came before the failure is still read
		} else if errC != nil && goerrors.Is(errC, context.Canceled) {
			if c, ok := writer.(interface{ Cancel() }); ok {
				c.Cancel()
			} else {
				common.Close(writer)
			}
		} else {
			common.Close(writer)
		}
	}
	common.Interrupt(reader)
}

// HasPerFlowGateway reports whether this outbound's source address depends on individual flow metadata
// (e.g. sendThrough="origin" or "srcip"), making pre-connected pooling unsafe across flows.
func (h *Handler) HasPerFlowGateway() bool {
	if h.senderSettings == nil || h.senderSettings.Via == nil {
		return false
	}
	if h.StreamSettings.SocketSettings != nil && len(h.StreamSettings.SocketSettings.DialerProxy) > 0 {
		return false
	}
	domain := h.senderSettings.Via.GetDomain()
	return domain == "origin" || domain == "srcip"
}

// Dial opens a connection of this outbound to dest: UDP through its masks, anything else through its transport.
// Elarni: the proxies dial here and not at the transport, so that every connection has the outbound's gateway,
// ends with its probe, and counts for the account of the server as in the statistics.
func (h *Handler) Dial(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	if h.senderSettings != nil && h.senderSettings.Via != nil {
		outbounds := session.OutboundsFromContext(ctx)
		var ob *session.Outbound
		if len(outbounds) > 0 {
			ob = outbounds[len(outbounds)-1]
		} else {
			ob = &session.Outbound{Target: dest}
			ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{ob})
		}
		if err := h.setOutboundGateway(ctx, ob); err != nil {
			return nil, err
		}
	}

	// Elarni: a watched handler notes each dial and counts the connection's bytes into its account,
	// but for a probe's.
	health := h.health.Load()
	probe := session.IsProbe(ctx)
	if probe {
		health = nil
	}
	var dial uint64
	dialCtx, release := ctx, context.CancelFunc(nil)
	if health != nil {
		// The failover ends a dial that waits in vain on a server it left (health.go).
		dialCtx, release = context.WithCancel(ctx)
		dial = health.dialBegan(ctx, release)
	}
	open := h.Transport.Dial
	if dest.Network == net.Network_UDP {
		open = func(ctx context.Context, dest net.Destination) (stat.Connection, error) {
			return h.StreamSettings.FinalMask.DialUDP(ctx, dest)
		}
	}
	conn, err := open(dialCtx, dest)
	if health != nil {
		// A dial that ended because its own connection did says nothing about the server.
		if !health.dialEnded(dial, err == nil || ctx.Err() == nil, err == nil) {
			// The failover ended it, perhaps as it connected: the connection may hang on dialCtx.
			if err == nil {
				_ = conn.Close()
			}
			return nil, retry.ErrGivenUp
		}
		if err == nil {
			// A transport may keep using dialCtx for the connection (a gRPC stream, WebSocket
			// early data): it is released with the connection.
			return health.watch(ctx, conn, h.DownlinkCounter, h.UplinkCounter, release), nil
		}
		release()
	}
	if err == nil && probe {
		// Elarni: a TCP connection alone may be a censor's or a hung program's; this transport ends its dial with
		// the server's part of the TLS or REALITY handshake.
		if h.StreamSettings != nil && h.StreamSettings.ProtocolName == "raw" && h.StreamSettings.SecuritySettings != nil {
			session.ProbeHeard(ctx)
		}
		raw := conn
		release := context.AfterFunc(ctx, func() { _ = raw.Close() })
		conn = &stat.CounterConnection{
			Connection:   raw,
			ReadCounter:  h.DownlinkCounter,
			WriteCounter: h.UplinkCounter,
			Closed:       func() { release() },
		}
		return conn, nil
	}
	if err != nil {
		return nil, err
	}
	return h.WrapStatConn(conn), nil
}

// WatchDial runs dial for a flow whose proxy does not dial with Dial: TUIC, ShadowQUIC and WireGuard open the
// sockets to their servers themselves, and many flows share one. Elarni: the account has the dial in flight all
// the same, and the failover ends one that waits in vain by dial's context, which must not end what dial opened
// when it ends later. With speaks set a dial that fails is the server's failure; without, a site behind the
// server may have refused it, and only the wait for it counts.
func (h *Handler) WatchDial(ctx context.Context, speaks bool, dial func(context.Context) error) error {
	health := h.health.Load()
	if health == nil || session.IsProbe(ctx) {
		return dial(ctx)
	}
	dialCtx, release := context.WithCancel(ctx)
	defer release()
	entry := health.dialBegan(ctx, release)
	err := dial(dialCtx)
	if !health.dialEnded(entry, err == nil || speaks && ctx.Err() == nil, err == nil) {
		return retry.ErrGivenUp
	}
	return err
}

// WatchFlow takes a flow of such a proxy into the account, as Dial does with a connection. The proxy counts what
// the flow gets and sends with the counters it returns, which add to downlink and uplink, and calls closed when
// the flow ends. The failover ends one that waits in vain by closing flow.
func (h *Handler) WatchFlow(ctx context.Context, flow io.Closer, downlink, uplink stats.Counter) (heard, asked stats.Counter, closed func()) {
	health := h.health.Load()
	if health == nil || session.IsProbe(ctx) {
		return downlink, uplink, func() {}
	}
	state := health.opened(ctx, flow)
	return heardCounter{optionalCounter{downlink}, state}, askedCounter{optionalCounter{uplink}, state}, state.closed
}

func (h *Handler) SetOutboundGateway(ctx context.Context, ob *session.Outbound) {
	if err := h.setOutboundGateway(ctx, ob); err != nil {
		errors.LogWarningInner(ctx, err, "failed to resolve outbound gateway")
	}
}

func (h *Handler) setOutboundGateway(ctx context.Context, ob *session.Outbound) error {
	if ob.Gateway == nil && h.senderSettings != nil && h.senderSettings.Via != nil &&
		(h.StreamSettings.SocketSettings == nil || len(h.StreamSettings.SocketSettings.DialerProxy) == 0) {
		var domain string
		addr := h.senderSettings.Via.AsAddress()
		domain = h.senderSettings.Via.GetDomain()
		switch {
		case h.senderSettings.ViaCidr != "":
			gw := ParseRandomIP(addr, h.senderSettings.ViaCidr)
			if gw == nil {
				return errors.New("invalid sendThrough CIDR: ", addr, "/", h.senderSettings.ViaCidr)
			}
			ob.Gateway = gw
		case domain == "origin":
			if inbound := session.InboundFromContext(ctx); inbound != nil {
				if inbound.Local.IsValid() && inbound.Local.Address.Family().IsIP() {
					ob.Gateway = inbound.Local.Address
					errors.LogDebug(ctx, "use inbound local ip as sendthrough: ", inbound.Local.Address.String())
				}
			}
		case domain == "srcip":
			if inbound := session.InboundFromContext(ctx); inbound != nil {
				if inbound.Source.IsValid() && inbound.Source.Address.Family().IsIP() {
					ob.Gateway = inbound.Source.Address
					errors.LogDebug(ctx, "use inbound source ip as sendthrough: ", inbound.Source.Address.String())
				}
			}
		default: // case addr.Family().IsDomain():
			ob.Gateway = addr
		}
	}
	return nil
}

func (h *Handler) WrapStatConn(conn stat.Connection) stat.Connection {
	if h.UplinkCounter != nil || h.DownlinkCounter != nil {
		return &stat.CounterConnection{
			Connection:   conn,
			ReadCounter:  h.DownlinkCounter,
			WriteCounter: h.UplinkCounter,
		}
	}
	return conn
}

// GetOutbound returns the proxy, for those who know a handler only by what it can do (Elarni).
func (h *Handler) GetOutbound() proxy.Outbound {
	return h.Proxy
}

// Blocks reports whether the proxy sends nothing on (Elarni: a freedom outbound whose firewall blocks everything
// is what a blackhole outbound was, and the dispatcher does not take it for a direct one).
func (h *Handler) Blocks() bool {
	blocking, ok := h.Proxy.(interface{ Blocks() bool })
	return ok && blocking.Blocks()
}

// NextInbound is the inbound whose routing takes this outbound's traffic next, when its proxy is
// a loopback (Elarni: the dispatcher follows a route through it to the outbound it ends at).
func (h *Handler) NextInbound() (string, bool) {
	next, ok := h.Proxy.(interface{ InboundTag() string })
	if !ok {
		return "", false
	}
	return next.InboundTag(), true
}

// LoopbackServer returns its proxy's server when the proxy is a SOCKS or HTTP client whose server
// is on this device (Elarni): routing does not send the program that serves it there.
func (h *Handler) LoopbackServer() (net.Destination, bool) {
	if client, ok := h.Proxy.(interface {
		LoopbackServer() (net.Destination, bool)
	}); ok {
		return client.LoopbackServer()
	}
	return net.Destination{}, false
}

// UDPMasks returns the UDP masks of the handler's stream, which it owns while it lives (Elarni: the runtime
// metrics read the counts of its XDNS mask there).
func (h *Handler) UDPMasks() []internet.UDPMask {
	return h.StreamSettings.FinalMask.UDPMasks()
}

// Start implements common.Runnable.
func (h *Handler) Start() error {
	return nil
}

// Close implements common.Closable.
func (h *Handler) Close() error {
	return h.closeOnce()
}

// SenderSettings implements outbound.Handler.
func (h *Handler) SenderSettings() *serial.TypedMessage {
	return serial.ToTypedMessage(h.senderSettings)
}

// ProxySettings implements outbound.Handler.
func (h *Handler) ProxySettings() *serial.TypedMessage {
	return serial.ToTypedMessage(h.proxyConfig)
}

func ParseRandomIP(addr net.Address, prefix string) net.Address {
	if addr == nil || !addr.Family().IsIP() {
		return nil
	}
	_, ipnet, err := net.ParseCIDR(addr.IP().String() + "/" + prefix)
	if err != nil || ipnet == nil {
		return nil
	}

	ones, bits := ipnet.Mask.Size()
	if bits == 0 || ones < 0 || ones > bits {
		return nil
	}
	subnetSize := new(big.Int).Lsh(big.NewInt(1), uint(bits-ones))

	rnd, err := rand.Int(rand.Reader, subnetSize)
	if err != nil {
		return nil
	}

	startInt := new(big.Int).SetBytes(ipnet.IP)
	rndInt := new(big.Int).Add(startInt, rnd)

	padded := make([]byte, len(ipnet.IP))
	rndInt.FillBytes(padded)

	return net.ParseAddress(net.IP(padded).String())
}
