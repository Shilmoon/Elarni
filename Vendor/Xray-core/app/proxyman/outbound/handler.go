package outbound

import (
	"context"
	"crypto/rand"
	goerrors "errors"
	"io"
	"math/big"
	"sync/atomic"

	"github.com/xtls/xray-core/common/dice"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/flightrecorder"
	"github.com/xtls/xray-core/common/mux"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/probe"
	"github.com/xtls/xray-core/common/retry"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/policy"
	routing_session "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/pipe"
	"google.golang.org/protobuf/proto"
)

func getStatCounter(v *core.Instance, tag string) (stats.Counter, stats.Counter) {
	var uplinkCounter stats.Counter
	var downlinkCounter stats.Counter

	policy := v.GetFeature(policy.ManagerType()).(policy.Manager)
	if len(tag) > 0 && policy.ForSystem().Stats.OutboundUplink {
		statsManager := v.GetFeature(stats.ManagerType()).(stats.Manager)
		name := "outbound>>>" + tag + ">>>traffic>>>uplink"
		c, _ := statsManager.GetOrRegisterCounter(name)
		if c != nil {
			uplinkCounter = c
		}
	}
	if len(tag) > 0 && policy.ForSystem().Stats.OutboundDownlink {
		statsManager := v.GetFeature(stats.ManagerType()).(stats.Manager)
		name := "outbound>>>" + tag + ">>>traffic>>>downlink"
		c, _ := statsManager.GetOrRegisterCounter(name)
		if c != nil {
			downlinkCounter = c
		}
	}

	return uplinkCounter, downlinkCounter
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
	tag             string
	senderSettings  *proxyman.SenderConfig
	streamSettings  *internet.MemoryStreamConfig
	proxyConfig     proto.Message
	proxy           proxy.Outbound
	mux             *mux.ClientManager
	xudp            *mux.ClientManager
	udp443          string
	remote          bool
	uplinkCounter   stats.Counter
	downlinkCounter stats.Counter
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
	"xray.proxy.blackhole.Config":       true,
	"xray.proxy.dns.Config":             true,
	"xray.proxy.loopback.Config":        true,
	"xray.proxy.wireguard.DeviceConfig": true,
}

// NewHandler creates a new Handler based on the given configuration.
func NewHandler(ctx context.Context, config *core.OutboundHandlerConfig) (outbound.Handler, error) {
	v := core.MustFromContext(ctx)
	uplinkCounter, downlinkCounter := getStatCounter(v, config.Tag)
	h := &Handler{
		tag:             config.Tag,
		uplinkCounter:   uplinkCounter,
		downlinkCounter: downlinkCounter,
	}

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
			mss, err := internet.ToMemoryStreamConfig(s.StreamSettings)
			if err != nil {
				return nil, errors.New("failed to parse stream settings").Base(err)
			}
			h.streamSettings = mss
		default:
			return nil, errors.New("settings is not SenderConfig")
		}
	}

	proxyConfig, err := config.ProxySettings.GetInstance()
	if err != nil {
		return nil, err
	}
	h.proxyConfig = proxyConfig
	h.remote = !localProxies[config.ProxySettings.GetType()]

	ctx = session.ContextWithFullHandler(ctx, h)

	if h.streamSettings != nil {
		ctx = session.ContextWithStreamSettings(ctx, h.streamSettings)
	}

	rawProxyHandler, err := common.CreateObject(ctx, proxyConfig)
	if err != nil {
		return nil, err
	}

	proxyHandler, ok := rawProxyHandler.(proxy.Outbound)
	if !ok {
		return nil, errors.New("not an outbound handler")
	}

	if h.senderSettings != nil && h.senderSettings.MultiplexSettings != nil {
		if config := h.senderSettings.MultiplexSettings; config.Enabled {
			if config.Concurrency < 0 {
				h.mux = &mux.ClientManager{Enabled: false}
			}
			if config.Concurrency == 0 {
				config.Concurrency = 8 // same as before
			}
			if config.Concurrency > 0 && config.Concurrency < 128 && h.streamSettings != nil && h.streamSettings.ProtocolName == "xdrive" {
				config.Concurrency = 128
			}
			if config.Concurrency > 0 {
				h.mux = &mux.ClientManager{
					Enabled: true,
					Picker: &mux.IncrementalWorkerPicker{
						Factory: &mux.DialingWorkerFactory{
							Proxy:  proxyHandler,
							Dialer: h,
							Strategy: mux.ClientStrategy{
								MaxConcurrency: uint32(config.Concurrency),
								MaxConnection:  1024,
							},
						},
					},
				}
			}
			if config.XudpConcurrency < 0 {
				h.xudp = &mux.ClientManager{Enabled: false}
			}
			if config.XudpConcurrency == 0 {
				h.xudp = nil // same as before
			}
			if config.XudpConcurrency > 0 {
				h.xudp = &mux.ClientManager{
					Enabled: true,
					Picker: &mux.IncrementalWorkerPicker{
						Factory: &mux.DialingWorkerFactory{
							Proxy:  proxyHandler,
							Dialer: h,
							Strategy: mux.ClientStrategy{
								MaxConcurrency: uint32(config.XudpConcurrency),
								MaxConnection:  1024,
							},
						},
					},
				}
			}
			h.udp443 = config.XudpProxyUDP443
		}
	}

	h.proxy = proxyHandler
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
	if h.streamSettings != nil && h.streamSettings.SocketSettings != nil &&
		h.streamSettings.SocketSettings.DomainStrategy != internet.DomainStrategy_AS_IS {
		return h.streamSettings.SocketSettings.DomainStrategy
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

// Dispatch implements proxy.Outbound.Dispatch.
func (h *Handler) Dispatch(ctx context.Context, link *transport.Link) {
	// Elarni: a connection given to the server is use of it, whatever its proxy dials with. TUIC,
	// WireGuard, ShadowQUIC and Hysteria open their own carriers: the account sees no bytes of
	// theirs, and would take a server that carries everything for one nobody uses.
	if health := h.health.Load(); health != nil {
		health.noteDispatch(ctx)
	}
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	content := session.ContentFromContext(ctx)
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
	if h.senderSettings != nil && h.senderSettings.TargetStrategy.HasStrategy() && ob.Target.Address.Family().IsDomain() && (content == nil || !content.SkipDNSResolve) {
		strategy := h.senderSettings.TargetStrategy
		if ob.Target.Network == net.Network_UDP && ob.OriginalTarget.Address != nil {
			strategy = strategy.GetDynamicStrategy(ob.OriginalTarget.Address.Family())
		}
		// The context carries this core's DNS; the process-wide one belongs to the last core started.
		ips, err := internet.LookupForIPContext(ctx, ob.Target.Address.Domain(), strategy, nil)
		if err != nil {
			if flightrecorder.Enabled() {
				probe.Emit(ctx, "outbound_dns", err, 0)
			}
			errors.LogInfoInner(ctx, err, "failed to resolve ip for target ", ob.Target.Address.Domain())
			if h.senderSettings.TargetStrategy.ForceIP() || dns.IsTerminalContextError(err) {
				err := errors.New("failed to resolve ip for target ", ob.Target.Address.Domain()).Base(err)
				session.SubmitOutboundErrorToOriginator(ctx, err)
				common.Interrupt(link.Writer)
				common.Interrupt(link.Reader)
				return
			}
		} else {
			unchangedDomain := ob.Target.Address.Domain()
			ob.Target.Address = net.IPAddress(ips[dice.Roll(len(ips))])
			errors.LogInfo(ctx, "target: ", unchangedDomain, " resolved to: ", ob.Target.Address.String())
		}
	}
	if ob.Target.Network == net.Network_UDP && ob.OriginalTarget.Address != nil && ob.OriginalTarget.Address != ob.Target.Address {
		link.Reader = &buf.EndpointOverrideReader{Reader: link.Reader, Dest: ob.Target.Address, OriginalDest: ob.OriginalTarget.Address}
		// Elarni: an inbound that notes its flow's route also maps replies back itself. Replies keep
		// their real address so that it can give each one the address the app sent to at its port: a
		// relabel by address alone would hide which port's service on that host answered.
		if flow := routing_session.FlowRouteFromContext(ctx); flow == nil || !ob.Target.Address.Family().IsIP() || !flow.Resolve(ob.Target.Address) {
			link.Writer = &buf.EndpointOverrideWriter{Writer: link.Writer, Dest: ob.Target.Address, OriginalDest: ob.OriginalTarget.Address}
		}
	}
	if _, large := h.proxy.(proxy.LargePacketCarrier); ob.Target.Network == net.Network_UDP && (!large || h.mux != nil) {
		// Standard peers accept datagrams up to buf.Size; larger ones would be
		// truncated, split, end the whole mux connection or crash an encoder.
		link.Reader = buf.NewPacketSizeLimitReader(link.Reader, buf.Size)
	}
	if h.mux != nil {
		test := func(err error) {
			if flightrecorder.Enabled() {
				probe.Emit(ctx, "outbound_mux_done", err, 0)
			}
			if err != nil {
				var outErr error = errors.New("failed to process mux outbound traffic").Base(err)
				if finalmask.LogicalDestination(h.UDPMasks()) {
					outErr = logicalError{msg: "failed to process mux outbound traffic", err: err}
				}
				session.SubmitOutboundErrorToOriginator(ctx, outErr)
				errors.LogInfo(ctx, outErr.Error())
				common.Interrupt(link.Writer)
				common.Interrupt(link.Reader)
			}
		}
		if ob.Target.Network == net.Network_UDP && ob.Target.Port == 443 {
			switch h.udp443 {
			case "reject":
				test(errors.New("XUDP rejected UDP/443 traffic"))
				return
			case "skip":
				goto out
			}
		}
		if h.xudp != nil && ob.Target.Network == net.Network_UDP {
			if !h.xudp.Enabled {
				goto out
			}
			test(h.xudp.Dispatch(ctx, link))
			return
		}
		if h.mux.Enabled {
			test(h.mux.Dispatch(ctx, link))
			return
		}
	}
out:
	err := h.proxy.Process(ctx, link, h)
	if flightrecorder.Enabled() {
		probe.Emit(ctx, "outbound_done", err, 0)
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
		if finalmask.LogicalDestination(h.UDPMasks()) {
			outErr = logicalError{msg: "failed to process outbound traffic", err: err}
		}
		session.SubmitOutboundErrorToOriginator(ctx, outErr)
		errors.LogInfo(ctx, outErr.Error())
		pipe.FailReply(ctx, link.Writer) // Elarni: what came before the failure is still read
	} else {
		if errC != nil && goerrors.Is(errC, io.ErrClosedPipe) {
			pipe.FailReply(ctx, link.Writer) // Elarni: what came before the failure is still read
		} else if errC != nil && goerrors.Is(errC, context.Canceled) {
			if c, ok := link.Writer.(interface{ Cancel() }); ok {
				c.Cancel()
			} else {
				common.Close(link.Writer)
			}
		} else {
			common.Close(link.Writer)
		}
	}
	common.Interrupt(link.Reader)
}

func (h *Handler) DestIpAddress() net.IP {
	return internet.DestIpAddress()
}

// HasPerFlowGateway reports whether this outbound's source address depends on individual flow metadata
// (e.g. sendThrough="origin" or "srcip"), making pre-connected pooling unsafe across flows.
func (h *Handler) HasPerFlowGateway() bool {
	if h.senderSettings == nil || h.senderSettings.Via == nil {
		return false
	}
	if h.streamSettings != nil && h.streamSettings.SocketSettings != nil && len(h.streamSettings.SocketSettings.DialerProxy) > 0 {
		return false
	}
	domain := h.senderSettings.Via.GetDomain()
	return domain == "origin" || domain == "srcip"
}

// Dial implements internet.Dialer.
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

	// Elarni: a watched handler notes each dial and counts the connection's bytes into its account.
	health := h.health.Load()
	probe := session.IsProbe(ctx)
	var dial uint64
	dialCtx, release := ctx, context.CancelFunc(nil)
	if health != nil {
		if !probe {
			// The failover ends a dial that waits in vain on a server it left (health.go).
			dialCtx, release = context.WithCancel(ctx)
		}
		dial = health.dialBegan(ctx, probe, release)
	}
	conn, err := internet.Dial(dialCtx, dest, h.streamSettings)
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
			return health.watch(ctx, conn, h.downlinkCounter, h.uplinkCounter, probe, release), nil
		}
		if release != nil {
			release()
		}
	}
	if err == nil && probe {
		raw := conn
		release := context.AfterFunc(ctx, func() { _ = raw.Close() })
		conn = &stat.CounterConnection{
			Connection:   raw,
			ReadCounter:  h.downlinkCounter,
			WriteCounter: h.uplinkCounter,
			Closed:       func() { release() },
		}
		return conn, nil
	}
	conn = h.getStatCouterConnection(conn)
	return conn, err
}

func (h *Handler) SetOutboundGateway(ctx context.Context, ob *session.Outbound) {
	if err := h.setOutboundGateway(ctx, ob); err != nil {
		errors.LogWarningInner(ctx, err, "failed to resolve outbound gateway")
	}
}

func (h *Handler) setOutboundGateway(ctx context.Context, ob *session.Outbound) error {
	if ob.Gateway == nil && h.senderSettings != nil && h.senderSettings.Via != nil &&
		(h.streamSettings == nil || h.streamSettings.SocketSettings == nil || len(h.streamSettings.SocketSettings.DialerProxy) == 0) {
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

func (h *Handler) getStatCouterConnection(conn stat.Connection) stat.Connection {
	if h.uplinkCounter != nil || h.downlinkCounter != nil {
		return &stat.CounterConnection{
			Connection:   conn,
			ReadCounter:  h.downlinkCounter,
			WriteCounter: h.uplinkCounter,
		}
	}
	return conn
}

// GetOutbound implements proxy.GetOutbound.
func (h *Handler) GetOutbound() proxy.Outbound {
	return h.proxy
}

// NextInbound is the inbound whose routing takes this outbound's traffic next, when its proxy is
// a loopback (Elarni: the dispatcher follows a route through it to the outbound it ends at).
func (h *Handler) NextInbound() (string, bool) {
	next, ok := h.proxy.(interface{ InboundTag() string })
	if !ok {
		return "", false
	}
	return next.InboundTag(), true
}

// LoopbackServer returns its proxy's server when the proxy is a SOCKS or HTTP client whose server
// is on this device (Elarni): routing does not send the program that serves it there.
func (h *Handler) LoopbackServer() (net.Destination, bool) {
	if client, ok := h.proxy.(interface {
		LoopbackServer() (net.Destination, bool)
	}); ok {
		return client.LoopbackServer()
	}
	return net.Destination{}, false
}

// Start implements common.Runnable.
func (h *Handler) Start() error {
	return nil
}

// Close implements common.Closable.
func (h *Handler) Close() error {
	common.Close(h.mux)
	common.Close(h.proxy)
	internet.ReleaseTransport(h.streamSettings)
	return nil
}

// UDPMasks returns the UDP masks of the handler's stream, which it owns while it lives (Elarni: the runtime
// metrics read the counts of its XDNS mask there).
func (h *Handler) UDPMasks() []finalmask.UDPMask {
	if h.streamSettings == nil || h.streamSettings.FinalMask == nil {
		return nil
	}
	return h.streamSettings.FinalMask.UDPMasks()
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
