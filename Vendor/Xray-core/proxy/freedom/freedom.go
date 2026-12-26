package freedom

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/crypto"
	"github.com/xtls/xray-core/common/dice"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/common/retry"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/utils"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/policy"
	routing_session "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

var (
	useSplice               atomic.Bool
	allNetworks             [8]bool
	defaultBlockPrivateRule *Firewall
	defaultBlockAllRule     *Firewall
)

var http403response = http.Response{
	StatusCode: 403,
	ProtoMajor: 1,
	ProtoMinor: 1,
	Header: http.Header{
		"Connection":    {"close"},
		"Cache-Control": {"max-age=3600, public"},
	},
}

func reloadEnvSettings() error {
	const defaultFlagValue = "NOT_DEFINED_AT_ALL"
	value := platform.NewEnvFlag(platform.UseFreedomSplice).GetValue(func() string { return defaultFlagValue })
	enabled := false
	switch value {
	case defaultFlagValue, "auto", "enable":
		enabled = true
	}
	useSplice.Store(enabled)
	return nil
}

func init() {
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		h := &Handler{}
		if streamSettings, ok := session.StreamSettingsFromContext(ctx).(*internet.MemoryStreamConfig); ok && streamSettings.SocketSettings != nil {
			h.resolveStrategy = streamSettings.SocketSettings.DomainStrategy
			h.usesDialerProxy = len(streamSettings.SocketSettings.DialerProxy) > 0
		}
		if err := core.RequireFeatures(ctx, func(pm policy.Manager) error {
			return h.Init(config.(*Config), pm)
		}); err != nil {
			return nil, err
		}
		return h, nil
	}))

	platform.RegisterEnvReload(reloadEnvSettings)

	for i := range allNetworks {
		allNetworks[i] = true
	}

	defaultBlockPrivateRule = &Firewall{
		action:   RuleAction_Block,
		network:  allNetworks,
		ip:       geodata.GetPrivateIPMatcher(),
		logLevel: log.Severity_Warning.Enum(),
	}

	defaultBlockAllRule = &Firewall{
		action:   RuleAction_Block,
		network:  allNetworks,
		logLevel: log.Severity_Warning.Enum(),
	}
}

type Firewall struct {
	action   RuleAction
	network  [8]bool
	port     net.MemoryPortList
	ip       geodata.IPMatcher
	delay    *Range
	logLevel *log.Severity
	reply    []byte
}

// Handler handles Freedom connections.
type Handler struct {
	policyManager   policy.Manager
	config          *Config
	firewall        []*Firewall
	resolveStrategy internet.DomainStrategy
	usesDialerProxy bool
}

func buildRule(config *FirewallConfig) (*Firewall, error) {
	rule := &Firewall{
		action:   config.GetAction(),
		delay:    config.GetDelay(),
		logLevel: config.LogLevel,
	}

	if config.Reply != nil {
		switch config.Reply.Type {
		case "", "none":
		case "http":
			var data bytes.Buffer
			common.Must(http403response.Write(&data))
			rule.reply = data.Bytes()
		case "custom":
			rule.reply = config.Reply.CustomResponseData
		default:
			return nil, errors.New("unknown firewall reply: " + config.Reply.Type)
		}
	}

	if len(config.Networks) == 0 {
		rule.network = allNetworks
	} else {
		for _, network := range config.Networks {
			rule.network[int(network)] = true
		}
	}

	if config.PortList != nil {
		rule.port = net.PortListFromProto(config.PortList)
	}

	if len(config.Ip) > 0 {
		matcher, err := geodata.IPReg.BuildIPMatcher(config.Ip)
		if err != nil {
			return nil, err
		}
		rule.ip = matcher
	}

	return rule, nil
}

func (r *Firewall) matchNetwork(network net.Network) bool {
	return r.network[int(network)]
}

func (r *Firewall) matchPort(port net.Port) bool {
	if len(r.port) == 0 {
		return true
	}
	return r.port.Contains(port)
}

func (r *Firewall) matchIP(addr net.Address) bool {
	if r.ip == nil {
		return true
	}
	return addr != nil && addr.Family().IsIP() && r.ip.Match(addr.IP())
}

func (r *Firewall) Apply(network net.Network, address net.Address, port net.Port) bool {
	if !r.matchNetwork(network) {
		return false
	}
	if !r.matchPort(port) {
		return false
	}
	return r.matchIP(address)
}

func getDefaultRule(inbound *session.Inbound) *Firewall {
	if inbound == nil {
		return nil
	}
	switch inbound.Name {
	case "vless-reverse":
		return defaultBlockAllRule
	case "vless", "vmess", "trojan", "hysteria", "wireguard", "masque":
		return defaultBlockPrivateRule
	default:
		if strings.HasPrefix(inbound.Name, "shadowsocks") {
			return defaultBlockPrivateRule
		}
	}
	return nil
}

func (h *Handler) matchRule(network net.Network, address net.Address, port net.Port, defaultRule *Firewall) *Firewall {
	for _, rule := range h.firewall {
		if rule.Apply(network, address, port) {
			return rule
		}
	}
	if defaultRule != nil && defaultRule.Apply(network, address, port) {
		return defaultRule
	}
	return nil
}

// Init initializes the Handler with necessary parameters.
func (h *Handler) Init(config *Config, pm policy.Manager) error {
	h.config = config
	h.policyManager = pm
	if h.usesDialerProxy { // freedom is not the final outbound, firewall does not apply
		if len(config.Firewall) > 0 {
			errors.LogWarning(context.Background(), `The "firewall" setting is ignored when "sockopt.dialerProxy" is set, since freedom is not the final outbound.`)
		}
		return nil
	}
	h.firewall = make([]*Firewall, 0, len(config.Firewall))
	for _, rc := range config.Firewall {
		rule, err := buildRule(rc)
		if err != nil {
			return errors.New("failed to build firewall rule").Base(err)
		}
		h.firewall = append(h.firewall, rule)
	}
	return nil
}

// Blocks reports whether the first firewall rule blocks everything (Elarni): nothing leaves then, as with the
// blackhole outbound, which is this since upstream merged the two.
func (h *Handler) Blocks() bool {
	if h.usesDialerProxy || len(h.firewall) == 0 {
		return false
	}
	rule := h.firewall[0]
	return rule.action == RuleAction_Block && rule.network == allNetworks && len(rule.port) == 0 && rule.ip == nil
}

func (h *Handler) policy() policy.Session {
	p := h.policyManager.ForLevel(h.config.UserLevel)
	return p
}

func (r *Firewall) blockDuration() time.Duration {
	min := uint64(30)
	max := uint64(90)
	if r.delay != nil {
		min = r.delay.Min
		max = r.delay.Max
	}
	span := max - min
	if max < min {
		span = min - max
	}
	return time.Duration(min+uint64(dice.Roll(int(span+1)))) * time.Second
}

// hostsAddress returns one of the IPs the core's static hosts record for domain.
// AsIs dials names through the system resolver, which cannot see those hosts.
func hostsAddress(ctx context.Context, domain string) net.Address {
	if ips := internet.LookupHostsContext(ctx, domain); len(ips) > 0 {
		return net.IPAddress(ips[dice.Roll(len(ips))])
	}
	return nil
}

func (r *Firewall) log(ctx context.Context, msg ...interface{}) {
	level := log.Severity_Info
	if r.logLevel != nil {
		level = *r.logLevel
	}
	switch level {
	case log.Severity_Debug:
		errors.LogDebug(ctx, msg...)
	case log.Severity_Info:
		errors.LogInfo(ctx, msg...)
	case log.Severity_Warning:
		errors.LogWarning(ctx, msg...)
	case log.Severity_Error:
		errors.LogError(ctx, msg...)
	}
}

// replyDelay lets a configured reply flush before the connection ends. A var so tests can shorten it.
var replyDelay = time.Second

func (h *Handler) blackhole(ctx context.Context, input buf.Reader, output buf.Writer, rule *Firewall, dest *net.Destination) error {
	delay := rule.blockDuration()
	rule.log(ctx, "target blocked by a firewall rule: ", *dest, ", blackholing connection for ", delay)
	defer common.Close(output)
	if len(rule.reply) > 0 {
		mbc := buf.MultiBufferContainer{}
		common.Must2(mbc.Write(rule.reply))
		output.WriteMultiBuffer(mbc.MultiBuffer)
		// Wait a little here to make sure the reply is sent to client.
		select {
		case <-ctx.Done():
		case <-time.After(replyDelay):
		}
	}
	// Elarni: without a delay an outbound that only blocks does what the blackhole outbound did. The connection ends
	// at once and cleanly, and a UDP flow is swallowed until it falls silent: ended at once, it would start again
	// with each datagram.
	sink := delay == 0 && h.Blocks()
	if sink && dest.Network == net.Network_UDP {
		silent, cancel := context.WithCancel(ctx)
		timer := signal.CancelAfterInactivity(silent, cancel, time.Duration(30+dice.Roll(61))*time.Second)
		defer timer.SetTimeout(0)
		go func() {
			defer cancel()
			_ = buf.Copy(input, buf.Discard, buf.UpdateActivity(timer))
		}()
		<-silent.Done()
		common.Interrupt(input)
		return nil
	}
	done := make(chan struct{})
	go func() { // a DispatchLink inbound's reader ignores Interrupt, so don't wait for this copy
		_ = buf.Copy(input, buf.Discard)
		close(done)
	}()
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-done:
	case <-ctx.Done():
		common.Interrupt(input)
		common.Interrupt(output)
	case <-timer.C:
		common.Interrupt(input)
		if !sink && len(rule.reply) == 0 { // Elarni: a reply came whole, so it ends with a FIN, not a reset
			common.Interrupt(output)
		}
		rule.log(ctx, "closed blackholed connection to blocked target: ", *dest)
	}
	return nil
}

func isValidAddress(addr *net.IPOrDomain) bool {
	if addr == nil {
		return false
	}

	a := addr.AsAddress()
	return a != net.AnyIP && a != net.AnyIPv6
}

// Process implements proxy.Outbound.
// CarriesLargePackets implements proxy.LargePacketCarrier.
func (h *Handler) CarriesLargePackets() {}

func (h *Handler) Process(ctx context.Context, link *transport.Link, dialer internet.Dialer) error {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return errors.New("target not specified.")
	}
	ob.Name = "freedom"
	ob.CanSpliceCopy = 1

	if h.Blocks() {
		return h.blackhole(ctx, link.Reader, link.Writer, h.firewall[0], &ob.Target)
	}
	inbound := session.InboundFromContext(ctx)
	var defaultRule *Firewall
	if !h.usesDialerProxy { // freedom is not the final outbound, firewall does not apply (and the domain is not resolved)
		defaultRule = getDefaultRule(inbound)
	}

	destination := ob.Target
	origTargetAddr := ob.OriginalTarget.Address
	if origTargetAddr == nil {
		origTargetAddr = ob.Target.Address
	}
	dialer.SetOutboundGateway(ctx, ob)
	outGateway := ob.Gateway
	UDPOverride := net.UDPDestination(nil, 0)
	if h.config.DestinationOverride != nil {
		server := h.config.DestinationOverride.Server
		if isValidAddress(server.Address) {
			destination.Address = server.Address.AsAddress()
			UDPOverride.Address = destination.Address
		}
		if server.Port != 0 {
			destination.Port = net.Port(server.Port)
			UDPOverride.Port = destination.Port
		}
	}

	// Elarni: Go takes an empty name for this machine and gives it no IP, which the packet writer would read.
	if destination.Address.Family().IsDomain() && destination.Address.Domain() == "" {
		return errors.New("target has an empty name")
	}
	if h.resolveStrategy.HasStrategy() && session.SkipDNSResolveFromContext(ctx) {
		errors.LogInfo(ctx, "DNS-origin connection to ", destination, " may recursively resolve with sockopt.domainStrategy ", h.resolveStrategy)
	}

	input := link.Reader
	output := link.Writer

	var conn stat.Connection
	var blockedDest *net.Destination
	var blockedRule *Firewall
	err := retry.ExponentialBackoff(5, 100).OnContext(ctx, func() error {
		dialDest := destination
		if !h.resolveStrategy.HasStrategy() && !h.usesDialerProxy && dialDest.Address.Family().IsDomain() {
			if ip := hostsAddress(ctx, dialDest.Address.Domain()); ip != nil {
				dialDest.Address = ip
				errors.LogInfo(ctx, "dialing to static host ", dialDest)
			}
		}
		if dialDest.Address.Family().IsDomain() {
			if defaultRule != nil || len(h.firewall) > 0 {
				if strategy := h.resolveStrategy; strategy.HasStrategy() {
					ips, err := internet.LookupForIPContext(ctx, dialDest.Address.Domain(), strategy, outGateway)
					if err != nil { // non-force may still dial with system DNS
						errors.LogInfoInner(ctx, err, "failed to get IP address for domain ", dialDest.Address.Domain())
						if dns.IsTerminalContextError(err) {
							return err
						}
						if strategy.ForceIP() {
							return retry.Again(err) // retry
						}
					}
					for _, ip := range ips {
						if addr := net.IPAddress(ip); addr != nil {
							if rule := h.matchRule(dialDest.Network, addr, dialDest.Port, defaultRule); rule != nil && rule.action == RuleAction_Block {
								d := dialDest
								d.Address = addr
								blockedDest = &d
								blockedRule = rule
								return nil
							}
						}
					}
				} else {
					addrs, err := net.DefaultResolver.LookupIPAddr(ctx, dialDest.Address.Domain())
					if err != nil { // dialer may retry DNS
						errors.LogInfoInner(ctx, err, "failed to get IP address for domain ", dialDest.Address.Domain())
					}
					for _, addr := range addrs {
						if ipAddr := net.IPAddress(addr.IP); ipAddr != nil {
							if rule := h.matchRule(dialDest.Network, ipAddr, dialDest.Port, defaultRule); rule != nil && rule.action == RuleAction_Block {
								d := dialDest
								d.Address = ipAddr
								blockedDest = &d
								blockedRule = rule
								return nil
							}
						}
					}
				}
			}
		} else {
			if rule := h.matchRule(dialDest.Network, dialDest.Address, dialDest.Port, defaultRule); rule != nil && rule.action == RuleAction_Block {
				d := dialDest
				blockedDest = &d
				blockedRule = rule
				return nil
			}
		}

		rawConn, err := dialer.Dial(ctx, dialDest)
		if err != nil {
			if dns.IsTerminalContextError(err) {
				return err
			}
			// A TUN flow keeps its IPv6 destination under route-only sniffing; on a
			// host without IPv6 the app already has a connection, so retry the
			// sniffed domain over IPv4 instead of resetting it, when the domain is a
			// name of that destination (this core's DNS gave the app the address for
			// it): one an app sends can belong to another host (a TLS hello naming a
			// decoy site), which the retry would then connect to.
			// A redirect's address (UDPOverride's too) stays the only destination.
			if dialDest.Network == net.Network_TCP && dialDest.Address.Family().IsIPv6() && UDPOverride.Address == nil && ob.RouteTarget.Address != nil && ob.RouteTarget.Address.Family().IsDomain() &&
				internet.SniffedNameIs(ctx, ob.RouteTarget.Address.Domain(), dialDest.Address.IP()) {
				if ips, lookupErr := internet.LookupForIPContext(ctx, ob.RouteTarget.Address.Domain(), internet.DomainStrategy_USE_IP4, outGateway); lookupErr == nil {
					destination.Address = net.IPAddress(ips[dice.Roll(len(ips))])
					errors.LogInfo(ctx, "IPv6 dial failed, retrying ", ob.RouteTarget.Address, " at ", destination.Address)
					return retry.Again(err) // even a timed-out or refused IPv6 dial
				} else if dns.IsTerminalContextError(lookupErr) {
					return lookupErr
				}
			}
			return err
		}

		conn = rawConn
		return nil
	})
	if err != nil {
		return errors.New("failed to open connection to ", destination).Base(err)
	}
	if blockedDest != nil {
		return h.blackhole(ctx, input, output, blockedRule, blockedDest)
	}
	if destination.Address.Family().IsDomain() && (defaultRule != nil || len(h.firewall) > 0) {
		// pre-check may fail or dialer may select another IP
		remoteDest := net.DestinationFromAddr(conn.RemoteAddr())
		if rule := h.matchRule(remoteDest.Network, remoteDest.Address, remoteDest.Port, defaultRule); rule != nil && rule.action == RuleAction_Block {
			conn.Close()
			return h.blackhole(ctx, input, output, rule, &remoteDest)
		}
	}

	defer conn.Close()
	errors.LogInfo(ctx, "connection opened to ", destination, ", local endpoint ", conn.LocalAddr(), ", remote endpoint ", conn.RemoteAddr())

	var newCtx context.Context
	var newCancel context.CancelFunc
	if session.TimeoutOnlyFromContext(ctx) {
		newCtx, newCancel = context.WithCancel(context.Background())
	}

	plcy := h.policy()
	ctx, cancel := context.WithCancel(ctx)
	timer := signal.CancelAfterInactivity(ctx, func() {
		cancel()
		if newCancel != nil {
			newCancel()
		}
	}, plcy.Timeouts.ConnectionIdle)

	exchange := proxy.NewExchange(ctx, timer, plcy.Timeouts, ob.Target)
	requestDone := func() error {
		var writer buf.Writer
		if destination.Network == net.Network_TCP {
			if h.config.Fragment != nil {
				errors.LogDebug(ctx, "FRAGMENT", h.config.Fragment.PacketsFrom, h.config.Fragment.PacketsTo, h.config.Fragment.LengthMin, h.config.Fragment.LengthMax,
					h.config.Fragment.IntervalMin, h.config.Fragment.IntervalMax, h.config.Fragment.MaxSplitMin, h.config.Fragment.MaxSplitMax)
				writer = buf.NewWriter(&FragmentWriter{
					fragment: h.config.Fragment,
					writer:   conn,
				})
			} else {
				writer = buf.NewWriter(conn)
			}
		} else {
			writer = NewPacketWriter(ctx, conn, h, defaultRule, UDPOverride, destination, outGateway)
			if h.config.Noises != nil {
				errors.LogDebug(ctx, "NOISE", h.config.Noises)
				writer = &NoisePacketWriter{
					Writer:      writer,
					noises:      h.config.Noises,
					firstWrite:  true,
					UDPOverride: UDPOverride,
					remoteAddr:  net.DestinationFromAddr(conn.RemoteAddr()).Address,
				}
			}
		}

		if err := buf.Copy(input, writer, buf.UpdateActivity(timer)); err != nil {
			return errors.New("failed to process request").Base(err)
		}

		return nil
	}

	// Elarni: read before ctx may become newCtx, which does not carry the values of Process's.
	flow := routing_session.FlowRouteFromContext(ctx)
	responseDone := func() error {
		if destination.Network == net.Network_TCP && useSplice.Load() && proxy.IsRAWTransportWithoutSecurity(conn) { // it would be tls conn in special use case of MITM, we need to let link handle traffic
			var writeConn net.Conn
			var inTimer *signal.ActivityTimer
			if inbound := session.InboundFromContext(ctx); inbound != nil && inbound.Conn != nil {
				writeConn = inbound.Conn
				inTimer = inbound.Timer
			}
			return proxy.CopyRawConnIfExist(ctx, conn, writeConn, link.Writer, timer, inTimer)
		}
		var reader buf.Reader
		if destination.Network == net.Network_TCP {
			reader = buf.NewReader(conn)
		} else {
			reader = NewPacketReader(conn, h, defaultRule, UDPOverride, destination)
			// Elarni: the inbound that noted its flow's route maps replies back itself, by address and
			// port. Relabelling every reply from the dialed host to the name would hide which port's
			// service on that host answered.
			if packets, ok := reader.(*PacketReader); ok && destination.Address.Family().IsDomain() && flow != nil &&
				packets.InitChangedAddr != nil && packets.InitChangedAddr.Family().IsIP() && flow.Resolve(packets.InitChangedAddr) {
				packets.InitUnchangedAddr = packets.InitChangedAddr
			}
		}
		if err := buf.Copy(reader, output, buf.UpdateActivity(timer)); err != nil {
			return errors.New("failed to process response").Base(err)
		}
		return nil
	}

	if newCtx != nil {
		ctx = newCtx
	}

	if err := exchange.Run(ctx, output, requestDone, responseDone); err != nil {
		return errors.New("connection ends").Base(err)
	}

	return nil
}

func NewPacketReader(conn net.Conn, h *Handler, defaultRule *Firewall, UDPOverride net.Destination, DialDest net.Destination) buf.Reader {
	iConn := conn
	statConn, ok := iConn.(*stat.CounterConnection)
	if ok {
		iConn = statConn.Connection
	}
	var counter stats.Counter
	if statConn != nil {
		counter = statConn.ReadCounter
	}
	if c, ok := iConn.(*net.PacketConnWrapper); ok {
		isOverridden := false
		if UDPOverride.Address != nil || UDPOverride.Port != 0 {
			isOverridden = true
		}

		return &PacketReader{
			PacketConnWrapper: c,
			Counter:           counter,
			Handler:           h,
			DefaultRule:       defaultRule,
			IsOverridden:      isOverridden,
			InitUnchangedAddr: DialDest.Address,
			InitChangedAddr:   net.DestinationFromAddr(conn.RemoteAddr()).Address,
		}
	}
	return &buf.PacketReader{Reader: conn}
}

type PacketReader struct {
	*net.PacketConnWrapper
	stats.Counter
	Handler           *Handler
	DefaultRule       *Firewall
	IsOverridden      bool
	InitUnchangedAddr net.Address
	InitChangedAddr   net.Address
	scratch           []byte
}

func (r *PacketReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	for {
		// Each datagram gets a buffer of its own size, so queued small datagrams do
		// not each pin a UDPSize allocation and a waiting flow holds none.
		b, d, err := buf.ReadPacketFrom(r.PacketConnWrapper.PacketConn, &r.scratch)
		if err != nil {
			return nil, err
		}
		n := b.Len()
		udpAddr := d.(*net.UDPAddr)
		sourceAddr := net.IPAddress(udpAddr.IP)
		if rule := r.Handler.matchRule(net.Network_UDP, sourceAddr, net.Port(udpAddr.Port), r.DefaultRule); rule != nil && rule.action == RuleAction_Block {
			b.Release()
			continue
		}

		// if udp dest addr is changed, we are unable to get the correct src addr
		// so we don't attach src info to udp packet, break cone behavior, assuming the dial dest is the expected scr addr
		if !r.IsOverridden {
			if r.InitChangedAddr == sourceAddr {
				sourceAddr = r.InitUnchangedAddr
			}
			b.UDP = &net.Destination{
				Address: sourceAddr,
				Port:    net.Port(udpAddr.Port),
				Network: net.Network_UDP,
			}
		}
		if r.Counter != nil {
			r.Counter.Add(int64(n))
		}
		return buf.MultiBuffer{b}, nil
	}
}

// DialDest means the dial target used in the dialer when creating conn
func NewPacketWriter(ctx context.Context, conn net.Conn, h *Handler, defaultRule *Firewall, UDPOverride net.Destination, DialDest net.Destination, outGateway net.Address) buf.Writer {
	iConn := conn
	statConn, ok := iConn.(*stat.CounterConnection)
	if ok {
		iConn = statConn.Connection
	}
	var counter stats.Counter
	if statConn != nil {
		counter = statConn.WriteCounter
	}
	if c, ok := iConn.(*net.PacketConnWrapper); ok {
		// If DialDest is a domain, it will be resolved in dialer
		// check this behavior and add it to map
		resolvedUDPAddr := &utils.TypedSyncMap[string, net.Address]{}
		if DialDest.Address.Family().IsDomain() {
			resolvedUDPAddr.Store(DialDest.Address.Domain(), net.DestinationFromAddr(conn.RemoteAddr()).Address)
		}
		return &PacketWriter{
			ctx:               ctx,
			PacketConnWrapper: c,
			Counter:           counter,
			Handler:           h,
			DefaultRule:       defaultRule,
			UDPOverride:       UDPOverride,
			ResolvedUDPAddr:   resolvedUDPAddr,
			OutGateway:        outGateway,
		}
	}
	return &buf.SequentialWriter{Writer: conn}
}

type PacketWriter struct {
	ctx context.Context
	*net.PacketConnWrapper
	stats.Counter
	*Handler
	DefaultRule *Firewall
	UDPOverride net.Destination

	// Dest of udp packets might be a domain, we will resolve them to IP
	// But resolver will return a random one if the domain has many IPs
	// Resulting in these packets being sent to many different IPs randomly
	// So, cache and keep the resolve result
	ResolvedUDPAddr *utils.TypedSyncMap[string, net.Address]
	OutGateway      net.Address
}

func (w *PacketWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	for {
		mb2, b := buf.SplitFirst(mb)
		mb = mb2
		if b == nil {
			break
		}
		var n int
		var err error
		if b.UDP != nil {
			if w.UDPOverride.Address != nil {
				b.UDP.Address = w.UDPOverride.Address
			}
			if w.UDPOverride.Port != 0 {
				b.UDP.Port = w.UDPOverride.Port
			}
			if b.UDP.Address.Family().IsDomain() {
				if ip, ok := w.ResolvedUDPAddr.Load(b.UDP.Address.Domain()); ok {
					b.UDP.Address = ip
				} else {
					shouldUseSystemResolver := true
					if strategy := w.Handler.resolveStrategy; strategy.HasStrategy() {
						ips, err := internet.LookupForIPContext(w.ctx, b.UDP.Address.Domain(), strategy, w.OutGateway)
						if err != nil {
							// drop packet if resolve failed when forceIP or on terminal F5 context error
							if strategy.ForceIP() || dns.IsTerminalContextError(err) {
								b.Release()
								continue
							}
						} else {
							ip = net.IPAddress(ips[dice.Roll(len(ips))])
							shouldUseSystemResolver = false
						}
					}
					if shouldUseSystemResolver {
						ip = hostsAddress(w.ctx, b.UDP.Address.Domain())
						shouldUseSystemResolver = ip == nil
					}
					if shouldUseSystemResolver {
						udpAddr, err := net.ResolveUDPAddr("udp", b.UDP.NetAddr())
						if err != nil {
							b.Release()
							continue
						} else {
							ip = net.IPAddress(udpAddr.IP)
						}
					}
					if ip != nil {
						b.UDP.Address, _ = w.ResolvedUDPAddr.LoadOrStore(b.UDP.Address.Domain(), ip)
					}
				}
			}
			if rule := w.matchRule(net.Network_UDP, b.UDP.Address, b.UDP.Port, w.DefaultRule); rule != nil && rule.action == RuleAction_Block {
				b.Release()
				continue
			}
			destAddr := b.UDP.RawNetAddr()
			if destAddr == nil {
				b.Release()
				continue
			}
			n, err = w.PacketConnWrapper.WriteTo(b.Bytes(), destAddr)
		} else {
			n, err = w.PacketConnWrapper.Write(b.Bytes())
		}
		b.Release()
		if err != nil {
			buf.ReleaseMulti(mb)
			return err
		}
		if w.Counter != nil {
			w.Counter.Add(int64(n))
		}
	}
	return nil
}

type NoisePacketWriter struct {
	buf.Writer
	noises      []*Noise
	firstWrite  bool
	UDPOverride net.Destination
	remoteAddr  net.Address
}

// MultiBuffer writer with Noise before first packet
func (w *NoisePacketWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if w.firstWrite {
		w.firstWrite = false
		// Do not send Noise for dns requests(just to be safe)
		if w.UDPOverride.Port == 53 {
			return w.Writer.WriteMultiBuffer(mb)
		}
		var noise []byte
		var err error
		if w.remoteAddr.Family().IsDomain() {
			panic("impossible, remoteAddr is always IP")
		}
		for _, n := range w.noises {
			switch n.ApplyTo {
			case "ipv4":
				if w.remoteAddr.Family().IsIPv6() {
					continue
				}
			case "ipv6":
				if w.remoteAddr.Family().IsIPv4() {
					continue
				}
			case "ip":
			default:
				panic("unreachable, applyTo is ip/ipv4/ipv6")
			}
			// User input string or base64 encoded string or hex string
			if n.Packet != nil {
				noise = n.Packet
			} else {
				// Random noise
				noise, err = GenerateRandomBytes(crypto.RandBetween(int64(n.LengthMin),
					int64(n.LengthMax)))
			}
			if err != nil {
				return err
			}
			if len(noise) == 0 {
				continue
			}
			err = w.Writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(noise)})
			if err != nil {
				return err
			}

			if n.DelayMin != 0 || n.DelayMax != 0 {
				if d := crypto.RandBetween(int64(n.DelayMin), int64(n.DelayMax)); d > 0 {
					time.Sleep(time.Duration(d) * time.Millisecond)
				}
			}
		}

	}
	return w.Writer.WriteMultiBuffer(mb)
}

type FragmentWriter struct {
	fragment *Fragment
	writer   io.Writer
	count    uint64
}

func (f *FragmentWriter) Write(b []byte) (int, error) {
	f.count++

	if f.fragment.PacketsFrom == 0 && f.fragment.PacketsTo == 1 {
		if f.count != 1 || len(b) <= 5 || b[0] != 22 {
			return f.writer.Write(b)
		}
		recordLen := 5 + ((int(b[3]) << 8) | int(b[4]))
		if len(b) < recordLen { // maybe already fragmented somehow
			return f.writer.Write(b)
		}
		data := b[5:recordLen]
		if len(data) == 0 {
			return f.writer.Write(b)
		}
		buff := make([]byte, 2048)
		var hello []byte
		maxSplit := crypto.RandBetween(int64(f.fragment.MaxSplitMin), int64(f.fragment.MaxSplitMax))
		var splitNum int64
		for from := 0; ; {
			step := int(crypto.RandBetween(int64(f.fragment.LengthMin), int64(f.fragment.LengthMax)))
			splitNum++
			var to int
			if step <= 0 || from+step > len(data) || (maxSplit > 0 && splitNum >= maxSplit) {
				to = len(data)
			} else {
				to = from + step
			}
			l := to - from
			if 5+l > len(buff) {
				buff = make([]byte, 5+l)
			}
			copy(buff[:3], b)
			copy(buff[5:], data[from:to])
			from = to
			buff[3] = byte(l >> 8)
			buff[4] = byte(l)
			if f.fragment.IntervalMax <= 0 { // combine fragmented tlshello if interval is 0
				hello = append(hello, buff[:5+l]...)
			} else {
				_, err := f.writer.Write(buff[:5+l])
				if d := crypto.RandBetween(int64(f.fragment.IntervalMin), int64(f.fragment.IntervalMax)); d > 0 {
					time.Sleep(time.Duration(d) * time.Millisecond)
				}
				if err != nil {
					return 0, err
				}
			}
			if from == len(data) {
				if len(hello) > 0 {
					_, err := f.writer.Write(hello)
					if err != nil {
						return 0, err
					}
				}
				if len(b) > recordLen {
					n, err := f.writer.Write(b[recordLen:])
					if err != nil {
						return recordLen + n, err
					}
				}
				return len(b), nil
			}
		}
	}

	if len(b) == 0 || (f.fragment.PacketsFrom != 0 && (f.count < f.fragment.PacketsFrom || f.count > f.fragment.PacketsTo)) {
		return f.writer.Write(b)
	}
	maxSplit := crypto.RandBetween(int64(f.fragment.MaxSplitMin), int64(f.fragment.MaxSplitMax))
	var splitNum int64
	for from := 0; ; {
		step := int(crypto.RandBetween(int64(f.fragment.LengthMin), int64(f.fragment.LengthMax)))
		splitNum++
		var to int
		if step <= 0 || from+step > len(b) || (maxSplit > 0 && splitNum >= maxSplit) {
			to = len(b)
		} else {
			to = from + step
		}
		n, err := f.writer.Write(b[from:to])
		from += n
		if err != nil {
			return from, err
		}
		if d := crypto.RandBetween(int64(f.fragment.IntervalMin), int64(f.fragment.IntervalMax)); d > 0 {
			time.Sleep(time.Duration(d) * time.Millisecond)
		}
		if from >= len(b) {
			return from, nil
		}
	}
}

const maxFreedomNoiseBytes = 65535

func GenerateRandomBytes(n int64) ([]byte, error) {
	if n <= 0 {
		return nil, nil
	}
	if n > maxFreedomNoiseBytes {
		n = maxFreedomNoiseBytes
	}
	b := make([]byte, n)
	_, err := rand.Read(b)
	// Note that err == nil only if we read len(b) bytes.
	if err != nil {
		return nil, err
	}

	return b, nil
}
