package internet

import (
	"context"
	"fmt"
	gonet "net"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/dice"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/pipe"
	"google.golang.org/protobuf/proto"
)

// Dialer is the interface for dialing outbound connections.
type Dialer interface {
	// Dial dials a system connection to the given destination.
	Dial(ctx context.Context, destination net.Destination) (stat.Connection, error)

	// DestIpAddress returns the ip of proxy server. It is useful in case of Android client, which prepare an IP before proxy connection is established
	DestIpAddress() net.IP

	// SetOutboundGateway set outbound gateway
	SetOutboundGateway(ctx context.Context, ob *session.Outbound)
}

// dialFunc is an interface to dial network connection to a specific destination.
type dialFunc func(ctx context.Context, dest net.Destination, streamSettings *MemoryStreamConfig) (stat.Connection, error)

var transportDialerCache = make(map[string]dialFunc)

// RegisterTransportDialer registers a Dialer with given name.
func RegisterTransportDialer(protocol string, dialer dialFunc) error {
	if _, found := transportDialerCache[protocol]; found {
		return errors.New(protocol, " dialer already registered")
	}
	transportDialerCache[protocol] = dialer
	return nil
}

var transportReleaserCache = make(map[string]func(*MemoryStreamConfig))

// RegisterTransportReleaser registers how a transport closes the connections it keeps for one stream config.
func RegisterTransportReleaser(protocol string, release func(*MemoryStreamConfig)) error {
	if _, found := transportReleaserCache[protocol]; found {
		return errors.New(protocol, " releaser already registered")
	}
	transportReleaserCache[protocol] = release
	return nil
}

// ReleaseTransport closes the connections the transport keeps for streamSettings, including ones in use.
// Call it once nothing dials with streamSettings any more.
func ReleaseTransport(streamSettings *MemoryStreamConfig) {
	if streamSettings == nil {
		return
	}
	if release := transportReleaserCache[streamSettings.ProtocolName]; release != nil {
		release(streamSettings)
	}
}

// Dial dials a internet connection towards the given destination.
func Dial(ctx context.Context, dest net.Destination, streamSettings *MemoryStreamConfig) (stat.Connection, error) {
	if dest.Network == net.Network_TCP {
		if streamSettings == nil {
			s, err := ToMemoryStreamConfig(nil)
			if err != nil {
				return nil, errors.New("failed to create default stream settings").Base(err)
			}
			streamSettings = s
		}

		protocol := streamSettings.ProtocolName
		dialer := transportDialerCache[protocol]
		if dialer == nil {
			return nil, errors.New(protocol, " dialer not registered")
		}
		return dialer(ctx, dest, streamSettings)
	}

	if dest.Network == net.Network_UDP {
		udpDialer := transportDialerCache["udp"]
		if udpDialer == nil {
			return nil, errors.New("UDP dialer not registered")
		}
		return udpDialer(ctx, dest, streamSettings)
	}

	return nil, errors.New("unknown network ", dest.Network)
}

// DestIpAddress returns the ip of proxy server. It is useful in case of Android client, which prepare an IP before proxy connection is established
func DestIpAddress() net.IP {
	return effectiveSystemDialer.DestIpAddress()
}

var (
	systemFeaturesMu sync.RWMutex
	dnsClient        dns.Client
	obm              outbound.Manager
)

func LookupForIP(domain string, strategy DomainStrategy, localAddr net.Address) ([]net.IP, error) {
	return LookupForIPContext(context.Background(), domain, strategy, localAddr)
}

type systemFeaturesKey struct{}

// Each core supplies its own features, including on detached transport contexts.
func ContextWithSystemDialerFeatures(ctx context.Context, features func() (dns.Client, outbound.Manager)) context.Context {
	return context.WithValue(ctx, systemFeaturesKey{}, features)
}

// SystemDialerFeatures returns the features ctx carries, for dialers that must
// not keep ctx itself. It is nil when ctx has none.
func SystemDialerFeatures(ctx context.Context) func() (dns.Client, outbound.Manager) {
	features, _ := ctx.Value(systemFeaturesKey{}).(func() (dns.Client, outbound.Manager))
	return features
}

func systemDialerFeatures(ctx context.Context) (dns.Client, outbound.Manager) {
	if ctx != nil {
		if features, ok := ctx.Value(systemFeaturesKey{}).(func() (dns.Client, outbound.Manager)); ok {
			client, manager := features()
			// Elarni: a flow asks the DNS it began with, also when its outbound dials after the
			// tunnel has moved to a server with another (features/dns/flow.go).
			return dns.FlowClient(ctx, client), manager
		}
	}
	systemFeaturesMu.RLock()
	defer systemFeaturesMu.RUnlock()
	return dns.FlowClient(ctx, dnsClient), obm
}

func lookupIPForContext(ctx context.Context, dnsClient dns.Client, domain string, option dns.IPOption) ([]net.IP, uint32, error) {
	if cc, ok := dnsClient.(dns.ContextClient); ok {
		return cc.LookupIPContext(ctx, domain, option)
	}
	return dnsClient.LookupIP(domain, option)
}

func LookupForIPContext(ctx context.Context, domain string, strategy DomainStrategy, localAddr net.Address) ([]net.IP, error) {
	dnsClient, _ := systemDialerFeatures(ctx)
	if dnsClient == nil {
		return nil, errors.New("DNS client not initialized")
	}

	ips, _, err := lookupIPForContext(ctx, dnsClient, domain, dns.IPOption{
		IPv4Enable: (localAddr == nil && strategy.PreferIP4()) || (localAddr != nil && localAddr.Family().IsIPv4() && (strategy.PreferIP4() || strategy.FallbackIP4())),
		IPv6Enable: (localAddr == nil && strategy.PreferIP6()) || (localAddr != nil && localAddr.Family().IsIPv6() && (strategy.PreferIP6() || strategy.FallbackIP6())),
	})
	if dns.IsTerminalContextError(err) {
		return nil, err
	}
	{ // Resolve fallback
		if (len(ips) == 0 || err != nil) && strategy.HasFallback() && localAddr == nil {
			ips, _, err = lookupIPForContext(ctx, dnsClient, domain, dns.IPOption{
				IPv4Enable: strategy.FallbackIP4(),
				IPv6Enable: strategy.FallbackIP6(),
			})
		}
	}

	if err == nil && len(ips) == 0 {
		return nil, dns.ErrEmptyResponse
	}
	return ips, err
}

// LookupHostsContext returns the IPs the static hosts of ctx's core record for
// domain, or nil, without asking a name server.
func LookupHostsContext(ctx context.Context, domain string) []net.IP {
	dnsClient, _ := systemDialerFeatures(ctx)
	if hosts, ok := dnsClient.(dns.HostsLookup); ok {
		return hosts.LookupHosts(domain)
	}
	return nil
}

// SniffedNameIs reports whether name, sniffed from a connection's first bytes, is a name of the
// address the connection dialed: the DNS of ctx's core gave ip as an address of name, to the app
// that then dialed it. A name an app sends can belong to another host: a TLS hello naming a
// decoy site, or a request to the app's own proxy naming the site behind it. An address the app
// did not get from this DNS (its own DNS over HTTPS, a fixed address) cannot be told, and is not.
func SniffedNameIs(ctx context.Context, name string, ip net.IP) bool {
	dnsClient, _ := systemDialerFeatures(ctx)
	answers, ok := dnsClient.(dns.AnswerLookup)
	return ok && answers.Answered(name, ip)
}

// HostsRecordContext reports whether the static hosts of ctx's core record domain: an address,
// another name or a refusal. A peer that looks the name up itself would miss that record.
func HostsRecordContext(ctx context.Context, domain string) bool {
	dnsClient, _ := systemDialerFeatures(ctx)
	answers, ok := dnsClient.(dns.AnswerLookup)
	return ok && answers.PinsHost(domain)
}

func redirect(ctx context.Context, dst net.Destination, obt string, h outbound.Handler) net.Conn {
	errors.LogInfo(ctx, "redirecting request "+dst.String()+" to "+obt)
	outbounds := session.OutboundsFromContext(ctx)
	ctx = session.ContextWithOutbounds(ctx, append(outbounds, &session.Outbound{
		Target:  dst,
		Gateway: nil,
		Tag:     obt,
	})) // add another outbound in session ctx

	ur, uw := pipe.New(pipe.OptionsFromContext(ctx)...)
	dr, dw := pipe.New(pipe.OptionsFromContext(ctx)...)

	go h.Dispatch(context.WithoutCancel(ctx), &transport.Link{Reader: ur, Writer: dw})
	var readerOpt cnc.ConnectionOption
	if dst.Network == net.Network_TCP {
		readerOpt = cnc.ConnectionOutputMulti(dr)
	} else {
		readerOpt = cnc.ConnectionOutputMultiUDP(dr)
	}
	nc := cnc.NewConnection(
		cnc.ConnectionInputMulti(uw),
		readerOpt,
		cnc.ConnectionOnClose(common.ChainedClosable{uw, dw}),
	)
	return nc
}

var (
	addressPortLookupSRV     func(ctx context.Context, service, proto, name string, sockopt *SocketConfig) (string, []*gonet.SRV, error)
	addressPortLookupTXT     func(ctx context.Context, name string, sockopt *SocketConfig) ([]string, error)
	addressPortLookupTimeout = 5 * time.Second
)

func init() {
	addressPortLookupSRV = func(ctx context.Context, service, proto, name string, sockopt *SocketConfig) (string, []*gonet.SRV, error) {
		return addressPortResolver(ctx, name, sockopt).LookupSRV(ctx, service, proto, name)
	}
	addressPortLookupTXT = func(ctx context.Context, name string, sockopt *SocketConfig) ([]string, error) {
		return addressPortResolver(ctx, name, sockopt).LookupTXT(ctx, name)
	}
}

func addressPortResolver(ctx context.Context, domain string, sockopt *SocketConfig) *gonet.Resolver {
	dc, _ := systemDialerFeatures(ctx)
	var forcedServer net.Destination
	hasForcedServer := false
	if sl, ok := dc.(dns.ServerLookup); ok {
		if srv, found := sl.ServerFor(domain); found && srv.IsValid() {
			forcedServer = srv
			hasForcedServer = true
		}
	}
	needsProtectedDial := hasForcedServer ||
		RequiredSocketController != nil ||
		len(Controllers) > 0 ||
		(sockopt != nil && (len(sockopt.DialerProxy) > 0 || sockopt.Mark != 0 || sockopt.Interface != ""))
	if !needsProtectedDial {
		return net.DefaultResolver
	}
	var dialSockopt *SocketConfig
	if sockopt != nil {
		cloned := proto.Clone(sockopt).(*SocketConfig)
		cloned.AddressPortStrategy = AddressPortStrategy_None
		cloned.DomainStrategy = DomainStrategy_AS_IS
		dialSockopt = cloned
	}
	return &gonet.Resolver{
		PreferGo: true,
		Dial: func(dialCtx context.Context, network, address string) (gonet.Conn, error) {
			var target net.Destination
			if hasForcedServer {
				target = forcedServer
				if target.Network == net.Network_Unknown {
					if strings.HasPrefix(network, "tcp") {
						target.Network = net.Network_TCP
					} else {
						target.Network = net.Network_UDP
					}
				}
			} else {
				netProto := "udp"
				if strings.HasPrefix(network, "tcp") {
					netProto = "tcp"
				}
				var err error
				target, err = net.ParseDestination(netProto + ":" + address)
				if err != nil {
					return nil, err
				}
			}
			return DialSystem(dialCtx, target, dialSockopt)
		},
	}
}

func checkAddressPortStrategy(ctx context.Context, dest net.Destination, sockopt *SocketConfig) (*net.Destination, error) {
	if sockopt.AddressPortStrategy == AddressPortStrategy_None {
		return nil, nil
	}
	newDest := dest
	var OverridePort, OverrideAddress bool
	var OverrideBy string
	switch sockopt.AddressPortStrategy {
	case AddressPortStrategy_SrvPortOnly:
		OverridePort = true
		OverrideAddress = false
		OverrideBy = "srv"
	case AddressPortStrategy_SrvAddressOnly:
		OverridePort = false
		OverrideAddress = true
		OverrideBy = "srv"
	case AddressPortStrategy_SrvPortAndAddress:
		OverridePort = true
		OverrideAddress = true
		OverrideBy = "srv"
	case AddressPortStrategy_TxtPortOnly:
		OverridePort = true
		OverrideAddress = false
		OverrideBy = "txt"
	case AddressPortStrategy_TxtAddressOnly:
		OverridePort = false
		OverrideAddress = true
		OverrideBy = "txt"
	case AddressPortStrategy_TxtPortAndAddress:
		OverridePort = true
		OverrideAddress = true
		OverrideBy = "txt"
	default:
		return nil, errors.New("unknown AddressPortStrategy")
	}

	if !dest.Address.Family().IsDomain() {
		return nil, nil
	}

	lookupCtx, cancel := context.WithTimeout(ctx, addressPortLookupTimeout)
	defer cancel()

	if OverrideBy == "srv" {
		errors.LogDebug(ctx, "query SRV record for "+dest.Address.String())
		parts := strings.SplitN(dest.Address.String(), ".", 3)
		if len(parts) != 3 || len(parts[0]) <= 1 || len(parts[1]) <= 1 || parts[0][0] != '_' || parts[1][0] != '_' || len(parts[2]) == 0 {
			return nil, errors.New("invalid address format ", dest.Address.String())
		}
		_, srvRecords, err := addressPortLookupSRV(lookupCtx, parts[0][1:], parts[1][1:], parts[2], sockopt)
		if err != nil {
			return nil, errors.New("failed to lookup SRV record").Base(err)
		}
		if len(srvRecords) == 0 {
			return nil, errors.New("empty SRV record for ", dest.Address.String())
		}
		errors.LogDebug(ctx, "SRV record: "+fmt.Sprintf("addr=%s, port=%d, priority=%d, weight=%d", srvRecords[0].Target, srvRecords[0].Port, srvRecords[0].Priority, srvRecords[0].Weight))
		if OverridePort {
			newDest.Port = net.Port(srvRecords[0].Port)
		}
		if OverrideAddress {
			addr := net.ParseAddress(strings.TrimSuffix(srvRecords[0].Target, "."))
			if addr == nil {
				return nil, errors.New("invalid SRV target address: ", srvRecords[0].Target)
			}
			newDest.Address = addr
		}
		return &newDest, nil
	}
	if OverrideBy == "txt" {
		errors.LogDebug(ctx, "query TXT record for "+dest.Address.String())
		txtRecords, err := addressPortLookupTXT(lookupCtx, dest.Address.String(), sockopt)
		if err != nil {
			errors.LogError(ctx, "failed to lookup TXT record: "+err.Error())
			return nil, errors.New("failed to lookup TXT record").Base(err)
		}
		for _, txtRecord := range txtRecords {
			errors.LogDebug(ctx, "TXT record: "+txtRecord)
			addr_s, port_s, err := net.SplitHostPort(string(txtRecord))
			if err != nil {
				continue
			}
			addr := net.ParseAddress(addr_s)
			if addr == nil {
				continue
			}
			port, err := net.PortFromString(port_s)
			if err != nil {
				continue
			}

			if OverridePort {
				newDest.Port = port
			}
			if OverrideAddress {
				newDest.Address = addr
			}
			return &newDest, nil
		}
		return nil, errors.New("no valid TXT record for ", dest.Address.String())
	}
	return nil, nil
}

// dialSource returns the address DialSystem dials dest from for ctx's outbound, and the
// strategy it resolves a name of dest with when sockopt has one.
func dialSource(ctx context.Context, dest net.Destination, sockopt *SocketConfig) (net.Address, DomainStrategy) {
	var src net.Address
	outbounds := session.OutboundsFromContext(ctx)
	var outboundName string
	var origTargetAddr net.Address
	if len(outbounds) > 0 {
		ob := outbounds[len(outbounds)-1]
		if sockopt == nil || len(sockopt.DialerProxy) == 0 {
			src = ob.Gateway
		}
		outboundName = ob.Name
		origTargetAddr = ob.OriginalTarget.Address
		if origTargetAddr == nil {
			origTargetAddr = ob.Target.Address
		}
	}
	if sockopt == nil {
		return src, DomainStrategy_AS_IS
	}
	strategy := sockopt.DomainStrategy
	if outboundName == "freedom" && dest.Network == net.Network_UDP && origTargetAddr != nil && src == nil {
		strategy = strategy.GetDynamicStrategy(origTargetAddr.Family())
	}
	return src, strategy
}

func isScheduledProbe(ctx context.Context) bool {
	return session.IsProbe(ctx) || session.ProbeDialObserverFromContext(ctx) != nil
}

// DialSystem calls system dialer to create a network connection.
func DialSystem(ctx context.Context, dest net.Destination, sockopt *SocketConfig) (net.Conn, error) {
	src, finalStrategy := dialSource(ctx, dest, sockopt)
	if sockopt == nil {
		return effectiveSystemDialer.Dial(ctx, src, dest, sockopt)
	}

	if newDest, err := checkAddressPortStrategy(ctx, dest, sockopt); err != nil {
		return nil, errors.New("failed to apply address/port strategy").Base(err)
	} else if newDest != nil {
		errors.LogInfo(ctx, "replace destination with "+newDest.String())
		dest = *newDest
	}

	if sockopt.DomainStrategy.HasStrategy() && dest.Address.Family().IsDomain() {
		ips, err := LookupForIPContext(ctx, dest.Address.Domain(), finalStrategy, src)
		if err != nil {
			errors.LogErrorInner(ctx, err, "failed to resolve ip")
			if sockopt.DomainStrategy.ForceIP() || dns.IsTerminalContextError(err) {
				return nil, err
			}
		} else if isScheduledProbe(ctx) {
			chosen := ips[dice.Roll(len(ips))]
			if sockopt.HappyEyeballs != nil {
				ordered := sortIPs(ips, sockopt.HappyEyeballs.PrioritizeIpv6, sockopt.HappyEyeballs.Interleave)
				if len(ordered) > 0 {
					chosen = ordered[0]
				}
			}
			dest.Address = net.IPAddress(chosen)
			errors.LogInfo(ctx, "replace destination with "+dest.String())
		} else if sockopt.HappyEyeballs == nil || sockopt.HappyEyeballs.TryDelayMs == 0 || sockopt.HappyEyeballs.MaxConcurrentTry == 0 || len(ips) < 2 || len(sockopt.DialerProxy) > 0 || dest.Network != net.Network_TCP {
			dest.Address = net.IPAddress(ips[dice.Roll(len(ips))])
			errors.LogInfo(ctx, "replace destination with "+dest.String())
		} else {
			return TcpRaceDial(ctx, src, ips, dest.Port, sockopt, dest.Address.String())
		}
	}

	if len(sockopt.DialerProxy) > 0 {
		_, obm := systemDialerFeatures(ctx)
		if obm == nil {
			return nil, errors.New("there is no outbound manager for dialerProxy")
		}
		h := obm.GetHandler(sockopt.DialerProxy)
		if h == nil {
			return nil, errors.New("there is no outbound handler for dialerProxy")
		}
		return redirect(ctx, dest, sockopt.DialerProxy, h), nil
	}

	return effectiveSystemDialer.Dial(ctx, src, dest, sockopt)
}

func InitSystemDialer(dc dns.Client, om outbound.Manager) {
	InitSystemDialerOf(nil, dc, om)
}

// systemFeaturesOwner names the core whose features the system dialer holds (Elarni): a value
// to compare, which must not keep the core (the core gives a weak pointer to itself).
var systemFeaturesOwner any

// InitSystemDialerOf is InitSystemDialer by the core the features are of.
func InitSystemDialerOf(owner any, dc dns.Client, om outbound.Manager) {
	systemFeaturesMu.Lock()
	defer systemFeaturesMu.Unlock()
	systemFeaturesOwner = owner
	dnsClient = dc
	obm = om
}

// ForgetSystemDialerOf takes the features of a core that closed off the system dialer, unless
// another core's took their place (Elarni). They hold the whole core, its rules too: the process
// kept them until the next core started, beside that core's own while it was built, which on the
// iPhone was the peak of a change of server. The tunnel's core is taken off when it stops
// (libXray); a core made for a probe leaves what it set, as it ever did.
func ForgetSystemDialerOf(owner any) {
	systemFeaturesMu.Lock()
	defer systemFeaturesMu.Unlock()
	if owner != nil && systemFeaturesOwner == owner {
		systemFeaturesOwner, dnsClient, obm = nil, nil, nil
	}
}
