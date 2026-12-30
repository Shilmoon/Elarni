package internet

import (
	"context"
	"fmt"
	gonet "net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/dice"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet/stat"
	"google.golang.org/protobuf/proto"
)

// Dialer is a stateful transport dialer instance bound to an outbound's stream settings.
type Dialer interface {
	Dial(ctx context.Context, dest net.Destination) (stat.Connection, error)
}

// NewDialerFunc constructs a transport dialer instance for the given stream settings.
type NewDialerFunc func(ctx context.Context, streamSettings *MemoryStreamConfig) (Dialer, error)

// DialFunc dials a network connection to a specific destination.
type DialFunc func(ctx context.Context, dest net.Destination, streamSettings *MemoryStreamConfig) (stat.Connection, error)

type dialFuncDialer struct {
	fn       DialFunc
	settings *MemoryStreamConfig
}

func (d dialFuncDialer) Dial(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	return d.fn(ctx, dest, d.settings)
}

// DialerFromFunc adapts a stateless DialFunc into a NewDialerFunc.
func DialerFromFunc(fn DialFunc) NewDialerFunc {
	return func(_ context.Context, settings *MemoryStreamConfig) (Dialer, error) {
		return dialFuncDialer{fn: fn, settings: settings}, nil
	}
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

type systemFeaturesKey struct{}

// Each core supplies its own features, including on detached transport contexts. With nil the ctx stays as it is.
func ContextWithSystemDialerFeatures(ctx context.Context, features func() (dns.Client, outbound.Manager)) context.Context {
	if features == nil {
		return ctx
	}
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
			// tunnel has moved to a server with another (app/dns/types/flow.go).
			return dns.FlowClient(ctx, client), manager
		}
	}
	systemFeaturesMu.RLock()
	defer systemFeaturesMu.RUnlock()
	return dns.FlowClient(ctx, dnsClient), obm
}

func LookupForIP(ctx context.Context, domain string, strategy DomainStrategy, localAddr net.Address) ([]net.IP, error) {
	dnsClient, _ := systemDialerFeatures(ctx)
	if dnsClient == nil {
		return nil, errors.New("DNS client not initialized")
	}

	ips, _, err := dnsClient.LookupIP(ctx, domain, dns.IPOption{
		IPv4Enable: (localAddr == nil && strategy.PreferIP4()) || (localAddr != nil && localAddr.Family().IsIPv4() && (strategy.PreferIP4() || strategy.FallbackIP4())),
		IPv6Enable: (localAddr == nil && strategy.PreferIP6()) || (localAddr != nil && localAddr.Family().IsIPv6() && (strategy.PreferIP6() || strategy.FallbackIP6())),
	})
	if dns.IsTerminalContextError(err) {
		return nil, err
	}
	{ // Resolve fallback
		if (len(ips) == 0 || err != nil) && strategy.HasFallback() && localAddr == nil {
			ips, _, err = dnsClient.LookupIP(ctx, domain, dns.IPOption{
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
	ctx = session.ContextWithOutbounds(ctx, append(slices.Clone(outbounds), &session.Outbound{
		Target:  dst,
		Gateway: nil,
		Tag:     obt,
	})) // add another outbound in session ctx

	ur, uw := pipe.New(pipe.OptionsFromContext(ctx)...)
	dr, dw := pipe.New(pipe.OptionsFromContext(ctx)...)

	// The returned connection owns the link after dialing, including transport reconnects. Elarni: a probe that is
	// given up closes it, and what the hop has not dialed by then is not dialed. Other flows drain.
	hop, cancel := context.WithCancel(context.WithoutCancel(ctx))
	go func() {
		defer cancel()
		h.Dispatch(hop, &buf.Link{Reader: ur, Writer: dw})
	}()
	var readerOpt cnc.ConnectionOption
	if dst.Network == net.Network_TCP {
		readerOpt = cnc.ConnectionOutputMulti(dr)
	} else {
		readerOpt = cnc.ConnectionOutputMultiUDP(dr)
	}
	nc := cnc.NewConnection(
		cnc.ConnectionInputMulti(uw),
		readerOpt,
		cnc.ConnectionOnClose(common.ChainedClosable{uw, dw, closeFunc(func() {
			if session.DialsForProbe(ctx) {
				cancel()
			}
		})}),
	)
	return nc
}

type closeFunc func()

func (f closeFunc) Close() error { f(); return nil }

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
	return session.DialsForProbe(ctx)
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
		ips, err := LookupForIP(ctx, dest.Address.Domain(), finalStrategy, src)
		if err != nil {
			if sockopt.DomainStrategy.ForceIP() || dns.IsTerminalContextError(err) {
				errors.LogErrorInner(ctx, err, "failed to resolve ip for: ", dest.Address.Domain())
				return nil, err
			}
			errors.LogInfoInner(ctx, err, "failed to resolve ip for: ", dest.Address.Domain(), ", but continue due to USEIP* strategy")
		} else if isScheduledProbe(ctx) {
			chosen := ips[dice.Roll(len(ips))]
			if sockopt.HappyEyeballs != nil {
				ordered := sortIPs(ips, sockopt.HappyEyeballs.PrioritizeIpv6, sockopt.HappyEyeballs.Interleave)
				chosen = ordered[0]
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

var skippedDNSServers atomic.Pointer[[]netip.Addr]

// SkipDNSServers has the queries Xray sends to the system's DNS servers on its
// own, like those of localdns, skip servers until it is called again. The DNS
// servers of a TUN are only meant for what goes through it: queried by Xray
// itself they lead back into it, or nowhere.
func SkipDNSServers(servers []netip.Addr) {
	skipped := make([]netip.Addr, len(servers))
	for i, server := range servers {
		skipped[i] = server.Unmap()
	}
	skippedDNSServers.Store(&skipped)
}

// IsSkippedDNSServer reports whether address, a DNS server as host:port, is to
// be skipped, see SkipDNSServers.
func IsSkippedDNSServer(address string) bool {
	skipped := skippedDNSServers.Load()
	if skipped == nil {
		return false
	}
	server, err := netip.ParseAddrPort(address)
	return err == nil && slices.Contains(*skipped, server.Addr().Unmap())
}

type result struct {
	err   error
	conn  net.Conn
	index int
}

func TcpRaceDial(ctx context.Context, src net.Address, ips []net.IP, port net.Port, sockopt *SocketConfig, domain string) (net.Conn, error) {
	if len(ips) < 2 {
		panic("at least 2 ips is required to race dial")
	}

	prioritizeIPv6 := sockopt.HappyEyeballs.PrioritizeIpv6
	interleave := sockopt.HappyEyeballs.Interleave
	tryDelayMs := time.Duration(sockopt.HappyEyeballs.TryDelayMs) * time.Millisecond
	maxConcurrentTry := sockopt.HappyEyeballs.MaxConcurrentTry

	ips = sortIPs(ips, prioritizeIPv6, interleave)
	newCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	resultCh := make(chan *result, len(ips))
	nextTryIndex := 0
	activeNum := uint32(0)
	timer := time.NewTimer(0)
	var winConn net.Conn
	errors.LogDebug(ctx, "happy eyeballs racing dial for ", domain, " with IPs ", ips)
	for {
		select {
		case r := <-resultCh:
			activeNum--
			select {
			case <-ctx.Done():
				cancel()
				timer.Stop()
				if winConn != nil {
					winConn.Close()
				}
				if r.conn != nil {
					r.conn.Close()
				}
				if activeNum == 0 {
					return nil, ctx.Err()
				}
				continue
			default:
				if r.conn != nil {
					cancel()
					timer.Stop()
					if winConn == nil {
						winConn = r.conn
						errors.LogDebug(ctx, "happy eyeballs established connection for ", domain, " with IP ", ips[r.index])
					} else {
						r.conn.Close()
					}
				}
				if winConn != nil && activeNum == 0 {
					return winConn, nil
				}
				if winConn != nil {
					continue
				}
				if nextTryIndex < len(ips) {
					timer.Reset(0)
					continue
				}
				if activeNum == 0 {
					errors.LogDebugInner(ctx, r.err, "happy eyeballs no connection established for ", domain)
					return nil, r.err
				}
				timer.Stop()
				continue
			}

		case <-timer.C:
			if nextTryIndex == len(ips) || activeNum == maxConcurrentTry {
				panic("impossible situation")
			}
			go tcpTryDial(newCtx, src, sockopt, ips[nextTryIndex], port, nextTryIndex, resultCh)
			activeNum++
			nextTryIndex++
			if nextTryIndex == len(ips) || activeNum == maxConcurrentTry {
				timer.Stop()
			} else {
				timer.Reset(tryDelayMs)
			}
			continue
		}
	}
}

// sortIPs sort IPs according to rfc 8305.
func sortIPs(ips []net.IP, prioritizeIPv6 bool, interleave uint32) []net.IP {
	if len(ips) == 0 {
		return ips
	}
	ip4 := make([]net.IP, 0, len(ips))
	ip6 := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		parsedIp := net.IPAddress(ip).IP()
		if len(parsedIp) == net.IPv4len {
			ip4 = append(ip4, parsedIp)
		} else {
			ip6 = append(ip6, parsedIp)
		}
	}

	if len(ip4) == 0 || len(ip6) == 0 {
		return ips
	}

	newIPs := make([]net.IP, 0, len(ips))
	consumeIP4 := 0
	consumeIP6 := 0
	consumeTurn := uint32(0)
	ip4turn := true
	if prioritizeIPv6 {
		ip4turn = false
	}
	for {
		if ip4turn {
			newIPs = append(newIPs, ip4[consumeIP4])
			consumeIP4++
			if consumeIP4 == len(ip4) {
				newIPs = append(newIPs, ip6[consumeIP6:]...)
				break
			}
			consumeTurn++
			if consumeTurn == interleave {
				ip4turn = false
				consumeTurn = uint32(0)
			}
		} else {
			newIPs = append(newIPs, ip6[consumeIP6])
			consumeIP6++
			if consumeIP6 == len(ip6) {
				newIPs = append(newIPs, ip4[consumeIP4:]...)
				break
			}
			consumeTurn++
			if consumeTurn == interleave {
				ip4turn = true
				consumeTurn = uint32(0)
			}
		}
	}

	return newIPs
}

func tcpTryDial(ctx context.Context, src net.Address, sockopt *SocketConfig, ip net.IP, port net.Port, index int, resultCh chan<- *result) {
	conn, err := effectiveSystemDialer.Dial(ctx, src, net.Destination{Address: net.IPAddress(ip), Network: net.Network_TCP, Port: port}, sockopt)
	select {
	case <-ctx.Done():
		if conn != nil {
			conn.Close()
		}
		resultCh <- &result{err: ctx.Err(), index: index}
		return
	default:
		if err != nil {
			resultCh <- &result{err: err, index: index}
			return
		}
		resultCh <- &result{conn: conn, index: index}
		return
	}
}
