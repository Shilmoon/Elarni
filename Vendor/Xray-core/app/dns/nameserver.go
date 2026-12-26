package dns

import (
	"context"
	go_errors "errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/utils"
	"github.com/xtls/xray-core/transport/internet"
)

// Elarni: connections a socket path change left behind get this long to answer the queries they
// carry, longer than any query deadline here (pull's 8 s), before they close.
var pathChangeGrace = 10 * time.Second

// pathChangeSettle is how often a burst of socket path changes retires connections at most.
var pathChangeSettle = time.Second

// onSocketPathChange runs retire when the socket path changes (contract C1): at once, and once more
// when a burst of signals settles, so a burst costs at most one fresh connection per settle period.
func onSocketPathChange(retire func(grace time.Duration)) (remove func()) {
	settle, grace := pathChangeSettle, pathChangeGrace
	var mu sync.Mutex
	var settling, again bool
	var settled func()
	settled = func() {
		mu.Lock()
		defer mu.Unlock()
		settling = again
		if again {
			again = false
			retire(grace)
			time.AfterFunc(settle, settled)
		}
	}
	return internet.OnSocketPathChange(func() {
		mu.Lock()
		defer mu.Unlock()
		if settling {
			again = true
			return
		}
		settling = true
		retire(grace)
		time.AfterFunc(settle, settled)
	})
}

// retired is what a name server's retire left open for its grace (Elarni). The name server's Close
// closes it at once: until then it holds the connection, and through it the whole core, for the
// grace after the core closed, beside the core started next.
type retired struct {
	sync.Mutex
	waiting []*retiring
	closed  bool
}

// retiring is one thing left open, and all that its timer's function holds: the runtime keeps a
// stopped timer's function until the timer's deadline, so stopping the timer lets nothing go.
type retiring struct {
	sync.Mutex
	close func()
	timer *time.Timer
}

// run closes it, once.
func (e *retiring) run() {
	e.Lock()
	close := e.close
	e.close = nil
	e.Unlock()
	if close != nil {
		close()
	}
}

func (e *retiring) done() bool {
	e.Lock()
	defer e.Unlock()
	return e.close == nil
}

// cancel stops the timer and drops its callback reference so a stopped timer never retains
// closed connections or DNS contexts until its deadline expires.
func (e *retiring) cancel() {
	if e == nil {
		return
	}
	e.Lock()
	timer := e.timer
	e.close = nil
	e.timer = nil
	e.Unlock()
	if timer != nil {
		timer.Stop()
	}
}

// after runs close once grace has passed, or when the name server closes.
func (r *retired) after(grace time.Duration, close func()) {
	r.Lock()
	defer r.Unlock()
	if r.closed {
		close()
		return
	}
	r.waiting = slices.DeleteFunc(r.waiting, (*retiring).done)
	entry := &retiring{close: close}
	entry.timer = time.AfterFunc(grace, entry.run)
	r.waiting = append(r.waiting, entry)
}

// closeNow runs what still waits, and what is retired later at once.
func (r *retired) closeNow() {
	r.Lock()
	waiting := r.waiting
	r.waiting, r.closed = nil, true
	r.Unlock()
	for _, entry := range waiting {
		entry.timer.Stop()
		entry.run()
	}
}

// Server is the interface for Name Server.
type Server interface {
	// Name of the Client.
	Name() string

	IsDisableCache() bool

	// QueryIP sends IP queries to its configured server.
	QueryIP(ctx context.Context, domain string, option dns.IPOption) ([]net.IP, uint32, error)
}

// Client is the interface for DNS client.
type Client struct {
	id            string
	server        Server
	skipFallback  bool
	expectedIPs   geodata.IPMatcher
	unexpectedIPs geodata.IPMatcher
	actPrior      bool
	actUnprior    bool
	tag           string
	timeoutMs     time.Duration
	finalQuery    bool
	ipOption      *dns.IPOption
	checkSystem   bool
	policyID      uint32
	// Elarni: where the server answers plain DNS, the zero Destination when it does not; see plainEndpoint.
	endpoint net.Destination
	// Elarni F5: factory for creating an isolated per-context Server sharing immutable settings
	// (expectedIPs, unexpectedIPs, policyID, endpoint, and the single shared FakeDNS pool).
	newServer  func() (Server, error)
	ownsServer bool
}

func nameServerURL(dest net.Destination) (*url.URL, error) {
	if dest.Address.Family().IsDomain() {
		return url.Parse(dest.Address.Domain())
	}
	return nil, nil
}

func isLocalNameServerURL(u *url.URL) bool {
	return u != nil && strings.EqualFold(u.String(), "localhost")
}

// NewServer creates a name server for the destination.
func NewServer(dest net.Destination, dispatcher routing.Dispatcher, fakeDNS dns.FakeDNSEngine, disableCache bool, serveStale bool, serveExpiredTTL uint32, clientIP net.IP) (Server, error) {
	u, err := nameServerURL(dest)
	if err != nil {
		return nil, err
	}
	return newServer(dest, u, dispatcher, fakeDNS, disableCache, serveStale, serveExpiredTTL, clientIP)
}

// newServer creates a name server for the destination.
func newServer(dest net.Destination, u *url.URL, dispatcher routing.Dispatcher, fakeDNS dns.FakeDNSEngine, disableCache bool, serveStale bool, serveExpiredTTL uint32, clientIP net.IP) (Server, error) {
	if u != nil {
		switch {
		case isLocalNameServerURL(u):
			return NewLocalNameServer(), nil
		case strings.EqualFold(u.Scheme, "https"): // DNS-over-HTTPS Remote mode
			if dispatcher == nil {
				return nil, errors.New("remote DNS server requires a dispatcher")
			}
			return NewDoHNameServer(u, dispatcher, false, disableCache, serveStale, serveExpiredTTL, clientIP), nil
		case strings.EqualFold(u.Scheme, "h2c"): // DNS-over-HTTPS h2c Remote mode
			if dispatcher == nil {
				return nil, errors.New("remote DNS server requires a dispatcher")
			}
			return NewDoHNameServer(u, dispatcher, true, disableCache, serveStale, serveExpiredTTL, clientIP), nil
		case strings.EqualFold(u.Scheme, "https+local"): // DNS-over-HTTPS Local mode
			return NewDoHNameServer(u, nil, false, disableCache, serveStale, serveExpiredTTL, clientIP), nil
		case strings.EqualFold(u.Scheme, "h2c+local"): // DNS-over-HTTPS h2c Local mode
			return NewDoHNameServer(u, nil, true, disableCache, serveStale, serveExpiredTTL, clientIP), nil
		case strings.EqualFold(u.Scheme, "quic+local"): // DNS-over-QUIC Local mode
			return NewQUICNameServer(u, disableCache, serveStale, serveExpiredTTL, clientIP)
		case strings.EqualFold(u.Scheme, "tcp"): // DNS-over-TCP Remote mode
			if dispatcher == nil {
				return nil, errors.New("remote DNS server requires a dispatcher")
			}
			return NewTCPNameServer(u, dispatcher, disableCache, serveStale, serveExpiredTTL, clientIP)
		case strings.EqualFold(u.Scheme, "tcp+local"): // DNS-over-TCP Local mode
			return NewTCPLocalNameServer(u, disableCache, serveStale, serveExpiredTTL, clientIP)
		case strings.EqualFold(u.Scheme, "udp"): // UDP DNS Remote mode
			if dispatcher == nil {
				return nil, errors.New("remote DNS server requires a dispatcher")
			}
			return NewUDPNameServer(u, dispatcher, false, disableCache, serveStale, serveExpiredTTL, clientIP)
		case strings.EqualFold(u.Scheme, "udp+local"): // UDP DNS Local mode
			return NewUDPNameServer(u, dispatcher, true, disableCache, serveStale, serveExpiredTTL, clientIP)
		case strings.EqualFold(u.String(), "fakedns"):
			if fakeDNS == nil {
				return nil, errors.New("fakedns nameserver requires a FakeDNS engine")
			}
			return NewFakeDNSServer(fakeDNS), nil
		}
	}
	if dest.Network == net.Network_Unknown {
		dest.Network = net.Network_UDP
	}
	if dest.Network == net.Network_UDP { // UDP classic DNS mode
		if dispatcher == nil {
			return nil, errors.New("remote DNS server requires a dispatcher")
		}
		return NewClassicNameServer(dest, dispatcher, disableCache, serveStale, serveExpiredTTL, clientIP), nil
	}
	return nil, errors.New("No available name server could be created from ", dest)
}

// plainEndpoint is where the name server at dest answers plain DNS when reached along the DNS
// outbound's own route: an IP address on its port (53 when it has none), or the IP host of a
// tcp:// URL on the URL's port (53 when it has none) over TCP. It is the zero Destination for
// every other server: localhost, FakeDNS, DoH/DoQ (which would otherwise be downgraded to
// clear-text port 53), +local servers (which dial directly rather than through the DNS outbound),
// and any URL with a host name. A Network of Network_Unknown keeps each query's own.
func plainEndpoint(dest net.Destination) net.Destination {
	if dest.Address == nil {
		return net.Destination{}
	}
	if dest.Address.Family().IsIP() {
		port := dest.Port
		if port == 0 {
			port = 53
		}
		return net.Destination{Address: dest.Address, Port: port}
	}
	if !strings.Contains(dest.Address.Domain(), "://") {
		return net.Destination{}
	}
	u, err := url.Parse(dest.Address.Domain())
	if err != nil {
		return net.Destination{}
	}
	if !strings.EqualFold(u.Scheme, "tcp") {
		return net.Destination{}
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil {
		return net.Destination{}
	}
	endpoint := net.Destination{Network: net.Network_TCP, Address: net.IPAddress(ip), Port: 53}
	if port, err := strconv.Atoi(u.Port()); err == nil && port >= 1 && port <= 65535 {
		endpoint.Port = net.Port(port)
	}
	return endpoint
}

// NewClient creates a DNS client managing a name server with client IP, domain rules and expected IPs.
func NewClient(
	ctx context.Context,
	dispatcher routing.Dispatcher,
	fakeDNS dns.FakeDNSEngine,
	ns *NameServer,
	clientIP net.IP,
	disableCache bool, serveStale bool, serveExpiredTTL uint32,
	tag string,
	ipOption dns.IPOption,
	updateRules func(bool),
) (*Client, error) {
	dest := ns.Address.AsDestination()
	u, err := nameServerURL(dest)
	if err != nil {
		return nil, errors.New("failed to create nameserver").Base(err)
	}
	updateRules(isLocalNameServerURL(u))

	client := &Client{id: ns.Id}
	// Create a new server for each client for now
	server, err := newServer(dest, u, dispatcher, fakeDNS, disableCache, serveStale, serveExpiredTTL, clientIP)
	if err != nil {
		return nil, errors.New("failed to create nameserver").Base(err)
	}

	// Establish expected IPs
	var expectedMatcher geodata.IPMatcher
	if len(ns.ExpectedIp) > 0 {
		expectedMatcher, err = geodata.IPReg.BuildIPMatcher(ns.ExpectedIp)
		if err != nil {
			return nil, errors.New("failed to create expected ip matcher").Base(err)
		}
	}

	// Establish unexpected IPs
	var unexpectedMatcher geodata.IPMatcher
	if len(ns.UnexpectedIp) > 0 {
		unexpectedMatcher, err = geodata.IPReg.BuildIPMatcher(ns.UnexpectedIp)
		if err != nil {
			return nil, errors.New("failed to create unexpected ip matcher").Base(err)
		}
	}

	if len(clientIP) > 0 {
		switch ns.Address.Address.GetAddress().(type) {
		case *net.IPOrDomain_Domain:
			errors.LogInfo(ctx, "DNS: client ", ns.Address.Address.GetDomain(), " uses clientIP ", clientIP.String())
		case *net.IPOrDomain_Ip:
			errors.LogInfo(ctx, "DNS: client ", net.IP(ns.Address.Address.GetIp()), " uses clientIP ", clientIP.String())
		}
	}

	timeoutMs := 4000 * time.Millisecond
	if ns.TimeoutMs > 0 {
		timeoutMs = time.Duration(ns.TimeoutMs) * time.Millisecond
	}

	checkSystem := ns.QueryStrategy == QueryStrategy_USE_SYS

	client.server = server
	client.skipFallback = ns.SkipFallback
	client.expectedIPs = expectedMatcher
	client.unexpectedIPs = unexpectedMatcher
	client.actPrior = ns.ActPrior
	client.actUnprior = ns.ActUnprior
	client.tag = tag
	client.timeoutMs = timeoutMs
	client.finalQuery = ns.FinalQuery
	client.ipOption = &ipOption
	client.checkSystem = checkSystem
	client.policyID = ns.PolicyID
	client.endpoint = plainEndpoint(dest)
	// Elarni: the single FakeDNSEngine pool (and stateless localhost resolver) is shared across all
	// isolated F5 contexts instead of duplicating pools.
	_, isLocalDNS := server.(*LocalNameServer)
	_, isFakeDNS := server.(*FakeDNSServer)
	if !isFakeDNS && !isLocalDNS {
		client.newServer = func() (Server, error) {
			// not newServer: u is no longer as it was parsed, a DoH server writes its scheme into it
			return NewServer(dest, dispatcher, fakeDNS, disableCache, serveStale, serveExpiredTTL, clientIP)
		}
	}
	return client, nil
}

// cloneForContext creates a lightweight Client for an isolated F5 DNS context, sharing immutable
// matchers, timeouts, and FakeDNS pools while giving remote/cached resolvers isolated caches and
// transports (Elarni F5).
func (c *Client) cloneForContext() (*Client, error) {
	cloned := *c
	if c.newServer != nil {
		server, err := c.newServer()
		if err != nil {
			return nil, err
		}
		cloned.server, cloned.ownsServer = server, true
	}
	return &cloned, nil
}

// Name returns the server name the client manages.
func (c *Client) Name() string {
	return c.server.Name()
}

// QueryIP sends DNS query to the name server with the client's IP.
func (c *Client) QueryIP(ctx context.Context, domain string, option dns.IPOption) ([]net.IP, uint32, error) {
	ips, ttl, _, err := c.queryIP(ctx, domain, option)
	return ips, ttl, err
}

// queryIP is QueryIP that also tells whether the name server itself answered without records
// (Elarni): not a family the client leaves out, not an answer its address filters emptied, and only
// a server that asks a resolver, so neither FakeDNS nor the system resolver. A server with expected
// or unexpected addresses never tells: it is one half of a domestic/remote split, and its empty
// answer goes on to the next server.
func (c *Client) queryIP(ctx context.Context, domain string, option dns.IPOption) ([]net.IP, uint32, bool, error) {
	if c.checkSystem {
		supportIPv4, supportIPv6 := utils.CheckRoutes()
		option.IPv4Enable = option.IPv4Enable && supportIPv4
		option.IPv6Enable = option.IPv6Enable && supportIPv6
	} else {
		option.IPv4Enable = option.IPv4Enable && c.ipOption.IPv4Enable
		option.IPv6Enable = option.IPv6Enable && c.ipOption.IPv6Enable
	}

	if !option.IPv4Enable && !option.IPv6Enable {
		return nil, 0, false, dns.ErrEmptyResponse
	}

	ctx, cancel := context.WithTimeout(ctx, c.timeoutMs)
	ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: c.tag})
	ips, ttl, err := c.server.QueryIP(ctx, domain, option)
	cancel()

	if err != nil {
		// IPRecord.getIPs: the resolver answered cleanly, without error and without records.
		_, asksAResolver := c.server.(CachedNameserver)
		filtered := c.expectedIPs != nil || c.unexpectedIPs != nil
		return nil, 0, asksAResolver && !filtered && go_errors.Is(err, errAnsweredEmpty), err
	}

	if len(ips) == 0 {
		return nil, 0, false, dns.ErrEmptyResponse
	}

	if c.expectedIPs != nil && !c.actPrior {
		ips, _ = c.expectedIPs.FilterIPs(ips)
		errors.LogDebug(context.Background(), "domain ", domain, " expectedIPs ", ips, " matched at server ", c.Name())
		if len(ips) == 0 {
			return nil, 0, false, dns.ErrEmptyResponse
		}
	}

	if c.unexpectedIPs != nil && !c.actUnprior {
		_, ips = c.unexpectedIPs.FilterIPs(ips)
		errors.LogDebug(context.Background(), "domain ", domain, " unexpectedIPs ", ips, " matched at server ", c.Name())
		if len(ips) == 0 {
			return nil, 0, false, dns.ErrEmptyResponse
		}
	}

	if c.expectedIPs != nil && c.actPrior {
		ipsNew, _ := c.expectedIPs.FilterIPs(ips)
		if len(ipsNew) > 0 {
			ips = ipsNew
			errors.LogDebug(context.Background(), "domain ", domain, " priorIPs ", ips, " matched at server ", c.Name())
		}
	}

	if c.unexpectedIPs != nil && c.actUnprior {
		_, ipsNew := c.unexpectedIPs.FilterIPs(ips)
		if len(ipsNew) > 0 {
			ips = ipsNew
			errors.LogDebug(context.Background(), "domain ", domain, " unpriorIPs ", ips, " matched at server ", c.Name())
		}
	}

	return ips, ttl, false, nil
}

func ResolveIpOptionOverride(queryStrategy QueryStrategy, ipOption dns.IPOption) dns.IPOption {
	switch queryStrategy {
	case QueryStrategy_USE_IP:
		return ipOption
	case QueryStrategy_USE_SYS:
		return ipOption
	case QueryStrategy_USE_IP4:
		return dns.IPOption{
			IPv4Enable: ipOption.IPv4Enable,
			IPv6Enable: false,
			FakeEnable: false,
		}
	case QueryStrategy_USE_IP6:
		return dns.IPOption{
			IPv4Enable: false,
			IPv6Enable: ipOption.IPv6Enable,
			FakeEnable: false,
		}
	default:
		return ipOption
	}
}
