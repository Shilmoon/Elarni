package dns

import (
	"context"
	go_errors "errors"
	"io"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	dns_proto "github.com/xtls/xray-core/common/protocol/dns"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"golang.org/x/net/dns/dnsmessage"
)

func init() {
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		h := new(Handler)
		if err := core.RequireFeatures(ctx, func(dnsClient dns.Client, policyManager policy.Manager) error {
			core.OptionalFeatures(ctx, func(fdns dns.FakeDNSEngine) {
				h.fdns = fdns
			})
			return h.Init(config.(*Config), dnsClient, policyManager)
		}); err != nil {
			return nil, err
		}
		if instance := core.FromContext(ctx); instance != nil && config.(*Config).CheckIpv6 {
			if err := core.RequireFeatures(ctx, func(router routing.Router, handlers outbound.Manager) error {
				h.ipv6 = newIPv6Check(dialThrough(instance), routeThrough(router, handlers), ownRouteThrough(router, handlers, net.FindProcess), publicIPv6Services())
				return nil
			}); err != nil {
				return nil, err
			}
		}
		return h, nil
	}))
}

type DNSRule struct {
	action  RuleAction
	qTypes  []uint16
	domains geodata.DomainMatcher
	rCode   dnsmessage.RCode
}

func (r *DNSRule) matchQType(qType uint16) bool {
	if len(r.qTypes) == 0 {
		return true
	}
	for _, t := range r.qTypes {
		if t == qType {
			return true
		}
	}
	return false
}

func (r *DNSRule) Apply(qType uint16, domain string) bool {
	if !r.matchQType(qType) {
		return false
	}
	return r.domains == nil || r.domains.MatchAny(strings.TrimSuffix(strings.ToLower(domain), "."))
}

type ownLinkVerifier interface {
	IsOwnLink(ctx context.Context) bool
}

type Handler struct {
	client          dns.Client
	fdns            dns.FakeDNSEngine
	ownLinkVerifier ownLinkVerifier
	rewriteServer   net.Destination
	timeout         time.Duration
	rules           []*DNSRule
	// Elarni: set with checkIPv6, see ipv6_check.go
	ipv6 *ipv6Check
}

func (h *Handler) Init(config *Config, dnsClient dns.Client, policyManager policy.Manager) error {
	h.client = dnsClient
	h.timeout = policyManager.ForLevel(config.UserLevel).Timeouts.ConnectionIdle

	if v, ok := dnsClient.(ownLinkVerifier); ok {
		h.ownLinkVerifier = v
	}

	if config.RewriteServer != nil {
		h.rewriteServer = config.RewriteServer.AsDestination()
	}

	h.rules = make([]*DNSRule, 0, len(config.Rule))
	for _, r := range config.Rule {
		rule := &DNSRule{
			action: r.Action,
			qTypes: make([]uint16, 0, len(r.QType)),
			rCode:  dnsmessage.RCode(r.RCode),
		}
		for _, t := range r.QType {
			rule.qTypes = append(rule.qTypes, uint16(t))
		}
		if len(r.Domain) > 0 {
			m, err := geodata.DomainReg.BuildDomainMatcher(r.Domain)
			if err != nil {
				return err
			}
			rule.domains = m
		}
		h.rules = append(h.rules, rule)
	}

	return nil
}

// Close implements common.Closable (Elarni): the IPv6 check ends with the handler's core.
func (h *Handler) Close() error {
	if h.ipv6 != nil {
		h.ipv6.close()
	}
	return nil
}

func (h *Handler) isOwnLink(ctx context.Context) bool {
	return h.ownLinkVerifier != nil && h.ownLinkVerifier.IsOwnLink(ctx)
}

// fromHosts reports whether the client answers domain from its static hosts.
func (h *Handler) fromHosts(domain string) bool {
	hosts, ok := h.client.(dns.HostsLookup)
	return ok && len(hosts.LookupHosts(domain)) != 0
}

// parseQuery also returns the UDP payload size the query's OPT record announces, 0 without one.
func parseQuery(b []byte) (id uint16, qType dnsmessage.Type, domain string, ednsSize uint16, ok bool) {
	var parser dnsmessage.Parser
	header, err := parser.Start(b)
	if err != nil {
		errors.LogInfoInner(context.Background(), err, "parser start")
		return
	}
	id = header.ID
	q, err := parser.Question()
	if err != nil {
		errors.LogInfoInner(context.Background(), err, "question")
		return
	}
	qType = q.Type
	domain = q.Name.String()
	ok = true
	if parser.SkipAllQuestions() != nil || parser.SkipAllAnswers() != nil || parser.SkipAllAuthorities() != nil {
		return
	}
	for {
		h, err := parser.AdditionalHeader()
		if err != nil {
			return
		}
		if h.Type == dnsmessage.TypeOPT {
			ednsSize = uint16(h.Class)
			return
		}
		if parser.SkipAdditional() != nil {
			return
		}
	}
}

// udpAnswerLimit is the largest answer a UDP asker takes: 512 bytes, or the size its OPT record
// announces within 512..1232 (RFC 6891 counts less than 512 as 512; 1232 avoids fragmentation).
func udpAnswerLimit(ednsSize uint16) int {
	return min(max(int(ednsSize), 512), 1232)
}

func (h *Handler) applyRules(qType dnsmessage.Type, domain string) (RuleAction, dnsmessage.RCode) {
	qCode := uint16(qType)
	for _, r := range h.rules {
		if r.Apply(qCode, domain) {
			return r.action, r.rCode
		}
	}
	if qType == dnsmessage.TypeA || qType == dnsmessage.TypeAAAA {
		return RuleAction_Hijack, dnsmessage.RCodeSuccess
	}
	return RuleAction_Return, dnsmessage.RCodeSuccess
}

// Process implements proxy.Outbound.
func (h *Handler) Process(ctx context.Context, link *transport.Link, d internet.Dialer) error {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return errors.New("invalid outbound")
	}
	ob.Name = "dns"

	srcNetwork := ob.Target.Network
	inboundTag := ""
	// Elarni: who asks, for the IPv6 check. The query's socket sent it to the address the
	// dispatcher was given, before any sniffing changed the target. A query that no loopback
	// re-entered, as Windows and Linux send the TUN's here, came in by its own inbound.
	var asker dnsAsker
	if inbound := session.InboundFromContext(ctx); inbound != nil {
		inboundTag = inbound.Tag
		server := ob.Target
		if ob.OriginalTarget.IsValid() {
			server = ob.OriginalTarget
		}
		origin := inbound.OriginTag
		if origin == "" {
			origin = inbound.Tag
		}
		asker = dnsAsker{tag: origin, source: inbound.Source, network: srcNetwork, server: server}
	}

	dest := ob.Target
	if h.rewriteServer.Network != net.Network_Unknown {
		dest.Network = h.rewriteServer.Network
	}
	if h.rewriteServer.Address != nil {
		dest.Address = h.rewriteServer.Address
	}
	if h.rewriteServer.Port != 0 {
		dest.Port = h.rewriteServer.Port
	}

	errors.LogInfo(ctx, "handling DNS traffic to ", dest)

	conn := &outboundConn{
		dialer: func() (stat.Connection, error) {
			return d.Dial(ctx, dest)
		},
		connReady: make(chan struct{}, 1),
	}

	var reader dns_proto.MessageReader
	var writer dns_proto.MessageWriter
	if srcNetwork == net.Network_TCP {
		reader = dns_proto.NewTCPReader(link.Reader)
		writer = &dns_proto.TCPWriter{
			Writer: link.Writer,
		}
	} else {
		reader = &dns_proto.UDPReader{
			Reader: link.Reader,
		}
		writer = &dns_proto.UDPWriter{
			Writer: link.Writer,
		}
	}

	var connReader dns_proto.MessageReader
	var connWriter dns_proto.MessageWriter
	if dest.Network == net.Network_TCP {
		connReader = dns_proto.NewTCPReader(buf.NewReader(conn))
		connWriter = &dns_proto.TCPWriter{
			Writer: buf.NewWriter(conn),
		}
	} else {
		connReader = &dns_proto.UDPReader{
			Reader: buf.NewPacketReader(conn),
		}
		connWriter = &dns_proto.UDPWriter{
			Writer: buf.NewWriter(conn),
		}
	}

	if session.TimeoutOnlyFromContext(ctx) {
		ctx = context.Background()
	}

	ctx, cancel := context.WithCancel(ctx)
	terminate := func() {
		cancel()
		conn.Close()
	}
	timer := signal.CancelAfterInactivity(ctx, terminate, h.timeout)
	defer timer.SetTimeout(0)

	request := func() error {
		defer timer.SetTimeout(0)
		for {
			b, err := reader.ReadMessage()
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return err
			}

			timer.Update()

			if h.isOwnLink(ctx) {
				if err := connWriter.WriteMessage(b); err != nil {
					return err
				}
				continue
			}

			id, qType, domain, ednsSize, ok := parseQuery(b.Bytes())
			if !ok {
				b.Release()
				continue
			}

			action, rCode := h.applyRules(qType, domain)
			switch action {
			case RuleAction_Drop:
				b.Release()
				errors.LogInfo(ctx, "blocked type ", qType, " query for domain ", domain)
			case RuleAction_Return:
				b.Release()
				errors.LogInfo(ctx, "rejected type ", qType, " query for domain ", domain)
				if err := h.rejectNonIPQuery(id, qType, domain, writer, rCode); err != nil {
					return err
				}
			case RuleAction_Hijack:
				b.Release()
				if qType != dnsmessage.TypeA && qType != dnsmessage.TypeAAAA {
					errors.LogError(ctx, "can only hijack A/AAAA records")
					if err := h.rejectNonIPQuery(id, qType, domain, writer, rCode); err != nil {
						return err
					}
				} else {
					limit := math.MaxUint16 // TCP carries the whole answer that its length counts
					if srcNetwork != net.Network_TCP {
						limit = udpAnswerLimit(ednsSize)
					}
					go h.handleIPQuery(id, qType, domain, inboundTag, asker, writer, timer, limit)
				}
			case RuleAction_Direct:
				if err := connWriter.WriteMessage(b); err != nil {
					return err
				}
			default:
				panic("unknown rule action")
			}
		}
	}

	response := func() error {
		defer timer.SetTimeout(0)
		// Elarni: the reader takes its 64 KiB scratch on the first read, and most flows are answered here and never dial.
		if _, open := <-conn.connReady; !open {
			return nil
		}
		for {
			b, err := connReader.ReadMessage()
			if err == io.EOF {
				return nil
			}

			if err != nil {
				return err
			}

			timer.Update()

			if err := writer.WriteMessage(b); err != nil {
				return err
			}
		}
	}

	if err := task.Run(ctx, request, response); err != nil {
		return errors.New("connection ends").Base(err)
	}

	return nil
}

// Elarni: what is asked about a lookup that failed, see OnFailedLookup.
var failedLookup atomic.Pointer[func(asked time.Time) bool]

// OnFailedLookup sets what a lookup that failed is put to before its answer: whether the traffic
// moved to another server since the lookup was asked, which makes it worth one more try. It may
// wait for that. The core's failover sets it while it runs; the returned function takes it off
// again, unless another one took its place.
func OnFailedLookup(moved func(asked time.Time) bool) (forget func()) {
	entry := &moved
	failedLookup.Store(entry)
	return func() { failedLookup.CompareAndSwap(entry, nil) }
}

// RetryFailedLookup is what OnFailedLookup set, asked; false with nothing set.
func RetryFailedLookup(asked time.Time) bool {
	moved := failedLookup.Load()
	return moved != nil && (*moved)(asked)
}

// handleIPQuery answers an A or AAAA query in at most limit bytes; 0 leaves the answer whole.
// asker is who sent it, the zero value when that is not known.
func (h *Handler) handleIPQuery(id uint16, qType dnsmessage.Type, domain string, inboundTag string, asker dnsAsker, writer dns_proto.MessageWriter, timer *signal.ActivityTimer, limit int) {
	var ips []net.IP
	var ttl uint32
	var err error

	lookup := func() {
		switch qType {
		case dnsmessage.TypeA:
			ips, ttl, err = h.client.LookupIP(domain, dns.IPOption{
				IPv4Enable: true,
				IPv6Enable: false,
				FakeEnable: true,
			})
		case dnsmessage.TypeAAAA:
			ips, ttl, err = h.client.LookupIP(domain, dns.IPOption{
				IPv4Enable: false,
				IPv6Enable: true,
				FakeEnable: true,
			})
			// The static hosts are what the user or the provider set on purpose: they stay as written.
			if h.ipv6 != nil && !h.fromHosts(domain) {
				ips = h.ipv6.reachable(inboundTag, domain, ips, asker)
			}
		}
	}
	// A lookup that failed, not one that was answered with an rcode or with nothing.
	failed := func() bool {
		return dns.RCodeFromError(err) == 0 && len(ips) == 0 && err != nil && !go_errors.Is(err, dns.ErrEmptyResponse)
	}
	asked := time.Now()
	lookup()
	// Elarni: a lookup fails while the server in use is failing, seconds before the failover moves the
	// traffic. Its SERVFAIL would be the last word on the name for as long as the asker keeps a failed
	// answer, about a minute on macOS, after everything else works again: once the traffic moved, the
	// lookup is made once more, through the server that works.
	if failed() && RetryFailedLookup(asked) {
		lookup()
	}

	rCode := dns.RCodeFromError(err)
	if failed() {
		// Elarni: answer a failed lookup (timeout, no server) so the app's stub fails over now instead of waiting out its own timeout.
		errors.LogInfoInner(context.Background(), err, "ip query")
		rCode = uint16(dnsmessage.RCodeServerFailure)
	}

	b := buf.New()
	rawBytes := b.Extend(buf.Size)
	// pack builds the answer into rawBytes with at most the given number of addresses, in order,
	// and returns how many it took.
	pack := func(records int) (msg []byte, packed int, err error) {
		builder := dnsmessage.NewBuilder(rawBytes[:0], dnsmessage.Header{
			ID:                 id,
			RCode:              dnsmessage.RCode(rCode),
			RecursionAvailable: true,
			RecursionDesired:   true,
			Response:           true,
			Authoritative:      true,
		})
		builder.EnableCompression()
		common.Must(builder.StartQuestions())
		common.Must(builder.Question(dnsmessage.Question{
			Name:  dnsmessage.MustNewName(domain),
			Class: dnsmessage.ClassINET,
			Type:  qType,
		}))
		common.Must(builder.StartAnswers())

		rHeader := dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(domain), Class: dnsmessage.ClassINET, TTL: ttl}
		for _, ip := range ips {
			if packed == records {
				break
			}
			switch qType {
			case dnsmessage.TypeA:
				ip = ip.To4()
				if len(ip) != net.IPv4len {
					continue
				}
				var r dnsmessage.AResource
				copy(r.A[:], ip)
				common.Must(builder.AResource(rHeader, r))
			case dnsmessage.TypeAAAA:
				ip = ip.To16()
				if len(ip) != net.IPv6len {
					continue
				}
				var r dnsmessage.AAAAResource
				copy(r.AAAA[:], ip)
				common.Must(builder.AAAAResource(rHeader, r))
			}
			packed++
		}
		msg, err = builder.Finish()
		return
	}
	msgBytes, packed, err := pack(len(ips))
	// Elarni: a UDP asker takes no more than limit bytes, so the answer keeps the addresses that fit.
	// No truncated bit: the shorter answer is complete and usable, and the bit would only send the
	// asker to TCP for nothing.
	if err == nil && limit > 0 && len(msgBytes) > limit && packed > 0 {
		full := len(msgBytes)
		empty, _, _ := pack(0)
		// Every record has the same size: the name is a pointer to the question's.
		fit := max((limit-len(empty))/((full-len(empty))/packed), 0)
		for msgBytes, _, err = pack(fit); err == nil && len(msgBytes) > limit && fit > 0; {
			fit--
			msgBytes, _, err = pack(fit)
		}
		errors.LogDebug(context.Background(), "DNS answer for ", domain, " keeps ", fit, " of ", packed, " addresses within ", limit, " bytes")
	}
	if err != nil {
		errors.LogInfoInner(context.Background(), err, "pack message")
		b.Release()
		timer.SetTimeout(0)
		return
	}
	if len(msgBytes) > buf.Size {
		b.Release()
		// Elarni: a TCP answer is one message in as many buffers as it takes; a UDP one never gets here.
		if w, ok := writer.(interface{ WriteMultiMessage(buf.MultiBuffer) error }); ok {
			if err := w.WriteMultiMessage(buf.MergeBytes(nil, msgBytes)); err != nil {
				errors.LogInfoInner(context.Background(), err, "write IP answer")
				timer.SetTimeout(0)
			}
			return
		}
		timer.SetTimeout(0)
		errors.LogError(context.Background(), "DNS response message too large")
		return
	}
	b.Resize(0, int32(len(msgBytes)))

	if err := writer.WriteMessage(b); err != nil {
		errors.LogInfoInner(context.Background(), err, "write IP answer")
		timer.SetTimeout(0)
	}
}

func (h *Handler) rejectNonIPQuery(id uint16, qType dnsmessage.Type, domain string, writer dns_proto.MessageWriter, rCode dnsmessage.RCode) error {
	domainT := strings.TrimSuffix(domain, ".")
	if domainT == "" {
		return errors.New("empty domain name")
	}
	b := buf.New()
	rawBytes := b.Extend(buf.Size)
	builder := dnsmessage.NewBuilder(rawBytes[:0], dnsmessage.Header{
		ID:                 id,
		RCode:              rCode,
		RecursionAvailable: true,
		RecursionDesired:   true,
		Response:           true,
		Authoritative:      true,
	})
	builder.EnableCompression()
	common.Must(builder.StartQuestions())
	err := builder.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName(domain),
		Class: dnsmessage.ClassINET,
		Type:  qType,
	})
	if err != nil {
		errors.LogInfo(context.Background(), "unexpected domain ", domain, " when building reject message: ", err)
		b.Release()
		return err
	}

	msgBytes, err := builder.Finish()
	if err != nil {
		errors.LogInfoInner(context.Background(), err, "pack reject message")
		b.Release()
		return err
	}
	b.Resize(0, int32(len(msgBytes)))

	if err := writer.WriteMessage(b); err != nil {
		errors.LogInfoInner(context.Background(), err, "write reject answer")
		return err
	}
	return nil
}

type outboundConn struct {
	access sync.Mutex
	dialer func() (stat.Connection, error)

	conn      net.Conn
	connReady chan struct{}
	closed    bool
}

func (c *outboundConn) dial() error {
	conn, err := c.dialer()
	if err != nil {
		return err
	}
	c.conn = conn
	c.connReady <- struct{}{}
	return nil
}

func (c *outboundConn) Write(b []byte) (int, error) {
	c.access.Lock()
	if c.closed {
		c.access.Unlock()
		return 0, errors.New("outbound connection closed")
	}

	if c.conn == nil {
		if err := c.dial(); err != nil {
			c.access.Unlock()
			errors.LogWarningInner(context.Background(), err, "failed to dial outbound connection")
			return 0, err
		}
	}

	c.access.Unlock()

	return c.conn.Write(b)
}

func (c *outboundConn) Read(b []byte) (int, error) {
	c.access.Lock()
	if c.closed {
		c.access.Unlock()
		return 0, io.EOF
	}

	if c.conn == nil {
		c.access.Unlock()
		_, open := <-c.connReady
		if !open {
			return 0, io.EOF
		}
		return c.conn.Read(b)
	}
	c.access.Unlock()
	return c.conn.Read(b)
}

func (c *outboundConn) Close() error {
	c.access.Lock()
	c.closed = true
	close(c.connReady)
	if c.conn != nil {
		c.conn.Close()
	}
	c.access.Unlock()
	return nil
}
