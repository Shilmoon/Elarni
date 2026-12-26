package dns

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/net/dns/dnsmessage"
)

// Elarni: System DNS (app/dns/types/system.go). The names listed for it are asked of the network's
// resolver after the static hosts and before the name servers; a usable answer ends the lookup,
// anything else leaves the lookup as it would have been without the step. Names not listed never
// reach the network's resolver, not even when every name server fails.

// defaultSystemLookupTimeout is how long the network's resolver gets when the config sets nothing.
const defaultSystemLookupTimeout = 1500 * time.Millisecond

// systemQuerySize is the UDP payload size the step's own queries announce, so that a name with
// many addresses fits one answer.
const systemQuerySize = 1232

// systemLookup is the System DNS step of one DNS.
type systemLookup struct {
	exact    map[string]struct{}
	suffixes map[string]struct{} // ".suffix" for "*.suffix"
	timeout  time.Duration

	mu sync.Mutex
	// path ends when the socket path changes or the DNS closes: what was asked on it may have been
	// answered by a network the device has left.
	path   context.Context
	cancel context.CancelFunc
	closed bool
	stop   func()
	// calls are the questions being asked, of addresses and forwarded types alike: one more for the
	// same name and type waits for that answer. A platform whose resolver sends the question back
	// through the tunnel so waits for itself at most once, until the time is up, instead of asking
	// again and again.
	calls map[systemKey]*systemCall
}

type systemKey struct {
	path       context.Context
	generation uint64
	name       string
	qType      dnsmessage.Type
	forwarded  bool // a query SystemExchange forwards, not one of lookupIP's own
}

type systemCall struct {
	done chan struct{}
	ips  []net.IP
	ttl  uint32
	ok   bool
	// A forwarded call's query and the network's reply to it.
	query, reply []byte
	// The call ended because its caller went away, not at its time: the others ask again.
	cancelled bool
}

func newSystemLookup(config *Config_SystemLookup) (*systemLookup, error) {
	if config == nil || len(config.Domains) == 0 {
		return nil, nil
	}
	s := &systemLookup{
		exact:    make(map[string]struct{}),
		suffixes: make(map[string]struct{}),
		timeout:  defaultSystemLookupTimeout,
		calls:    make(map[systemKey]*systemCall),
	}
	if config.TimeoutMs > 0 {
		s.timeout = time.Duration(config.TimeoutMs) * time.Millisecond
	}
	for _, entry := range config.Domains {
		name := systemName(entry)
		wildcard := strings.HasPrefix(name, "*.")
		if wildcard {
			name = name[1:]
		}
		if name == "" || name == "." || strings.Contains(name, "*") || strings.Contains(name, "..") || strings.HasPrefix(name, ".") != wildcard {
			return nil, errors.New("invalid System DNS name ", entry)
		}
		if wildcard {
			s.suffixes[name] = struct{}{}
		} else {
			s.exact[name] = struct{}{}
		}
	}
	return s, nil
}

// systemName is domain as the step compares it: lower case, without the root's dot.
func systemName(domain string) string {
	return strings.ToLower(strings.TrimSuffix(domain, "."))
}

// covers reports whether domain is listed: by its exact name, or below a listed "*." suffix.
func (s *systemLookup) covers(domain string) bool {
	if s == nil {
		return false
	}
	name := systemName(domain)
	if name == "" {
		return false
	}
	// Only a host name's bytes: a name with any other (a NUL, a space) is no listed name, whatever
	// it ends with, and a platform's resolver could read it as another name.
	for i := 0; i < len(name); i++ {
		if c := name[i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	if _, ok := s.exact[name]; ok {
		return true
	}
	for i := 0; i < len(name); i++ {
		if name[i] == '.' && i > 0 {
			if _, ok := s.suffixes[name[i:]]; ok {
				return true
			}
		}
	}
	return false
}

func (s *systemLookup) start() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.stop != nil {
		return
	}
	s.path, s.cancel = context.WithCancel(context.Background())
	s.stop = internet.OnSocketPathChange(s.pathChanged)
}

func (s *systemLookup) pathChanged() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.cancel == nil {
		return
	}
	s.cancel()
	s.path, s.cancel = context.WithCancel(context.Background())
}

func (s *systemLookup) close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	if s.cancel != nil {
		s.cancel()
	}
	if s.stop != nil {
		s.stop()
	}
}

// currentPath is the context of the socket path now, nil once the step closed.
func (s *systemLookup) currentPath() context.Context {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	if s.path == nil {
		// Asked before the DNS started (a lookup made while the core starts): no path change
		// is watched yet, the DNS's close still ends it.
		s.path, s.cancel = context.WithCancel(context.Background())
	}
	return s.path
}

// A request and both of its address families must belong to one network.
// After a move, retry the whole request once within the same deadline.
type systemNetwork struct {
	path       context.Context
	resolver   dns.SystemResolver
	generation uint64
}

func (s *systemLookup) network() systemNetwork {
	resolver, gen := dns.CurrentSystemResolver()
	return systemNetwork{s.currentPath(), resolver, gen}
}

func (n systemNetwork) current() bool {
	return n.path != nil && n.path.Err() == nil && dns.SystemResolverGeneration() == n.generation
}

func (n systemNetwork) exchange(ctx context.Context, query []byte, name string, qType dnsmessage.Type) ([]byte, []net.IP, uint32, bool) {
	if !n.current() || n.resolver == nil || ctx.Err() != nil {
		return nil, nil, 0, false
	}
	ask, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(n.path, cancel)
	defer stop()
	reply, err := n.resolver.Exchange(ask, query)
	if err != nil || ask.Err() != nil || !n.current() {
		return nil, nil, 0, false
	}
	ips, ttl, ok := usableSystemAnswer(reply, name, qType)
	return reply, ips, ttl, ok
}

// usableSystemAnswer reports whether reply answers the question name and qType with at least one
// record of that type, and returns the addresses of an A or AAAA answer with the least of their
// TTLs. An answer cut short, a refusal, a name that does not exist and an answer without records
// of the type asked are not usable.
func usableSystemAnswer(reply []byte, name string, qType dnsmessage.Type) ([]net.IP, uint32, bool) {
	var parser dnsmessage.Parser
	header, err := parser.Start(reply)
	if err != nil || !header.Response || header.Truncated || header.RCode != dnsmessage.RCodeSuccess {
		return nil, 0, false
	}
	question, err := parser.Question()
	if err != nil || question.Type != qType || systemName(question.Name.String()) != systemName(name) {
		return nil, 0, false
	}
	if err := parser.SkipAllQuestions(); err != nil {
		return nil, 0, false
	}
	var ips []net.IP
	var ttl uint32
	records := 0
	for {
		answer, err := parser.AnswerHeader()
		if err == dnsmessage.ErrSectionDone {
			break
		}
		if err != nil {
			return nil, 0, false
		}
		if answer.Type != qType || answer.Class != dnsmessage.ClassINET {
			if err := parser.SkipAnswer(); err != nil {
				return nil, 0, false
			}
			continue
		}
		switch qType {
		case dnsmessage.TypeA:
			r, err := parser.AResource()
			if err != nil {
				return nil, 0, false
			}
			ips = append(ips, net.IP(append([]byte(nil), r.A[:]...)))
		case dnsmessage.TypeAAAA:
			r, err := parser.AAAAResource()
			if err != nil {
				return nil, 0, false
			}
			ips = append(ips, net.IP(append([]byte(nil), r.AAAA[:]...)))
		default:
			if err := parser.SkipAnswer(); err != nil {
				return nil, 0, false
			}
		}
		if records == 0 || answer.TTL < ttl {
			ttl = answer.TTL
		}
		records++
	}
	if records == 0 {
		return nil, 0, false
	}
	if ttl == 0 {
		ttl = 1
	}
	return ips, ttl, true
}

// systemQuery is a query of the step's own for domain and qType.
func systemQuery(domain string, qType dnsmessage.Type) ([]byte, error) {
	name, err := dnsmessage.NewName(Fqdn(domain))
	if err != nil {
		return nil, err
	}
	var id [2]byte
	_, _ = rand.Read(id[:])
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true})
	if err := builder.StartQuestions(); err != nil {
		return nil, err
	}
	if err := builder.Question(dnsmessage.Question{Name: name, Type: qType, Class: dnsmessage.ClassINET}); err != nil {
		return nil, err
	}
	if err := builder.StartAdditionals(); err != nil {
		return nil, err
	}
	var opt dnsmessage.ResourceHeader
	if err := opt.SetEDNS0(systemQuerySize, dnsmessage.RCodeSuccess, false); err != nil {
		return nil, err
	}
	if err := builder.OPTResource(opt, dnsmessage.OPTResource{}); err != nil {
		return nil, err
	}
	return builder.Finish()
}

// lookupIP asks the network's resolver for the addresses of domain of the families option
// enables, both at once. ok is false when domain is not listed or neither family was answered
// with addresses.
func (s *systemLookup) lookupIP(parent context.Context, domain string, option dns.IPOption) ([]net.IP, uint32, bool) {
	if !s.covers(domain) {
		return nil, 0, false
	}
	ctx, cancel := context.WithTimeout(parent, s.timeout)
	defer cancel()
	for attempt := 0; attempt < 2 && ctx.Err() == nil; attempt++ {
		network := s.network()
		if network.path == nil || network.resolver == nil {
			break
		}
		ips, ttl, ok := s.lookupFamilies(ctx, network, domain, option)
		if network.current() {
			return ips, ttl, ok
		}
	}
	return nil, 0, false
}

func (s *systemLookup) lookupFamilies(ctx context.Context, network systemNetwork, domain string, option dns.IPOption) ([]net.IP, uint32, bool) {
	types := make([]dnsmessage.Type, 0, 2)
	if option.IPv4Enable {
		types = append(types, dnsmessage.TypeA)
	}
	if option.IPv6Enable {
		types = append(types, dnsmessage.TypeAAAA)
	}
	type result struct {
		ips []net.IP
		ttl uint32
		ok  bool
	}
	results := make([]result, len(types))
	var wg sync.WaitGroup
	for i, qType := range types {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ips, ttl, ok := s.addresses(ctx, network, domain, qType)
			results[i] = result{ips, ttl, ok}
		}()
	}
	wg.Wait()
	var ips []net.IP
	var ttl uint32
	answered := false
	for _, r := range results {
		if !r.ok {
			continue
		}
		if !answered || r.ttl < ttl {
			ttl = r.ttl
		}
		answered = true
		ips = append(ips, r.ips...)
	}
	if !answered {
		return nil, 0, false
	}
	return ips, ttl, true
}

// addresses asks the network's resolver for the addresses of domain of qType, or waits for the
// answer to the same question asked already; it asks itself when that caller cancelled.
func (s *systemLookup) addresses(ctx context.Context, network systemNetwork, domain string, qType dnsmessage.Type) ([]net.IP, uint32, bool) {
	query, err := systemQuery(domain, qType)
	if err != nil {
		return nil, 0, false
	}
	key := systemKey{path: network.path, generation: network.generation, name: systemName(domain), qType: qType}
	for {
		s.mu.Lock()
		call := s.calls[key]
		if call == nil {
			call = &systemCall{done: make(chan struct{})}
			s.calls[key] = call
			s.mu.Unlock()
			_, call.ips, call.ttl, call.ok = network.exchange(ctx, query, domain, qType)
			call.cancelled = !call.ok && ctx.Err() == context.Canceled
			s.mu.Lock()
			delete(s.calls, key)
			s.mu.Unlock()
			close(call.done)
			return call.ips, call.ttl, call.ok
		}
		s.mu.Unlock()
		select {
		case <-call.done:
		case <-network.path.Done():
			return nil, 0, false
		case <-ctx.Done():
			return nil, 0, false
		}
		if !call.cancelled {
			return call.ips, call.ttl, call.ok
		}
	}
}

// forwarded asks the network's resolver query, a forwarded question for domain of qType, or waits
// for the same question asked already: one exchange per question at a time, as for addresses. A
// query that differs from the one being asked in anything but its ID takes no reply made for
// another, and none from an exchange its caller cancelled; it asks after that exchange ended,
// within its own time. One that ended at its time fails those waiting for it too, so a question
// that comes back through the tunnel still ends.
func (s *systemLookup) forwarded(ctx context.Context, network systemNetwork, query []byte, domain string, qType dnsmessage.Type) ([]byte, bool) {
	key := systemKey{path: network.path, generation: network.generation, name: systemName(domain), qType: qType, forwarded: true}
	for {
		s.mu.Lock()
		call := s.calls[key]
		if call == nil {
			// A copy: the caller's query may be a pooled buffer it releases while others compare.
			call = &systemCall{done: make(chan struct{}), query: append([]byte(nil), query...)}
			s.calls[key] = call
			s.mu.Unlock()
			call.reply, _, _, call.ok = network.exchange(ctx, query, domain, qType)
			call.cancelled = !call.ok && ctx.Err() == context.Canceled
			s.mu.Lock()
			delete(s.calls, key)
			s.mu.Unlock()
			close(call.done)
			return call.reply, call.ok
		}
		s.mu.Unlock()
		select {
		case <-call.done:
		case <-network.path.Done():
			return nil, false
		case <-ctx.Done():
			return nil, false
		}
		if !call.cancelled && sameQuery(call.query, query) {
			return call.reply, call.ok
		}
	}
}

// sameQuery reports whether a and b are one query but for their IDs.
func sameQuery(a, b []byte) bool {
	return len(a) == len(b) && len(a) >= 2 && bytes.Equal(a[2:], b[2:])
}

// UsesSystemDNS implements dns.SystemLookup.
func (s *DNS) UsesSystemDNS(domain string) bool {
	return s.system.covers(domain)
}

// SystemExchange implements dns.SystemLookup.
func (s *DNS) SystemExchange(ctx context.Context, domain string, query []byte) ([]byte, bool) {
	if !s.system.covers(domain) {
		return nil, false
	}
	var parser dnsmessage.Parser
	header, err := parser.Start(query)
	if err != nil || header.Response || header.OpCode != 0 {
		return nil, false
	}
	question, err := parser.Question()
	if err != nil || question.Class != dnsmessage.ClassINET || systemName(question.Name.String()) != systemName(domain) {
		return nil, false
	}
	if _, err := parser.Question(); err != dnsmessage.ErrSectionDone {
		return nil, false
	}
	ctx, cancel := context.WithTimeout(ctx, s.system.timeout)
	defer cancel()
	for attempt := 0; attempt < 2 && ctx.Err() == nil; attempt++ {
		network := s.system.network()
		if network.path == nil {
			break
		}
		reply, ok := s.system.forwarded(ctx, network, query, domain, question.Type)
		if !network.current() {
			continue
		}
		if !ok {
			break
		}
		reply = append([]byte(nil), reply...)
		binary.BigEndian.PutUint16(reply, header.ID)
		return reply, true
	}
	return nil, false
}
