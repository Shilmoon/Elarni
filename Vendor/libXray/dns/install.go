package dns

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"reflect"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	xnet "github.com/xtls/xray-core/common/net"
	"golang.org/x/net/dns/dnsmessage"
)

var (
	resolverMu       sync.Mutex
	installOnce      sync.Once
	installed        *net.Resolver
	fallbackResolver *net.Resolver
	fallbackDialer   *net.Dialer
	activeConfig     atomic.Pointer[resolverConfig]
)

func installWrapperOnce() {
	installOnce.Do(func() {
		fallbackResolver = net.DefaultResolver
		fallbackDialer = &net.Dialer{Timeout: resolverTimeout, Resolver: fallbackResolver}
		installed = &net.Resolver{
			PreferGo: true,
			Dial:     dispatchDial,
		}
		// Install one immutable *net.Resolver once so concurrent live lookups never race
		// on net.DefaultResolver / xnet.DefaultResolver pointer writes during network swaps.
		net.DefaultResolver, xnet.DefaultResolver = installed, installed
	})
}

func dispatchDial(ctx context.Context, network, address string) (net.Conn, error) {
	if cfg := activeConfig.Load(); cfg != nil {
		return cfg.dial(ctx, network, address)
	}
	if fallbackResolver != nil && fallbackResolver.Dial != nil {
		return fallbackResolver.Dial(ctx, network, address)
	}
	if runtime.GOOS == "android" {
		if network == "udp" {
			return &systemFallbackConn{ctx: ctx, resolver: fallbackResolver}, nil
		}
		return &streamConn{ctx: ctx, exchange: func(ctx context.Context, query []byte, key question, id uint16) ([]byte, error) {
			return resolveViaFallback(ctx, fallbackResolver, query, key, id)
		}}, nil
	}
	return fallbackDialer.DialContext(ctx, network, address)
}

// setDNS installs the immutable wrapper resolver once and swaps its active server list atomically.
// On updates it clears Go's per-Resolver singleflight map under its mutex so new lookups never
// coalesce into in-flight lookups whose A/AAAA answers came from the previous network.
func setDNS(server string, protect protectSocket, stagger time.Duration) error {
	resolverMu.Lock()
	defer resolverMu.Unlock()
	installWrapperOnce()
	if cfg := activeConfig.Load(); cfg != nil {
		if err := cfg.update(server); err != nil {
			return err
		}
		forgetInFlightLookups(installed)
		return nil
	}
	_, config, err := newConfigurableResolver(server, protect, stagger)
	if err != nil {
		return err
	}
	activeConfig.Store(config)
	forgetInFlightLookups(installed)
	return nil
}

// resetDNS clears the active VPN resolver configuration, aborts its running exchanges, and
// returns lookups to the original resolver without mutating net.DefaultResolver.
func resetDNS() {
	resolverMu.Lock()
	defer resolverMu.Unlock()
	cfg := activeConfig.Swap(nil)
	if cfg == nil {
		return
	}
	cfg.close()
	forgetInFlightLookups(installed)
}

// forgetInFlightLookups resets Go's per-Resolver singleflight table under its mutex so a lookup
// started after a network swap cannot coalesce into one begun on the previous network.
func forgetInFlightLookups(r *net.Resolver) {
	if r == nil {
		return
	}
	group := reflect.ValueOf(r).Elem().FieldByName("lookupGroup")
	if !group.IsValid() || group.Kind() != reflect.Struct {
		return
	}
	muField := group.FieldByName("mu")
	mField := group.FieldByName("m")
	if !muField.IsValid() || !mField.IsValid() || mField.Kind() != reflect.Map {
		return
	}
	if !muField.CanAddr() || !mField.CanAddr() {
		return
	}
	mu, ok := reflect.NewAt(muField.Type(), unsafe.Pointer(muField.UnsafeAddr())).Interface().(*sync.Mutex)
	if !ok {
		return
	}
	mu.Lock()
	reflect.NewAt(mField.Type(), unsafe.Pointer(mField.UnsafeAddr())).Elem().SetZero()
	mu.Unlock()
}

// systemFallbackConn lets Android fall back to Bionic (cgo) resolution after resetDNS while
// keeping net.DefaultResolver pointed at the single immutable wrapper.
type systemFallbackConn struct {
	ctx      context.Context
	resolver *net.Resolver
	mu       sync.Mutex
	reply    []byte
	err      error
}

func (c *systemFallbackConn) Write(p []byte) (int, error) {
	key, id, ok := parseQuery(p)
	if !ok {
		c.mu.Lock()
		c.err = errUnparsedQuery
		c.mu.Unlock()
		return 0, errUnparsedQuery
	}
	reply, err := resolveViaFallback(c.ctx, c.resolver, p, key, id)
	c.mu.Lock()
	c.reply, c.err = reply, err
	c.mu.Unlock()
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *systemFallbackConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return 0, c.err
	}
	if len(c.reply) == 0 {
		return 0, io.EOF
	}
	n := copy(p, c.reply)
	c.reply = c.reply[n:]
	return n, nil
}

func (c *systemFallbackConn) Close() error                       { return nil }
func (c *systemFallbackConn) LocalAddr() net.Addr                { return &net.UDPAddr{} }
func (c *systemFallbackConn) RemoteAddr() net.Addr               { return &net.UDPAddr{} }
func (c *systemFallbackConn) SetDeadline(_ time.Time) error      { return nil }
func (c *systemFallbackConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *systemFallbackConn) SetWriteDeadline(_ time.Time) error { return nil }

func resolveViaFallback(ctx context.Context, r *net.Resolver, _ []byte, key question, id uint16) ([]byte, error) {
	if r == nil {
		return nil, errResolverClosed
	}
	var network string
	switch key.qtype {
	case dnsmessage.TypeA:
		network = "ip4"
	case dnsmessage.TypeAAAA:
		network = "ip6"
	default:
		return nil, errResolverClosed
	}
	ips, err := r.LookupNetIP(ctx, network, key.name)
	if err != nil {
		return nil, err
	}
	name, err := dnsmessage.NewName(key.name)
	if err != nil {
		return nil, err
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, Response: true, RecursionAvailable: true})
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(dnsmessage.Question{Name: name, Type: key.qtype, Class: key.class}); err != nil {
		return nil, err
	}
	if err := b.StartAnswers(); err != nil {
		return nil, err
	}
	hdr := dnsmessage.ResourceHeader{Name: name, Type: key.qtype, Class: key.class, TTL: 60}
	for _, ip := range ips {
		ip = ip.Unmap()
		if key.qtype == dnsmessage.TypeA && ip.Is4() {
			if err := b.AResource(hdr, dnsmessage.AResource{A: ip.As4()}); err != nil {
				return nil, err
			}
		} else if key.qtype == dnsmessage.TypeAAAA && ip.Is6() {
			if err := b.AAAAResource(hdr, dnsmessage.AAAAResource{AAAA: ip.As16()}); err != nil {
				return nil, err
			}
		}
	}
	reply, err := b.Finish()
	if err != nil {
		return nil, err
	}
	if len(reply) >= 2 {
		binary.BigEndian.PutUint16(reply[:2], id)
	}
	return reply, nil
}
