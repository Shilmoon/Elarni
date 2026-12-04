package dns

import (
	"context"
	"encoding/binary"
	"net"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	xnet "github.com/xtls/xray-core/common/net"
	"golang.org/x/net/dns/dnsmessage"
)

var (
	resolverMu              sync.Mutex
	installOnce             sync.Once
	installed               *net.Resolver
	fallbackResolver        *net.Resolver
	fallbackDialer          *net.Dialer
	activeConfig            atomic.Pointer[resolverConfig]
	useAndroidFallback      atomic.Bool
	fallbackDialOverride    atomic.Pointer[func(ctx context.Context, network, address string) (net.Conn, error)]
	androidFallbackResolver atomic.Pointer[net.Resolver]
)

func init() {
	useAndroidFallback.Store(runtime.GOOS == "android")
}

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
	if override := fallbackDialOverride.Load(); override != nil {
		return (*override)(ctx, network, address)
	}
	if useAndroidFallback.Load() {
		r := androidFallbackResolver.Load()
		if r == nil {
			r = fallbackResolver
		}
		// streamConn does not implement net.PacketConn, so Go's pure-Go resolver frames both
		// "udp" and "tcp" exchanges with the 2-byte RFC 1035/7766 length prefix streamConn expects.
		return &streamConn{ctx: ctx, exchange: func(ctx context.Context, query []byte, key question, id uint16) ([]byte, error) {
			return resolveViaFallback(ctx, r, query, key, id)
		}}, nil
	}
	if fallbackResolver != nil && fallbackResolver.Dial != nil {
		return fallbackResolver.Dial(ctx, network, address)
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
// started after a network swap cannot coalesce into one begun on the previous network. Returns
// true when lookupGroup.m was located and cleared.
//
// Caveat: clearing lookupGroup.m causes net.Resolver's ForgetUnshared to return true for any
// already-forgotten in-flight key; if two identical lookups were coalesced before a swap and the
// originating caller's context cancels first, the pre-swap lookup cancels for the remaining
// pre-swap waiter instead of staying alive.
func forgetInFlightLookups(r *net.Resolver) bool {
	if r == nil {
		return false
	}
	group := reflect.ValueOf(r).Elem().FieldByName("lookupGroup")
	if !group.IsValid() || group.Kind() != reflect.Struct {
		return false
	}
	muField := group.FieldByName("mu")
	mField := group.FieldByName("m")
	if !muField.IsValid() || !mField.IsValid() || mField.Kind() != reflect.Map {
		return false
	}
	if !muField.CanAddr() || !mField.CanAddr() {
		return false
	}
	mu, ok := reflect.NewAt(muField.Type(), unsafe.Pointer(muField.UnsafeAddr())).Interface().(*sync.Mutex)
	if !ok {
		return false
	}
	mu.Lock()
	reflect.NewAt(mField.Type(), unsafe.Pointer(mField.UnsafeAddr())).Elem().SetZero()
	mu.Unlock()
	return true
}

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
	host := strings.TrimSuffix(key.name, ".")
	ips, err := r.LookupNetIP(ctx, network, host)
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
