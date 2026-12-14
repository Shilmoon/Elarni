package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"runtime"
	"strconv"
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

func ensureFQDN(name string) string {
	if name == "" || strings.HasSuffix(name, ".") {
		return name
	}
	return name + "."
}

func splitTXTChunks(text string) []string {
	if len(text) == 0 {
		return []string{""}
	}
	chunks := make([]string, 0, (len(text)+254)/255)
	for len(text) > 255 {
		chunks = append(chunks, text[:255])
		text = text[255:]
	}
	if len(text) > 0 {
		chunks = append(chunks, text)
	}
	return chunks
}

// reversePTRToIP converts an in-addr.arpa. or ip6.arpa. PTR query name back to its IP string
// so net.Resolver.LookupAddr can answer PTR lookups through the fallback resolver.
func reversePTRToIP(qname string) (string, bool) {
	lower := strings.ToLower(strings.TrimSuffix(qname, "."))
	if rest, ok := strings.CutSuffix(lower, ".in-addr.arpa"); ok {
		parts := strings.Split(rest, ".")
		if len(parts) != 4 {
			return "", false
		}
		var b [4]byte
		for i := range 4 {
			v, err := strconv.ParseUint(parts[3-i], 10, 8)
			if err != nil {
				return "", false
			}
			b[i] = byte(v)
		}
		return netip.AddrFrom4(b).String(), true
	}
	if rest, ok := strings.CutSuffix(lower, ".ip6.arpa"); ok {
		parts := strings.Split(rest, ".")
		if len(parts) != 32 {
			return "", false
		}
		var b [16]byte
		for i := range 16 {
			hi, err1 := strconv.ParseUint(parts[31-2*i], 16, 4)
			lo, err2 := strconv.ParseUint(parts[30-2*i], 16, 4)
			if err1 != nil || err2 != nil {
				return "", false
			}
			b[i] = byte(hi<<4 | lo)
		}
		return netip.AddrFrom16(b).String(), true
	}
	return "", false
}

func buildFallbackReply(id uint16, name dnsmessage.Name, key question, rcode dnsmessage.RCode, writeAnswers func(*dnsmessage.Builder) error) ([]byte, error) {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:                 id,
		Response:           true,
		RecursionAvailable: true,
		RCode:              rcode,
	})
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(dnsmessage.Question{Name: name, Type: key.qtype, Class: key.class}); err != nil {
		return nil, err
	}
	if err := b.StartAnswers(); err != nil {
		return nil, err
	}
	if writeAnswers != nil {
		if err := writeAnswers(&b); err != nil {
			return nil, err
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

func isNotFoundDNSError(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

// resolveViaFallback delegates post-resetDNS queries on Android to fallbackResolver (the original
// net.DefaultResolver before setDNS), preserving exact parity with restoring net.DefaultResolver:
// bionic cgo answers A/AAAA/CNAME/PTR, while TXT/SRV/MX/NS delegate to r's Go lookup methods
// (answering when r has a reachable resolver, or returning r's transport error on stock Android
// without /etc/resolv.conf, matching main). Only *net.DNSError{IsNotFound: true} maps to NXDOMAIN.
func resolveViaFallback(ctx context.Context, r *net.Resolver, _ []byte, key question, id uint16) ([]byte, error) {
	return resolveHost(ctx, r, key, id, strings.TrimSuffix(key.name, "."))
}

// Scoped system requests retain the final dot: search suffixes are outside the allowlist.
func resolveHost(ctx context.Context, r *net.Resolver, key question, id uint16, host string) ([]byte, error) {
	if r == nil {
		return nil, errResolverClosed
	}
	name, err := dnsmessage.NewName(key.name)
	if err != nil {
		return nil, err
	}
	hdr := dnsmessage.ResourceHeader{Name: name, Type: key.qtype, Class: key.class, TTL: 60}
	switch key.qtype {
	case dnsmessage.TypeA, dnsmessage.TypeAAAA:
		network := "ip4"
		if key.qtype == dnsmessage.TypeAAAA {
			network = "ip6"
		}
		ips, err := r.LookupNetIP(ctx, network, host)
		if err != nil {
			if isNotFoundDNSError(err) {
				return buildFallbackReply(id, name, key, dnsmessage.RCodeNameError, nil)
			}
			return nil, err
		}
		return buildFallbackReply(id, name, key, dnsmessage.RCodeSuccess, func(b *dnsmessage.Builder) error {
			for _, ip := range ips {
				ip = ip.Unmap()
				if key.qtype == dnsmessage.TypeA && ip.Is4() {
					if err := b.AResource(hdr, dnsmessage.AResource{A: ip.As4()}); err != nil {
						return err
					}
				} else if key.qtype == dnsmessage.TypeAAAA && ip.Is6() {
					if err := b.AAAAResource(hdr, dnsmessage.AAAAResource{AAAA: ip.As16()}); err != nil {
						return err
					}
				}
			}
			return nil
		})
	case dnsmessage.TypeTXT:
		records, err := r.LookupTXT(ctx, host)
		if err != nil {
			if isNotFoundDNSError(err) {
				return buildFallbackReply(id, name, key, dnsmessage.RCodeNameError, nil)
			}
			return nil, err
		}
		return buildFallbackReply(id, name, key, dnsmessage.RCodeSuccess, func(b *dnsmessage.Builder) error {
			for _, record := range records {
				if err := b.TXTResource(hdr, dnsmessage.TXTResource{TXT: splitTXTChunks(record)}); err != nil {
					return err
				}
			}
			return nil
		})
	case dnsmessage.TypeSRV:
		_, records, err := r.LookupSRV(ctx, "", "", host)
		if err != nil {
			if isNotFoundDNSError(err) {
				return buildFallbackReply(id, name, key, dnsmessage.RCodeNameError, nil)
			}
			return nil, err
		}
		return buildFallbackReply(id, name, key, dnsmessage.RCodeSuccess, func(b *dnsmessage.Builder) error {
			for _, record := range records {
				target, err := dnsmessage.NewName(ensureFQDN(record.Target))
				if err != nil {
					continue
				}
				if err := b.SRVResource(hdr, dnsmessage.SRVResource{
					Priority: record.Priority,
					Weight:   record.Weight,
					Port:     record.Port,
					Target:   target,
				}); err != nil {
					return err
				}
			}
			return nil
		})
	case dnsmessage.TypeMX:
		records, err := r.LookupMX(ctx, host)
		if err != nil {
			if isNotFoundDNSError(err) {
				return buildFallbackReply(id, name, key, dnsmessage.RCodeNameError, nil)
			}
			return nil, err
		}
		return buildFallbackReply(id, name, key, dnsmessage.RCodeSuccess, func(b *dnsmessage.Builder) error {
			for _, record := range records {
				mxName, err := dnsmessage.NewName(ensureFQDN(record.Host))
				if err != nil {
					continue
				}
				if err := b.MXResource(hdr, dnsmessage.MXResource{Pref: record.Pref, MX: mxName}); err != nil {
					return err
				}
			}
			return nil
		})
	case dnsmessage.TypeNS:
		records, err := r.LookupNS(ctx, host)
		if err != nil {
			if isNotFoundDNSError(err) {
				return buildFallbackReply(id, name, key, dnsmessage.RCodeNameError, nil)
			}
			return nil, err
		}
		return buildFallbackReply(id, name, key, dnsmessage.RCodeSuccess, func(b *dnsmessage.Builder) error {
			for _, record := range records {
				nsName, err := dnsmessage.NewName(ensureFQDN(record.Host))
				if err != nil {
					continue
				}
				if err := b.NSResource(hdr, dnsmessage.NSResource{NS: nsName}); err != nil {
					return err
				}
			}
			return nil
		})
	case dnsmessage.TypeCNAME:
		cname, err := r.LookupCNAME(ctx, host)
		if err != nil {
			if isNotFoundDNSError(err) {
				return buildFallbackReply(id, name, key, dnsmessage.RCodeNameError, nil)
			}
			return nil, err
		}
		fqdn := ensureFQDN(cname)
		return buildFallbackReply(id, name, key, dnsmessage.RCodeSuccess, func(b *dnsmessage.Builder) error {
			if fqdn == "" || strings.EqualFold(fqdn, key.name) {
				return nil
			}
			target, err := dnsmessage.NewName(fqdn)
			if err != nil {
				return err
			}
			return b.CNAMEResource(hdr, dnsmessage.CNAMEResource{CNAME: target})
		})
	case dnsmessage.TypePTR:
		ip, ok := reversePTRToIP(key.name)
		if !ok {
			return buildFallbackReply(id, name, key, dnsmessage.RCodeNotImplemented, nil)
		}
		names, err := r.LookupAddr(ctx, ip)
		if err != nil {
			if isNotFoundDNSError(err) {
				return buildFallbackReply(id, name, key, dnsmessage.RCodeNameError, nil)
			}
			return nil, err
		}
		return buildFallbackReply(id, name, key, dnsmessage.RCodeSuccess, func(b *dnsmessage.Builder) error {
			for _, ptr := range names {
				ptrName, err := dnsmessage.NewName(ensureFQDN(ptr))
				if err != nil {
					continue
				}
				if err := b.PTRResource(hdr, dnsmessage.PTRResource{PTR: ptrName}); err != nil {
					return err
				}
			}
			return nil
		})
	default:
		return buildFallbackReply(id, name, key, dnsmessage.RCodeNotImplemented, nil)
	}
}
