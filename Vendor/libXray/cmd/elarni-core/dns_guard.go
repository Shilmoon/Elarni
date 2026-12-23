package main

import (
	"errors"
	"net/netip"
	"sync"
)

// guardFilter is one filter of the Windows DNS guard before protectDNS encodes it for WFP.
// Within the guard's sublayer the matching filter with the highest weight decides.
// It has no build tag, so its tests run on every platform.
type guardFilter struct {
	v6      bool         // FWPM_LAYER_ALE_AUTH_CONNECT_V6, else _V4
	permit  bool         // else block
	weight  uintptr      // FWP_UINT8
	dns     uintptr      // the IP protocol of a connection to remote port 53; 0 for any connection
	service bool         // only a TCP connection of the DNS Client service, to any port: its DoH and DoT
	program int          // 1 + the index of the one program it matches; 0 for every program
	adapter int          // 1 + the index of the one other adapter whose connections it matches; 0 for every interface
	remote  netip.Prefix // the remote addresses it matches; the zero prefix for any
	offLink bool         // only a connection whose local interface is not the tunnel
}

// The weights of the guard's filters. A question of System DNS gets out past the block of the DNS
// Client service only: not to port 53 or a protected route.
const (
	weightServiceBlock = iota + 1
	weightServiceAsks
	weightBlock
	weightPermit
)

// A resolver the user runs on this PC (dnscrypt-proxy, Acrylic, AdGuard Home) listens on
// loopback. Its own lookups to its upstream servers are other connections: a plain one
// to port 53 that would leave off the tunnel is still blocked.
var loopbackDNS = [2]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}

// guardFilters is the DNS guard of a tunnel. Off the tunnel, port 53 is blocked except for
// the helper (program 1), loopback and the adapters of other VPNs (otherVPNAdapters): a name
// that another VPN serves is asked of that VPN's resolver through that VPN's adapter, and
// Windows sends it nowhere else. With protected routes, connections to them are blocked off
// the tunnel too, except for the programs that must reach the servers; nothing may leave
// outside the tunnel then, so the other adapters get no permit.
//
// Windows asks the DNS servers of every adapter at once, and those with DoH or DoT on other ports
// than 53: the DNS Client service's TCP connections are held to the same places as port 53. It is
// matched as a service, not by ports or servers: a server may use any port, DDR may name another
// address, and the HTTPS of other programs, a browser's own DoH with it, is routed as ever. The
// service has no DNS over QUIC, and its UDP is also the local network's mDNS and LLMNR.
func guardFilters(programs, adapters int, protected []netip.Prefix) []guardFilter {
	var filters []guardFilter
	for family, v6 := range []bool{false, true} {
		if len(protected) > 0 {
			for program := 1; program <= programs; program++ {
				filters = append(filters, guardFilter{v6: v6, permit: true, weight: weightPermit, program: program})
			}
		}
		for _, protocol := range []uintptr{6, 17} {
			filters = append(filters,
				guardFilter{v6: v6, permit: true, weight: weightPermit, dns: protocol, program: 1},
				guardFilter{v6: v6, permit: true, weight: weightPermit, dns: protocol, remote: loopbackDNS[family]},
				guardFilter{v6: v6, weight: weightBlock, dns: protocol, offLink: true})
			for adapter := 1; adapter <= adapters && len(protected) == 0; adapter++ {
				filters = append(filters, guardFilter{v6: v6, permit: true, weight: weightPermit, dns: protocol, adapter: adapter})
			}
		}
		filters = append(filters,
			guardFilter{v6: v6, permit: true, weight: weightPermit, service: true, remote: loopbackDNS[family]},
			guardFilter{v6: v6, weight: weightServiceBlock, service: true, offLink: true})
		for adapter := 1; adapter <= adapters && len(protected) == 0; adapter++ {
			filters = append(filters, guardFilter{v6: v6, permit: true, weight: weightPermit, service: true, adapter: adapter})
		}
	}
	for _, prefix := range protected {
		filters = append(filters, guardFilter{v6: !prefix.Addr().Is4(), weight: weightBlock, remote: prefix, offLink: true})
	}
	return filters
}

// askingFilters let the DNS Client service's connections out through one adapter (adapter 1).
func askingFilters() []guardFilter {
	return []guardFilter{
		{permit: true, weight: weightServiceAsks, service: true, adapter: 1},
		{v6: true, permit: true, weight: weightServiceAsks, service: true, adapter: 1},
	}
}

// tunnelDNSGuard is the DNS guard of one tunnel. System DNS has the DNS Client service ask for the
// names the profile lists (DnsQueryRaw), over the same encrypted connections that would carry every
// other name off the tunnel. The guard blocks them, except while such a question is asked.
type tunnelDNSGuard struct {
	// install puts the guard in place of the one before, or fails and leaves that (protectDNS).
	install func(luid uint64, others []uint64, protected, named []netip.Prefix) error
	// luid is the lasting identity of the interface index, as long as it is still the one of the
	// adapter with that GUID (adapterLUID).
	luid func(index uint32, adapter string) (uint64, error)
	// open adds askingFilters for the interface to the guard in place, until close is called or
	// this process ends (openDNSClient).
	open func(luid uint64) (close func(), err error)

	mu       sync.Mutex
	placed   bool                   // install has succeeded
	ended    bool                   // the guard is no longer this tunnel's to change
	openings map[uint64]*dnsOpening // by the LUID asked: Windows gives an index to another adapter
}

// dnsOpening is shared by the questions asked on one interface at the same time.
type dnsOpening struct {
	asking int
	close  func() // nil while nothing is open
}

func (o *dnsOpening) shut() {
	if o.close != nil {
		o.close()
		o.close = nil
	}
}

var errGuardEnded = errors.New("dns_guard_ended")

func (g *tunnelDNSGuard) protect(luid uint64, others []uint64, protected, named []netip.Prefix) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ended {
		return errGuardEnded
	}
	for _, opening := range g.openings { // Windows replaces no guard with an opening in it.
		opening.shut()
	}
	err := g.install(luid, others, protected, named)
	g.placed = g.placed || err == nil
	for luid, opening := range g.openings {
		if g.placed {
			// Without it the question fails; System DNS goes on to the profile's name servers then.
			opening.close, _ = g.open(luid)
		}
	}
	return err
}

// ask lets the service's encrypted connections out on the interface index, the adapter with that
// GUID, until done is called.
func (g *tunnelDNSGuard) ask(index uint32, adapter string) (done func(), err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ended {
		return nil, errGuardEnded
	}
	luid, err := g.luid(index, adapter)
	if err != nil {
		return nil, err
	}
	opening := g.openings[luid]
	if opening == nil {
		opening = &dnsOpening{}
	}
	if g.placed && opening.close == nil {
		if opening.close, err = g.open(luid); err != nil {
			return nil, err
		}
	}
	opening.asking++
	if g.openings == nil {
		g.openings = map[uint64]*dnsOpening{}
	}
	g.openings[luid] = opening
	return sync.OnceFunc(func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		if opening.asking--; opening.asking == 0 {
			opening.shut()
			delete(g.openings, luid)
		}
	}), nil
}

// end blocks the service again and leaves the guard as it is: the caller releases it or keeps it.
// A question that ends later changes nothing.
func (g *tunnelDNSGuard) end() {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, opening := range g.openings {
		opening.shut()
	}
	g.ended = true
}
