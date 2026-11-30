//go:build windows

package main

import (
	"time"

	"github.com/xtls/xray-core/common/log"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// readNetworkAdapters reads the adapters with what otherVPNAdapters asks about each.
func readNetworkAdapters() ([]networkAdapter, error) {
	rows, err := winipcfg.GetIfTable2Ex(winipcfg.MibIfEntryNormalWithoutStatistics)
	if err != nil {
		return nil, err
	}
	routes, err := winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
	if err != nil {
		return nil, err
	}
	addresses, err := winipcfg.GetUnicastIPAddressTable(windows.AF_UNSPEC)
	if err != nil {
		return nil, err
	}
	defaults, addressed := map[winipcfg.LUID]bool{}, map[winipcfg.LUID]bool{}
	for i := range routes {
		if routes[i].DestinationPrefix.PrefixLength == 0 {
			defaults[routes[i].InterfaceLUID] = true
		}
	}
	for i := range addresses {
		if address := addresses[i].Address.Addr(); address.IsValid() && !address.IsLinkLocalUnicast() && !address.IsLoopback() {
			addressed[addresses[i].InterfaceLUID] = true
		}
	}
	adapters := make([]networkAdapter, 0, len(rows))
	for i := range rows {
		row := &rows[i]
		adapters = append(adapters, networkAdapter{
			luid:         uint64(row.InterfaceLUID),
			name:         row.Alias(),
			up:           row.OperStatus == winipcfg.IfOperStatusUp,
			loopback:     row.Type == winipcfg.IfTypeSoftwareLoopback,
			hardware:     row.InterfaceAndOperStatusFlags&winipcfg.IAOSFHardwareInterface != 0,
			transition:   row.TunnelType == winipcfg.TunnelType6to4 || row.TunnelType == winipcfg.TunnelTypeIsatap || row.TunnelType == winipcfg.TunnelTypeTeredo,
			addressed:    addressed[row.InterfaceLUID],
			defaultRoute: defaults[row.InterfaceLUID],
		})
	}
	return adapters, nil
}

// otherVPNWatch keeps the DNS guard's permits for other VPNs' adapters in step with the
// adapters and routes of this PC, from the tunnel's one-second loop.
type otherVPNWatch struct {
	tunnel  uint64
	settled settledAdapters
	seen    uint64    // physicalNetwork's change count at the last read
	read    time.Time // of the last read
	apply   func(others []uint64) error
	failed  bool // the last apply failed; the next read tries again
}

// A route or adapter change that Windows did not announce is still picked up.
const otherVPNReadEvery = 10 * time.Second

func newOtherVPNWatch(tunnel uint64, apply func([]uint64) error) *otherVPNWatch {
	return &otherVPNWatch{tunnel: tunnel, settled: settledAdapters{settle: 2 * time.Second}, apply: apply}
}

// start takes the first reading, before the guard is in place. An adapter that is already there
// passes with the loop's second reading.
func (w *otherVPNWatch) start(now time.Time) {
	w.seen, w.read = physicalNetwork.changes.Load(), now
	if adapters, err := readNetworkAdapters(); err == nil {
		w.settled.update(now, otherVPNAdapters(adapters, w.tunnel))
	}
}

func (w *otherVPNWatch) tick(now time.Time) {
	changes := physicalNetwork.changes.Load()
	if changes == w.seen && !w.settled.pending() && !w.failed && now.Sub(w.read) < otherVPNReadEvery {
		return
	}
	w.seen, w.read = changes, now
	adapters, err := readNetworkAdapters()
	if err != nil {
		return
	}
	others, changed := w.settled.update(now, otherVPNAdapters(adapters, w.tunnel))
	if !changed && !w.failed {
		return
	}
	if err := w.apply(others); err != nil {
		// The guard in place stays as it was: it blocks more, never less.
		if !w.failed {
			log.Record(&log.GeneralMessage{Severity: log.Severity_Warning, Content: "the DNS guard could not follow a change of this PC's adapters; names of another VPN may not resolve: " + err.Error()})
		}
		w.failed = true
		return
	}
	w.failed = false
	var names []string
	for _, luid := range others {
		for _, adapter := range adapters {
			if adapter.luid == luid {
				names = append(names, adapter.name)
			}
		}
	}
	log.Record(&log.GeneralMessage{Severity: log.Severity_Info, Content: otherVPNLine(names)})
}

func otherVPNLine(names []string) string {
	if len(names) == 0 {
		return "no other VPN's adapter is up: DNS lookups leave through the tunnel only"
	}
	line := "DNS servers of these adapters stay reachable beside the tunnel:"
	for i, name := range names {
		if i > 0 {
			line += ","
		}
		line += " " + name
	}
	return line
}
