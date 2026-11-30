//go:build windows

package main

import (
	"net/netip"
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
	wide := map[winipcfg.LUID][]netip.Prefix{} // default routes and halves of one
	for i := range routes {
		if routes[i].DestinationPrefix.PrefixLength == 0 {
			defaults[routes[i].InterfaceLUID] = true
		}
		if routes[i].DestinationPrefix.PrefixLength <= 1 {
			wide[routes[i].InterfaceLUID] = append(wide[routes[i].InterfaceLUID], routes[i].DestinationPrefix.Prefix())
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
			description:  row.Description(),
			kind:         uint32(row.Type),
			full:         takesAllTraffic(wide[row.InterfaceLUID]),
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

// newOtherVPNWatch watches this PC for the tunnel whose adapter has this LUID; apply installs the
// DNS guard with permits for the adapters it is given.
func newOtherVPNWatch(tunnel uint64, apply func([]uint64) error) *otherVPNWatch {
	return &otherVPNWatch{
		tunnel:  tunnel,
		settled: settledAdapters{settle: 2 * time.Second},
		changes: physicalNetwork.changes.Load,
		read:    readNetworkAdapters,
		apply:   apply,
		report: func(warning bool, line string) {
			severity := log.Severity_Info
			if warning {
				severity = log.Severity_Warning
			}
			log.Record(&log.GeneralMessage{Severity: severity, Content: line})
		},
	}
}

// otherVPNs are the other VPNs that are up on this PC.
func otherVPNs() []otherVPN {
	adapters, err := readNetworkAdapters()
	if err != nil {
		return []otherVPN{}
	}
	return vpnAdapters(adapters)
}
