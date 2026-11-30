//go:build !linux || android

package xray

import "net/netip"

// listeningHere is nil here: on Windows the mover resets a connection this host accepted as any
// other, and elsewhere no caller gives it routed.
var listeningHere func() (map[netip.AddrPort]struct{}, error)

// ephemeralPorts is nil here, as listeningHere is.
var ephemeralPorts func() ([2]uint16, error)
