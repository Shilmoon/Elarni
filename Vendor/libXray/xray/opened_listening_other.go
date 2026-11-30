//go:build !linux || android

package xray

import "net/netip"

// listeningHere is nil here: on Windows the mover resets a connection this host accepted as any
// other, and elsewhere no caller gives it routed.
var listeningHere func() (map[netip.AddrPort]struct{}, error)
