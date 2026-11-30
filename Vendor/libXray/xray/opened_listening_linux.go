//go:build linux && !android

package xray

import xnet "github.com/xtls/xray-core/common/net"

// listeningHere lists the addresses this host's TCP sockets listen on: with a per-app gate the
// firewall keeps an older connection on its network, and the mover leaves alone those this host
// accepted (acceptedHere).
var listeningHere = xnet.ListeningTCPAddresses
