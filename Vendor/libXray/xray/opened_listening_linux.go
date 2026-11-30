//go:build linux && !android

package xray

import (
	"errors"
	"os"

	xnet "github.com/xtls/xray-core/common/net"
)

// listeningHere lists the addresses this host's TCP sockets listen on: with a per-app gate the
// firewall keeps an older connection on its network, and the mover leaves alone those this host
// accepted (acceptedHere).
var listeningHere = xnet.ListeningTCPAddresses

// ephemeralPorts is the range the kernel picks a connection's own port from, for IPv4 and IPv6
// alike: a connection whose local port lies outside it was accepted here, or bound on purpose.
var ephemeralPorts = func() ([2]uint16, error) {
	text, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	if err != nil {
		return [2]uint16{}, err
	}
	ports, ok := portRange(string(text))
	if !ok {
		return [2]uint16{}, errors.New("unreadable ip_local_port_range")
	}
	return ports, nil
}
