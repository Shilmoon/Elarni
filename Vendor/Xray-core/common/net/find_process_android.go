//go:build android

package net

import (
	"github.com/xtls/xray-core/common/errors"
)

var androidProcessFinder socketFinder

func RegisterAndroidProcessFinder(f func(network, srcIP string, srcPort uint16, destIP string, destPort uint16) (int, string, string, error)) {
	androidProcessFinder = f
}

func FindProcess(network, srcIP string, srcPort uint16, destIP string, destPort uint16) (int, string, string, error) {
	if androidProcessFinder != nil {
		return androidProcessFinder(network, srcIP, srcPort, destIP, destPort)
	}
	return 0, "", "", errors.New("android process lookup must be registered before use")
}

// PrefetchSocketOwner starts looking up a new flow's owner while its socket still exists,
// when a router has process rules; nil when none has.
func PrefetchSocketOwner(source, destination Destination) *SocketOwner {
	return prefetchSocketOwner(source, destination, androidProcessFinder)
}
