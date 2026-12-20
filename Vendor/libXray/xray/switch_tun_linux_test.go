//go:build linux && !android

package xray

import "os"

// tunIsRemoved: a tun that is closed is gone from the system.
const tunIsRemoved = true

// mayMakeTun tells whether this process may make a tun (switch_tun_test.go): root, and a system
// that has the device, which a container gets only when it is given.
func mayMakeTun() bool {
	_, err := os.Stat("/dev/net/tun")
	return os.Geteuid() == 0 && err == nil
}
