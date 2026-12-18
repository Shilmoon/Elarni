//go:build linux && !android

package xray

import "os"

// tunIsRemoved: a tun that is closed is gone from the system.
const tunIsRemoved = true

// mayMakeTun tells whether this process may make a tun (switch_tun_test.go).
func mayMakeTun() bool { return os.Geteuid() == 0 }
