package xray

import "golang.org/x/sys/windows"

// tunIsRemoved: a closed adapter is kept for the next start of this process, without session and addresses.
const tunIsRemoved = false

// mayMakeTun tells whether this process may make a tun (switch_tun_test.go).
func mayMakeTun() bool { return windows.GetCurrentProcessToken().IsElevated() }
