//go:build !windows

package hysteria

import "syscall"

var errNetworkUnreachable error = syscall.ENETUNREACH
