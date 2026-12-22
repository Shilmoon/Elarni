//go:build !linux

package internet

import "net"

func forceUDPBuffers(*net.UDPConn) {}
