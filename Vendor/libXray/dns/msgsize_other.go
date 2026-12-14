//go:build !windows

package dns

// datagramTooLong is Windows-only: elsewhere a longer datagram is truncated without an error.
func datagramTooLong(error) bool { return false }
