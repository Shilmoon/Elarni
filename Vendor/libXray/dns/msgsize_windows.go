package dns

import (
	"errors"
	"syscall"
)

// datagramTooLong reports Windows' WSAEMSGSIZE: a datagram longer than the read buffer, which
// Windows reports as an error after filling the buffer with its first bytes (Unix truncates it
// silently instead).
func datagramTooLong(err error) bool {
	return errors.Is(err, syscall.Errno(10040))
}
