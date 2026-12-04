//go:build windows

package tun

import "golang.org/x/sys/windows"

// tunGoneErrors are the read errors of a tun whose device is no more, see tunGone. Wintun's end of a session,
// ERROR_HANDLE_EOF, already reads as closed; ERROR_INVALID_DATA is a corrupt ring, which no later read can
// recover from: wireguard-go ends its device on it too (Elarni)
var tunGoneErrors = []error{windows.ERROR_INVALID_DATA}
