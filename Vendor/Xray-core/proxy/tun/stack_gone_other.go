//go:build !unix && !windows

package tun

// tunGoneErrors are the read errors of a tun whose device is no more, see tunGone (Elarni)
var tunGoneErrors []error
