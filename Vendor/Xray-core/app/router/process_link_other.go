//go:build !windows

package router

import "path/filepath"

// LocalRulePath reports a rule's path that this computer's disk may be asked about: any, here.
func LocalRulePath(string) bool { return true }

// realRulePath returns the path that a path leads to through its links, which is where macOS and
// Linux report a program that runs from it. Empty for a path that is gone, leads nowhere or
// cannot be read.
func realRulePath(path string) (real string, elsewhere bool) {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", false
	}
	return real, false
}
