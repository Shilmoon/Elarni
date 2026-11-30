//go:build !windows && !darwin

package libXray

// Service rules name Windows services.
func serviceInstalled(string) bool { return true }

// Command shims are macOS's.
func commandShim(string) bool { return false }
