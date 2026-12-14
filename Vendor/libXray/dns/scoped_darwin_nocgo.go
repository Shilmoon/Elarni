//go:build darwin && !cgo

package dns

// UseScopedSystemDNS needs cgo, for mDNSResponder: without it System DNS has no resolver here, and
// the names listed for it go to the profile's resolvers.
func UseScopedSystemDNS() (remove func()) { return func() {} }
