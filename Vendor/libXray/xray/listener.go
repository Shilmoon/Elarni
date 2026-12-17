package xray

import "sync/atomic"

// The hosts asked the core every 2 s whether it still ran and where its selector was, which kept an
// idle phone's processor awake. The core tells them instead, and they ask when told.
var coreListener atomic.Pointer[func()]

// policyListener is notified when managed policy group state changes (manual live selection,
// atomic policy reload, or automatic group transitions). It stays independent of coreListener so
// policy switches never spuriously signal inbound failure or global Recovery moves (F5).
var policyListener atomic.Pointer[func()]

// SetCoreListener sets what is told that the running core changed by itself: it no longer carries
// traffic (GetXrayState) or its selector moved to another server, ran out of servers or found one
// again (ReadFailover). The call carries nothing and comes on a goroutine of its own, so the host
// may call back into the core from it; it reads the state then. One call may stand for several
// changes, and one may come for a core that was stopped since. nil removes the listener.
func SetCoreListener(listener func()) {
	if listener == nil {
		coreListener.Store(nil)
		return
	}
	coreListener.Store(&listener)
}

func coreChanged() {
	if listener := coreListener.Load(); listener != nil {
		go (*listener)()
	}
}

// SetPolicyListener sets what is told when managed policy group state changes (ReadPolicyGroups).
// The call carries nothing and comes on a goroutine of its own so the host may call back into the
// core from it. One call may stand for several changes, and one may arrive after the session has
// stopped. nil removes the listener.
func SetPolicyListener(listener func()) {
	if listener == nil {
		policyListener.Store(nil)
		return
	}
	policyListener.Store(&listener)
}

func policyChanged() {
	if listener := policyListener.Load(); listener != nil {
		go (*listener)()
	}
}
