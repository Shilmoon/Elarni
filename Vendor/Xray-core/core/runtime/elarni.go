package runtime

import (
	"context"
	"sync/atomic"
	"weak"

	dnstypes "github.com/xtls/xray-core/app/dns/types"
	appoutbound "github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/transport/internet"
)

// contextWithDialerFeatures has the dials of ctx use the DNS and the outbounds of instance: upstream's are those of the
// core that started last. Weak: transport dialers keep this function after the core closes (gRPC holds closed clients
// for up to 30 min) and must not keep the core alive.
func contextWithDialerFeatures(ctx context.Context, instance *Instance) context.Context {
	if instance == nil {
		return ctx
	}
	core := weak.Make(instance)
	return internet.ContextWithSystemDialerFeatures(ctx, func() (dnstypes.Client, appoutbound.Manager) {
		instance := core.Value()
		if instance == nil {
			return nil, nil
		}
		if instance.Outbound == nil { // a nil manager in the interface would not be nil
			return instance.DNS, nil
		}
		return instance.DNS, instance.Outbound
	})
}

// ForgetSystemDialer takes this core's DNS and outbounds off the system dialer, when they are still
// what it holds: they keep the core's rules in memory until the next core is made.
func (s *Instance) ForgetSystemDialer() {
	internet.ForgetSystemDialerOf(weak.Make(s))
}

// inboundFailure tells the owner of an instance that an inbound of it ended by itself.
type inboundFailure struct {
	failed atomic.Bool
	hook   atomic.Pointer[func()]
}

// ReportInboundFailure says that an inbound of this instance ended by itself and carries nothing any more, as a
// tun that is gone does. It is the instance's that started the inbound: a late report of one that was stopped
// leaves the instance that replaced it as it is.
func (s *Instance) ReportInboundFailure() {
	if s.failed.CompareAndSwap(false, true) {
		if hook := s.hook.Load(); hook != nil {
			(*hook)()
		}
	}
}

// OnInboundFailure sets what is called when an inbound of this instance ends by itself, so that its owner need
// not ask IsHealthy over and over. A failure reported before is told now; one reported meanwhile may be told
// twice.
func (s *Instance) OnInboundFailure(hook func()) {
	s.hook.Store(&hook)
	if s.failed.Load() {
		hook()
	}
}

// IsHealthy tells whether the instance runs with none of its inbounds ended by itself: what its owner is told
// as running. An instance that is not healthy still has to be closed.
func (s *Instance) IsHealthy() bool { return s.IsRunning() && !s.failed.Load() }
