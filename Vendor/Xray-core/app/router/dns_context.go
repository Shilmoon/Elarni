package router

import (
	"context"

	dns "github.com/xtls/xray-core/app/dns/types"
	routing_session "github.com/xtls/xray-core/app/router/session"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

// ResolvableContext is an implementation of routing.Context, with domain resolving capability.
type ResolvableContext struct {
	routing.Context
	ctx       context.Context
	dnsClient dns.Client
	cacheIPs  []net.IP
	hasError  bool
}

// GetTargetIPs overrides original routing.Context's implementation.
func (ctx *ResolvableContext) GetTargetIPs() []net.IP {
	if len(ctx.cacheIPs) > 0 {
		return ctx.cacheIPs
	}

	if ctx.hasError {
		return nil
	}

	if domain := ctx.GetTargetDomain(); len(domain) != 0 {
		// Elarni: the connection only ends the lookup. Its own context names the DNS of the outbound it once took
		// (dns.Client), and the rules look names up in the DNS of the rule set.
		queryCtx, cancel := context.WithCancel(ctx.ctx)
		defer cancel()
		if rc, ok := ctx.Context.(*routing_session.Context); ok && rc.Ctx != nil {
			defer context.AfterFunc(rc.Ctx, cancel)()
		}
		ips, _, err := ctx.dnsClient.LookupIP(queryCtx, domain, dns.IPOption{
			IPv4Enable: true,
			IPv6Enable: true,
			FakeEnable: false,
		})
		if err == nil {
			ctx.cacheIPs = ips
			return ips
		}
		errors.LogInfoInner(queryCtx, err, "resolve ip for ", domain)
	}

	if ips := ctx.Context.GetTargetIPs(); len(ips) != 0 {
		ctx.cacheIPs = ips
		return ips
	}

	ctx.hasError = true
	return nil
}

// contextWithDNSClient creates a new routing context with domain resolving capability: the lookups are made with base.
// Resolved domain IPs can be retrieved by GetTargetIPs().
func contextWithDNSClient(base context.Context, ctx routing.Context, client dns.Client) routing.Context {
	return &ResolvableContext{Context: ctx, ctx: base, dnsClient: client}
}
