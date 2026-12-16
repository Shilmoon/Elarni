package dns

import (
	"context"
	goerrors "errors"

	"github.com/xtls/xray-core/common/net"
)

// Elarni: a core that holds the rules of several tunnels holds a DNS for each (app/router/
// rule_sets.go), and a flow keeps the one it began with: every name looked up for it, when it
// is routed and later, when its outbound dials, is asked there.

type terminalContextError string

func (e terminalContextError) Error() string     { return string(e) }
func (e terminalContextError) RetryFutile() bool { return true }

// ErrContextLimitExceeded is returned when the active F5 DNS context cap is exhausted; callers
// must fail closed and never reuse another owner's context.
var ErrContextLimitExceeded error = terminalContextError("dns context limit exceeded")

// ErrStaleContext is returned when a lookup arrives with an F5 DNS context generation already
// superseded by a newer active context in the same owner slot.
var ErrStaleContext error = terminalContextError("stale dns context")

// IsTerminalContextError reports whether err is a fail-closed F5 DNS context error that callers
// must propagate immediately without falling through to system DNS or fallback retries.
func IsTerminalContextError(err error) bool {
	return goerrors.Is(err, ErrContextLimitExceeded) || goerrors.Is(err, ErrStaleContext)
}

// ContextClient is implemented by a DNS Client that resolves lookups inside the isolated F5 DNS
// context carried on ctx (or falls back to its base view when ctx carries none) (Elarni F5).
type ContextClient interface {
	LookupIPContext(ctx context.Context, domain string, option IPOption) ([]net.IP, uint32, error)
}

// PolicyContextRetirer is implemented by a DNS Client that retires isolated F5 contexts when a
// policy group's selection/availability changes or when a global Recovery move leaves a rule set.
type PolicyContextRetirer interface {
	RetirePolicyGroup(policyGroup string, beforeGeneration uint64)
	RetireRuleSet(ruleSet string)
}

type flowClientKey struct{}

// ContextWithFlowClient returns ctx for a flow whose names client resolves.
func ContextWithFlowClient(ctx context.Context, client Client) context.Context {
	return context.WithValue(ctx, flowClientKey{}, client)
}

// FlowClient returns the DNS of the flow of ctx: the one it began with, or fallback for a flow
// that was given none.
func FlowClient(ctx context.Context, fallback Client) Client {
	if ctx != nil {
		if client, ok := ctx.Value(flowClientKey{}).(Client); ok && client != nil {
			return client
		}
	}
	return fallback
}

// PathMover is a DNS that is told when the server its own queries go by changes: the router
// tells the DNS of a rule set when a move gives that set another server (Elarni). Connections to
// name servers that were made through the server before then take no new query.
type PathMover interface {
	PathMoved()
}

// StandbyClient is a DNS that answers for the checks of a server that stands by while another is
// in use (Elarni): Standby asks what the DNS asks, and its answers count as given to no app.
type StandbyClient interface {
	Standby() Client
}
