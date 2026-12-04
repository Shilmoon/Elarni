package dns

import "context"

// Elarni: a core that holds the rules of several tunnels holds a DNS for each (app/router/
// rule_sets.go), and a flow keeps the one it began with: every name looked up for it, when it
// is routed and later, when its outbound dials, is asked there.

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
