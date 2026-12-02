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
