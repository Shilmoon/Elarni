package router

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
)

// Elarni: failover in the core names the server in use by a balancer's override, and a change of
// the per-app rules replaces every balancer while it may do so. An override set while a reload
// runs is the one the rules route by afterwards: it does not go to a balancer on its way out.
func TestReloadRulesKeepsAnOverrideSetWhileItRuns(t *testing.T) {
	created, err := outbound.New(context.Background(), nil)
	common.Must(err)
	config := &Config{
		BalancingRule: []*BalancingRule{{Tag: "servers", OutboundSelector: []string{"a"}}},
		Rule: []*RoutingRule{{RuleTag: "all", Networks: []net.Network{net.Network_TCP},
			TargetTag: &RoutingRule_BalancingTag{BalancingTag: "servers"}}},
	}
	router := new(Router)
	common.Must(router.Init(context.Background(), config, nil, created, nil))
	common.Must(router.SetOverrideTarget("servers", "first"))
	// The reload stops where it has copied "first" into the balancer that takes the place.
	copied, resume := make(chan struct{}), make(chan struct{})
	reloadRulesCopied = func() {
		close(copied)
		<-resume
	}
	defer func() { reloadRulesCopied = nil }()
	reloaded, set := make(chan error, 1), make(chan error, 1)
	go func() { reloaded <- router.ReloadRules(config, false) }()
	<-copied
	entered := make(chan struct{})
	go func() {
		close(entered)
		set <- router.SetOverrideTarget("servers", "second")
	}()
	// The setter runs by now, beside the stopped reload, and waits for it to end. One that does not
	// wait goes to the balancer the reload replaces, at once or within this grace.
	<-entered
	select {
	case err := <-set:
		set <- err
	case <-time.After(50 * time.Millisecond):
	}
	close(resume)
	common.Must(<-reloaded)
	common.Must(<-set)
	if got, err := router.GetOverrideTarget("servers"); err != nil || got != "second" {
		t.Fatalf("the rules route by %q, the override set while the reload ran was \"second\" (%v)", got, err)
	}
}
