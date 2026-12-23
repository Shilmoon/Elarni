package router

import (
	"context"
	sync "sync"

	"github.com/xtls/xray-core/app/observatory"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/extension"
	"github.com/xtls/xray-core/features/outbound"
)

type BalancingStrategy interface {
	PickOutbound([]string) string
}

type BalancingPrincipleTarget interface {
	GetPrincipleTarget([]string) []string
}

type RoundRobinStrategy struct {
	FallbackTag string

	ctx         context.Context
	observatory extension.Observatory
	mu          sync.Mutex
	index       int
}

func (s *RoundRobinStrategy) InjectContext(ctx context.Context) {
	s.ctx = ctx
	if len(s.FallbackTag) > 0 {
		common.Must(core.RequireFeatures(s.ctx, func(observatory extension.Observatory) error {
			s.observatory = observatory
			return nil
		}))
	}
}

func (s *RoundRobinStrategy) GetPrincipleTarget(strings []string) []string {
	return strings
}

func (s *RoundRobinStrategy) PickOutbound(tags []string) string {
	if s.observatory != nil {
		observeReport, err := s.observatory.GetObservation(s.ctx)
		if err == nil {
			aliveTags := make([]string, 0)
			if result, ok := observeReport.(*observatory.ObservationResult); ok {
				status := result.Status
				statusMap := make(map[string]*observatory.OutboundStatus)
				for _, outboundStatus := range status {
					statusMap[outboundStatus.OutboundTag] = outboundStatus
				}
				for _, candidate := range tags {
					if outboundStatus, found := statusMap[candidate]; found {
						if outboundStatus.Alive {
							aliveTags = append(aliveTags, candidate)
						}
					} else {
						// unfound candidate is considered alive
						aliveTags = append(aliveTags, candidate)
					}
				}
				tags = aliveTags
			}
		}
	}

	n := len(tags)
	if n == 0 {
		// goes to fallbackTag
		return ""
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	tag := tags[s.index%n]
	s.index = (s.index + 1) % n
	return tag
}

type Balancer struct {
	// Elarni: its name in the rules, for the server a decision was pinned to (rule_sets.go).
	tag         string
	selectors   []string
	strategy    BalancingStrategy
	ohm         outbound.Manager
	fallbackTag string

	override override
}

// PickOutbound picks the tag of a outbound
func (b *Balancer) PickOutbound() (string, error) {
	return b.pickWithOverride(b.override.Get())
}

// pickWithOverride picks an outbound using overrideTag instead of reading b.override mutably
// (Elarni: pinned snapshots capture non-policy balancer overrides at publication time so later
// Select or SetOverrideTarget calls cannot mutate an already-pinned flow).
func (b *Balancer) pickWithOverride(overrideTag string) (string, error) {
	candidates, err := b.SelectOutbounds()
	if err != nil {
		if b.fallbackTag != "" {
			errors.LogInfo(context.Background(), "fallback to [", b.fallbackTag, "], due to error: ", err)
			return b.fallbackTag, nil
		}
		return "", err
	}
	tag := overrideTag
	if tag == "" {
		tag = b.strategy.PickOutbound(candidates)
	}
	if tag == "" {
		if b.fallbackTag != "" {
			errors.LogInfo(context.Background(), "fallback to [", b.fallbackTag, "], due to empty tag returned")
			return b.fallbackTag, nil
		}
		// will use default handler
		return "", errors.New("balancing strategy returns empty tag")
	}
	return tag, nil
}

func (b *Balancer) InjectContext(ctx context.Context) {
	if contextReceiver, ok := b.strategy.(extension.ContextReceiver); ok {
		contextReceiver.InjectContext(ctx)
	}
}

// SelectOutbounds select outbounds with selectors of the Balancer
func (b *Balancer) SelectOutbounds() ([]string, error) {
	hs, ok := b.ohm.(outbound.HandlerSelector)
	if !ok {
		return nil, errors.New("outbound.Manager is not a HandlerSelector")
	}
	tags := hs.Select(b.selectors)
	return tags, nil
}

// GetPrincipleTarget implements routing.BalancerPrincipleTarget
func (r *Router) GetPrincipleTarget(tag string) ([]string, error) {
	if b, ok := (*r.balancers.Load())[tag]; ok {
		if s, ok := b.strategy.(BalancingPrincipleTarget); ok {
			candidates, err := b.SelectOutbounds()
			if err != nil {
				return nil, errors.New("unable to select outbounds").Base(err)
			}
			return s.GetPrincipleTarget(candidates), nil
		}
		return nil, errors.New("unsupported GetPrincipleTarget")
	}
	return nil, errors.New("cannot find tag")
}

// SetOverrideTarget implements routing.BalancerOverrider
func (r *Router) SetOverrideTarget(tag, target string) error {
	// Elarni: a reload of the rules copies each balancer's override into the balancer that takes
	// its place. A change made meanwhile would go to the one on its way out, and be lost.
	r.mu.Lock()
	// Elarni: managed policy balancers are updated through policy selection APIs only, so legacy
	// balancer overrides cannot mutate policy state or advance global recoverySequence.
	st := r.loadState()
	chosen := st.current
	if chosen != nil && chosen.isManagedPolicy(tag) {
		r.mu.Unlock()
		return errors.New("balancer ", tag, " is managed by policy selection")
	}
	// Elarni: of the rule set in use, and the decisions that begin from now read the target with
	// their rules and their DNS, in one step (rule_sets.go).
	activeSet := r.inUse()
	if b, ok := r.balancersOf(activeSet)[tag]; ok {
		b.override.Put(target)
		var eff publishEffect
		if chosen == nil || chosen.balancer == "" || chosen.balancer == tag {
			eff = r.publish(activeSet, tag, target)
		} else {
			r.refreshOverridesLocked()
		}
		r.mu.Unlock()
		if eff.pathMover != nil {
			eff.pathMover.PathMoved()
		}
		return nil
	}
	r.mu.Unlock()
	return errors.New("cannot find tag")
}

// GetOverrideTarget implements routing.BalancerOverrider
func (r *Router) GetOverrideTarget(tag string) (string, error) {
	if chosen := r.loadState().current; chosen != nil {
		if choice, ok := chosen.policies[tag]; ok {
			if r.policyChoiceLive(choice) {
				return choice.member, nil
			}
			return choice.blockTag, nil
		}
		if blockTag, ok := chosen.invalidated[tag]; ok {
			return blockTag, nil
		}
	}
	if b, ok := r.balancersOf(r.inUse())[tag]; ok {
		return b.override.Get(), nil
	}
	return "", errors.New("cannot find tag")
}
