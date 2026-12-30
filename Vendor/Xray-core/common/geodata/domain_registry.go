package geodata

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/utils"
	"github.com/xtls/xray-core/common/uuid"
)

type DomainRegistry struct {
	mu         sync.Mutex
	newFactory func() DomainMatcherFactory
	factory    DomainMatcherFactory
	matchers   *utils.WeakCacheMap[uuid.UUID, DynamicDomainMatcher]
}

func (r *DomainRegistry) BuildDomainMatcher(rules []*DomainRule) (DomainMatcher, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	m, err := r.factory.BuildMatcher(rules)
	if err != nil {
		return nil, err
	}

	d := NewDynamicDomainMatcher(rules, m)
	r.matchers.Store(uuid.New(), d)
	return d, nil
}

func (r *DomainRegistry) Reload() error {
	r.mu.Lock()
	defer r.mu.Unlock()

	var matchers []*DynamicDomainMatcher
	r.matchers.Range(func(_ uuid.UUID, matcher *DynamicDomainMatcher) bool {
		if matcher.geosite {
			matchers = append(matchers, matcher)
		}
		return true
	})
	errors.LogInfo(context.Background(), "reloading GeoSite data for ", len(matchers), " domain matcher(s)")

	factory := r.newFactory()
	type reloadEntry struct {
		dynamic *DynamicDomainMatcher
		matcher DomainMatcher
	}
	reloaded := make([]reloadEntry, len(matchers))
	for i, d := range matchers {
		m, err := d.rebuild(factory)
		if err != nil {
			errors.LogErrorInner(context.Background(), err, "failed to reload GeoSite data for domain matcher ", i)
			return err
		}
		reloaded[i] = reloadEntry{dynamic: d, matcher: m}
	}
	for _, entry := range reloaded {
		entry.dynamic.Reload(entry.matcher)
	}
	r.factory = factory
	errors.LogInfo(context.Background(), "reloaded GeoSite data for ", len(matchers), " domain matcher(s)")
	return nil
}

func newDomainRegistry() *DomainRegistry {
	return &DomainRegistry{
		newFactory: newDomainMatcherFactory,
		factory:    newDomainMatcherFactory(),
		matchers:   utils.NewWeakCacheMap[uuid.UUID, DynamicDomainMatcher](),
	}
}

var DomainReg = newDomainRegistry()

type domainMatcherState struct {
	matcher DomainMatcher
}

type DynamicDomainMatcher struct {
	geosite bool          // a reload of the geofiles concerns it
	rules   []*DomainRule // Elarni: only where the matcher cannot be reloaded without them, as each takes 230 bytes
	state   atomic.Pointer[domainMatcherState]
}

// rebuild returns the matcher with what the geofiles hold now.
func (d *DynamicDomainMatcher) rebuild(factory DomainMatcherFactory) (DomainMatcher, error) {
	if compact, ok := d.state.Load().matcher.(*CompactMphDomainMatcher); ok {
		return compact.reload(factory)
	}
	return factory.BuildMatcher(d.rules)
}

// Match implements DomainMatcher.
func (d *DynamicDomainMatcher) Match(input string) []uint32 {
	return d.state.Load().matcher.Match(input)
}

// MatchAny implements DomainMatcher.
func (d *DynamicDomainMatcher) MatchAny(input string) bool {
	return d.state.Load().matcher.MatchAny(input)
}

func (d *DynamicDomainMatcher) Reload(newMatcher DomainMatcher) {
	d.state.Store(&domainMatcherState{matcher: newMatcher})
}

func NewDynamicDomainMatcher(rules []*DomainRule, matcher DomainMatcher) *DynamicDomainMatcher {
	d := &DynamicDomainMatcher{
		geosite: slices.ContainsFunc(rules, func(rule *DomainRule) bool { return rule.GetGeosite() != nil }),
	}
	if _, compact := matcher.(*CompactMphDomainMatcher); d.geosite && !compact {
		d.rules = rules
	}
	d.Reload(matcher)
	return d
}
