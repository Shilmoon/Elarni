package xray

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	appdns "github.com/xtls/xray-core/app/dns"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/core"
	featuredns "github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/infra/conf"
	jsonreader "github.com/xtls/xray-core/infra/conf/json"
	proxydns "github.com/xtls/xray-core/proxy/dns"
)

// Elarni: the selector (failover.go) moves the tunnel to a backup server inside the running core.
// A backup whose tunnel would run under other routing rules and another DNS than the selected
// server's could only take over by a restart. The configuration now carries, beside the tunnel's
// own "routing" and "dns", a rule set for each such backup under "elarniRuleSets": the sections
// its tunnel would have started with. The core installs them before it starts (the router's
// rule sets, a DNS for each, each DNS outbound's settings), and a move to the backup names its
// rule set: the server, the rules and the DNS change in one step (router.Select).
//
// A rule set names the servers it is the rule set of. Only the configuration says which rule set
// a server's is: the selector is given the servers, and one that was handed a server without its
// rule set would run it under the tunnel's own rules.
//
// A backup is optional: a rule set that cannot be installed is left out, with what was made for
// it taken back, and the tunnel starts without it.

// ruleSetsKey is the key of the rule sets in a configuration.
const ruleSetsKey = "elarniRuleSets"

// ruleSetsSection is what a configuration holds under ruleSetsKey.
type ruleSetsSection struct {
	Sets []json.RawMessage `json:"sets"`
	// Start is the server the tunnel starts on, when it is not the one the tunnel's own rules
	// lead to: the one a core before this one had moved to.
	Start *ruleSetStart `json:"start"`
}

type ruleSetStart struct {
	Balancer string `json:"balancer"`
	Member   string `json:"member"`
	// Its rule set, "" for the tunnel's own rules.
	Set string `json:"set"`
}

// ruleSetConfig is one rule set: the sections of the configuration its tunnel would have started
// with that differ from the tunnel's own.
type ruleSetConfig struct {
	Name string `json:"name"`
	// Members are the outbounds of the servers whose rule set this is.
	Members []string           `json:"members"`
	Routing *conf.RouterConfig `json:"routing"`
	DNS     *conf.DNSConfig    `json:"dns"`
	// The settings of the DNS outbounds, by their tags; one that is not named keeps the tunnel's own.
	DNSOutbounds map[string]*conf.DNSOutboundConfig `json:"dnsOutbounds"`
}

// RuleSetOmitted is a rule set the core was given and did not install.
type RuleSetOmitted struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// RuleSetsStatus is what the running core holds beside the tunnel's own rules, and the server in
// use. It is there for every running core, with or without rule sets or a selector.
type RuleSetsStatus struct {
	// Core names this core: what was read from another one says nothing about it.
	Core      string           `json:"core"`
	Installed []string         `json:"installed"`
	Omitted   []RuleSetOmitted `json:"omitted,omitempty"`
	// StartRefused is why the tunnel did not start on the server its configuration named.
	StartRefused string `json:"startRefused,omitempty"`
	// Seq is the number of the last move, 0 before the first: the tunnel is then on the server its
	// own rules lead to. Set, Balancer and Member are what that move named.
	Seq      uint64 `json:"seq"`
	Set      string `json:"set"`
	Balancer string `json:"balancer"`
	Member   string `json:"member"`
}

// ruleSets is what a core was started with.
type ruleSets struct {
	core string
	// The rule sets the core holds, and the place of each among those it was given.
	installed []string
	places    []int
	omitted   []RuleSetOmitted
	// The rule set of each server that has one, and the servers of the rule sets left out.
	members      map[string]string
	unheld       map[string]bool
	startRefused string
	// The number of the move that put the tunnel on the server it started on, 0 without one.
	startSeq uint64
}

// coreRuleSets is the running core's, under coreServerMu.
var coreRuleSets *ruleSets

// readRuleSets reads the rule sets of a configuration the core has loaded; nil without any.
func readRuleSets(configJSON string) (*ruleSetsSection, error) {
	var config struct {
		Section *ruleSetsSection `json:"elarniRuleSets"`
	}
	// As the core reads it, comments and all.
	if err := json.NewDecoder(&jsonreader.Reader{Reader: strings.NewReader(configJSON)}).Decode(&config); err != nil {
		return nil, fmt.Errorf("the rule sets cannot be read: %w", err)
	}
	return config.Section, nil
}

// installRuleSets gives a core that has not started yet the rule sets of its configuration and
// the server it starts on.
func installRuleSets(server *core.Instance, configJSON string, section *ruleSetsSection) *ruleSets {
	identity := make([]byte, 8)
	_, _ = rand.Read(identity)
	sets := &ruleSets{core: hex.EncodeToString(identity), installed: []string{}, members: map[string]string{}, unheld: map[string]bool{}}
	if section == nil {
		return sets
	}
	routes, _ := server.GetFeature(routing.RouterType()).(*router.Router)
	names, _ := server.GetFeature(featuredns.ClientType()).(*appdns.DNS)
	manager, _ := server.GetFeature(outbound.ManagerType()).(outbound.Manager)
	for place, raw := range section.Sets {
		var named struct {
			Name    string   `json:"name"`
			Members []string `json:"members"`
		}
		_ = json.Unmarshal(raw, &named)
		err := errors.New("this core holds no rule sets: it has no routing rules, DNS or outbounds of its own")
		if routes != nil && names != nil && manager != nil {
			err = sets.install(routes, names, manager, configJSON, raw)
		}
		if err != nil {
			sets.omitted = append(sets.omitted, RuleSetOmitted{Name: named.Name, Reason: err.Error()})
			log.Record(&log.GeneralMessage{Severity: log.Severity_Warning, Content: fmt.Sprintf(
				"Rule set [%s] is left out: %v", named.Name, err)})
			for _, member := range named.Members {
				sets.unheld[member] = true
			}
			continue
		}
		sets.installed, sets.places = append(sets.installed, named.Name), append(sets.places, place)
		for _, member := range named.Members {
			sets.members[member] = named.Name
		}
	}
	if start := section.Start; start != nil {
		err := errors.New("this core has no routing rules or outbounds of its own")
		if routes != nil && manager != nil {
			sets.startSeq, err = sets.start(routes, manager, start)
		}
		if err != nil {
			sets.startRefused = err.Error()
			log.Record(&log.GeneralMessage{Severity: log.Severity_Warning, Content: fmt.Sprintf(
				"The tunnel does not start on server [%s]: %v", start.Member, err)})
		}
	}
	return sets
}

// install installs one rule set of the configuration; when it cannot, nothing of it is left.
func (s *ruleSets) install(routes *router.Router, names *appdns.DNS, manager outbound.Manager, configJSON string, raw json.RawMessage) error {
	var set ruleSetConfig
	if err := json.Unmarshal(raw, &set); err != nil {
		return err
	}
	switch {
	case set.Name == "":
		return errors.New("a rule set has a name")
	case set.Routing == nil:
		return errors.New("a rule set has routing rules")
	case !keepsPerAppGate(configJSON, raw):
		return errors.New("its per-app rules take other programs into the tunnel than the tunnel's own")
	}
	for _, member := range set.Members {
		if manager.GetHandler(member) == nil {
			return fmt.Errorf("it is the rule set of the server [%s], and there is no such outbound", member)
		}
		if other, taken := s.members[member]; taken {
			return fmt.Errorf("it is the rule set of the server [%s], which has the rule set [%s]", member, other)
		}
	}
	rules, err := set.Routing.Build()
	if err != nil {
		return err
	}
	// Without a DNS section a tunnel asks the system's resolver, and so does an empty DNS.
	resolver := &appdns.Config{}
	if set.DNS != nil {
		if resolver, err = set.DNS.Build(); err != nil {
			return err
		}
	}
	type settings struct {
		handler *proxydns.Handler
		config  *proxydns.Config
	}
	var outbounds []settings
	for tag, its := range set.DNSOutbounds {
		handler, _ := manager.GetHandler(tag).(*proxyman.Handler)
		if handler == nil || its == nil {
			return fmt.Errorf("it has settings for the DNS outbound [%s], and there is none", tag)
		}
		dns, isDNS := handler.GetOutbound().(*proxydns.Handler)
		if !isDNS {
			return fmt.Errorf("it has settings for the DNS outbound [%s], and that is another outbound", tag)
		}
		message, err := its.Build()
		if err != nil {
			return err
		}
		outbounds = append(outbounds, settings{handler: dns, config: message.(*proxydns.Config)})
	}
	// A name another rule set has is refused here, before anything is made that would be taken back.
	view, err := names.NewView(set.Name, resolver)
	if err != nil {
		return err
	}
	added := 0
	for ; added < len(outbounds) && err == nil; added++ {
		err = outbounds[added].handler.AddRuleSet(set.Name, outbounds[added].config)
	}
	// The rules last: once the router holds them a move may name them.
	if err == nil {
		if err = routes.InstallRuleSet(set.Name, rules, view); err == nil {
			return nil
		}
	}
	for _, its := range outbounds[:added] {
		its.handler.RemoveRuleSet(set.Name)
	}
	names.DropView(set.Name)
	return err
}

// setOf is the rule set of a server, "" for the tunnel's own rules; held is false for a server
// whose rule set the core left out: under the tunnel's own rules it is not the server its tunnel is.
func (s *ruleSets) setOf(member string) (set string, held bool) {
	if s == nil {
		return "", true
	}
	if set, has := s.members[member]; has {
		return set, true
	}
	return "", !s.unheld[member]
}

// hasInstalled reports whether the named rule set was installed in this core.
func (s *ruleSets) hasInstalled(name string) bool {
	return s != nil && slices.Contains(s.installed, name)
}

// placeOf returns the configuration index of the installed rule set named name.
func (s *ruleSets) placeOf(name string) (int, bool) {
	if s == nil {
		return -1, false
	}
	idx := slices.Index(s.installed, name)
	if idx < 0 || idx >= len(s.places) {
		return -1, false
	}
	return s.places[idx], true
}

// omittedReason returns the omission reason for name if installRuleSets left it out.
func (s *ruleSets) omittedReason(name string) string {
	if s == nil {
		return ""
	}
	for _, entry := range s.omitted {
		if entry.Name == name {
			return entry.Reason
		}
	}
	return ""
}

// start puts the tunnel on the server its configuration names and returns the number of that move.
func (s *ruleSets) start(routes *router.Router, manager outbound.Manager, start *ruleSetStart) (uint64, error) {
	if manager.GetHandler(start.Member) == nil {
		return 0, errors.New("there is no such outbound")
	}
	if start.Set != "" && !slices.Contains(s.installed, start.Set) {
		return 0, fmt.Errorf("its rule set [%s] is not installed", start.Set)
	}
	return routes.Select(start.Balancer, start.Member, start.Set)
}

// ReadRuleSets is what the running core holds and the server in use; running is false without a core.
func ReadRuleSets() (status RuleSetsStatus, running bool) {
	coreServerMu.Lock()
	defer coreServerMu.Unlock()
	if coreServer == nil || coreRuleSets == nil {
		return RuleSetsStatus{}, false
	}
	status = RuleSetsStatus{Core: coreRuleSets.core, Installed: slices.Clone(coreRuleSets.installed),
		Omitted: slices.Clone(coreRuleSets.omitted), StartRefused: coreRuleSets.startRefused}
	if routes, ok := coreServer.GetFeature(routing.RouterType()).(*router.Router); ok {
		status.Seq, status.Set, status.Balancer, status.Member = routes.Selected()
	}
	return status, true
}
