package dns

import (
	"context"
	"slices"
	"strconv"
	"strings"

	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"golang.org/x/net/idna"
)

// StaticHosts represents static domain-ip mapping in DNS server.
type StaticHosts struct {
	responses [][]net.Address
	matcher   geodata.DomainMatcher
	// Elarni: which of the rules are exact names, and the "*.suffix" names apart from the rules,
	// by ".suffix". For a name below a wildcard an exact name wins over it, a longer wildcard over
	// a shorter one, and a wildcard over the other rules; the winner's answer is the whole answer.
	// For any other name all matching rules answer together, as they always did.
	exact     []bool
	wildcards map[string][]net.Address
}

// wildcardSuffix returns ".suffix" for a rule "*.suffix" (Elarni): an exact name with a leading
// "*." stands for every name below suffix, not for suffix itself.
func wildcardSuffix(rule *geodata.DomainRule) (string, bool) {
	custom := rule.GetCustom()
	if custom == nil || custom.Type != geodata.Domain_Full {
		return "", false
	}
	value := strings.ToLower(strings.TrimSuffix(custom.Value, "."))
	suffix, ok := strings.CutPrefix(value, "*")
	if !ok || len(suffix) < 2 || suffix[0] != '.' || strings.Contains(suffix, "*") {
		return "", false
	}
	return suffix, true
}

// NewStaticHosts creates a new StaticHosts instance.
func NewStaticHosts(hosts []*Config_HostMapping) (*StaticHosts, error) {
	reps := make([][]net.Address, 0, len(hosts))
	rules := make([]*geodata.DomainRule, 0, len(hosts))
	exact := make([]bool, 0, len(hosts))
	var wildcards map[string][]net.Address

	for _, mapping := range hosts {
		rep := make([]net.Address, 0, len(mapping.Ip))
		switch {
		case len(mapping.ProxiedDomain) > 0:
			if mapping.ProxiedDomain[0] == '#' {
				rcode, err := strconv.Atoi(mapping.ProxiedDomain[1:])
				if err != nil {
					return nil, err
				}
				rep = append(rep, dns.RCodeError(rcode))
			} else {
				rep = append(rep, net.DomainAddress(mapping.ProxiedDomain))
			}
		case len(mapping.Ip) > 0:
			for _, ip := range mapping.Ip {
				addr := net.IPAddress(ip)
				if addr == nil {
					errors.LogError(context.Background(), "invalid IP address in static hosts: ", ip, ", ignore this ip for rule: ", mapping.Domain)
					continue
				}
				rep = append(rep, addr)
			}
		}
		if suffix, ok := wildcardSuffix(mapping.Domain); ok {
			if wildcards == nil {
				wildcards = make(map[string][]net.Address)
			}
			if _, duplicate := wildcards[suffix]; duplicate {
				return nil, errors.New("duplicate DNS wildcard ", suffix)
			}
			wildcards[suffix] = rep
			continue
		}
		reps = append(reps, rep)
		rules = append(rules, mapping.Domain)
		custom := mapping.Domain.GetCustom()
		exact = append(exact, custom != nil && custom.Type == geodata.Domain_Full)
	}

	if len(rules) == 0 {
		return &StaticHosts{wildcards: wildcards}, nil
	}

	matcher, err := geodata.DomainReg.BuildDomainMatcher(rules)
	if err != nil {
		return nil, err
	}
	return &StaticHosts{
		responses: reps,
		matcher:   matcher,
		exact:     exact,
		wildcards: wildcards,
	}, nil
}

// wildcardFor returns the answer of the longest "*." suffix domain is below, nil without one.
func (h *StaticHosts) wildcardFor(domain string) []net.Address {
	if len(h.wildcards) == 0 {
		return nil
	}
	for i := 1; i < len(domain); i++ {
		if domain[i] != '.' {
			continue
		}
		if rep, ok := h.wildcards[domain[i:]]; ok {
			return rep
		}
	}
	return nil
}

func filterIP(ips []net.Address, option dns.IPOption) []net.Address {
	filtered := make([]net.Address, 0, len(ips))
	for _, ip := range ips {
		if (ip.Family().IsIPv4() && option.IPv4Enable) || (ip.Family().IsIPv6() && option.IPv6Enable) {
			filtered = append(filtered, ip)
		}
	}
	return filtered
}

func (h *StaticHosts) lookupInternal(domain string) ([]net.Address, error) {
	var matches []uint32
	if h.matcher != nil {
		matches = h.matcher.Match(domain)
	}
	// Elarni: where a wildcard is below which domain is, the exact name answers alone, else the
	// longest wildcard does; the other rules have no say.
	if wildcard := h.wildcardFor(domain); wildcard != nil {
		exact := slices.DeleteFunc(slices.Clone(matches), func(idx uint32) bool { return !h.exact[idx] })
		if len(exact) > 0 {
			matches = exact
		} else {
			for _, rep := range wildcard {
				if err, ok := rep.(dns.RCodeError); ok {
					if uint16(err) == 0 {
						return nil, dns.ErrEmptyResponse
					}
					return nil, err
				}
			}
			return append(make([]net.Address, 0, len(wildcard)), wildcard...), nil
		}
	}
	ips := make([]net.Address, 0)
	found := false
	for _, idx := range matches {
		for _, rep := range h.responses[idx] {
			if err, ok := rep.(dns.RCodeError); ok {
				if uint16(err) == 0 {
					return nil, dns.ErrEmptyResponse
				}
				return nil, err
			}
		}
		ips = append(ips, h.responses[idx]...)
		found = true
	}
	if !found {
		return nil, nil
	}
	return ips, nil
}

func (h *StaticHosts) lookup(domain string, option dns.IPOption, maxDepth int) ([]net.Address, error) {
	domain = strings.ToLower(domain)
	if len(h.wildcards) > 0 {
		domain = strings.TrimSuffix(domain, ".")
		ascii, err := idna.Lookup.ToASCII(domain)
		if err != nil && strings.Contains(domain, "_") {
			ascii, err = idna.Punycode.ToASCII(domain)
		}
		if err == nil {
			domain = ascii
		}
	}
	switch addrs, err := h.lookupInternal(domain); {
	case err != nil:
		return nil, err
	case addrs == nil: // Not recorded in static hosts, return nil
		return nil, nil
	case len(addrs) == 0: // Domain recorded, but no valid IP returned
		return addrs, nil
	case len(addrs) == 1 && addrs[0].Family().IsDomain(): // Try to unwrap domain
		errors.LogDebug(context.Background(), "found replaced domain: ", domain, " -> ", addrs[0].Domain(), ". Try to unwrap it")
		if maxDepth > 0 {
			unwrapped, err := h.lookup(addrs[0].Domain(), option, maxDepth-1)
			if err != nil {
				return nil, err
			}
			if unwrapped != nil {
				return unwrapped, nil
			}
		}
		return addrs, nil
	default: // IP record found, return a non-nil IP array
		return filterIP(addrs, option), nil
	}
}

// Lookup returns IP addresses or proxied domain for the given domain, if exists in this StaticHosts.
func (h *StaticHosts) Lookup(domain string, option dns.IPOption) ([]net.Address, error) {
	if h.matcher == nil && len(h.wildcards) == 0 {
		return nil, nil
	}
	return h.lookup(domain, option, 5)
}
