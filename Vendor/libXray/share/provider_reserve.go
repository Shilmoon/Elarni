package share

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Elarni: a provider's reserve policy (docs/PROVIDERS.md). A feed names, by the servers' own names, the
// ordinary servers its automatic entry uses (primary, the first one being that entry) and the metered
// reserve ones it may fall back to when none of them works. The feed's Elarni-Reserve header carries
// it, or one "#elarni-reserve:" line of the feed: unpadded base64url of {"v":1,"primary":[…],"reserve":[…]}.

// maxReserveEncoded bounds the policy as the feed carries it.
const maxReserveEncoded = 4096

// ProviderReserve is a provider's reserve policy resolved against the feed's servers: positions in
// ClientImport.Profiles, in the policy's order.
type ProviderReserve struct {
	Primary []int `json:"primary"`
	Reserve []int `json:"reserve"`
}

type reservePolicy struct {
	V       *int     `json:"v"`
	Primary []string `json:"primary"`
	Reserve []string `json:"reserve"`
}

// readReservePolicy decodes and checks a policy; nil when it is not one: an unknown version, an
// unknown or repeated field, a value too long, or names that are not 1-3 primaries and 1-2
// reserves, each named once.
func readReservePolicy(value string) *reservePolicy {
	if value == "" || len(value) > maxReserveEncoded {
		return nil
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || !utf8.Valid(data) || !validReserveKeys(data) {
		return nil
	}
	var policy reservePolicy
	if json.Unmarshal(data, &policy) != nil || policy.V == nil || *policy.V != 1 ||
		len(policy.Primary) < 1 || len(policy.Primary) > 3 || len(policy.Reserve) < 1 || len(policy.Reserve) > 2 {
		return nil
	}
	seen := map[string]bool{}
	for _, name := range append(append([]string{}, policy.Primary...), policy.Reserve...) {
		if name == "" || len(name) > 128 || seen[name] || strings.IndexFunc(name, unicode.IsControl) >= 0 {
			return nil
		}
		seen[name] = true
	}
	return &policy
}

// Check exact keys before decoding into a struct. The JSON decoder otherwise accepts
// case variants and lets a later field replace the previously decoded server list.
func validReserveKeys(data []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return false
	}
	keys := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		key, isKey := token.(string)
		if err != nil || !isKey || keys[key] {
			return false
		}
		switch key {
		case "v", "primary", "reserve":
			keys[key] = true
		default:
			return false
		}
		var skip json.RawMessage
		if decoder.Decode(&skip) != nil {
			return false
		}
	}
	return true
}

// resolveReserve finds the policy's servers among profiles by the name the provider gave each:
// exactly one profile of that name, named by the provider rather than by the app, an Xray profile,
// and no reserve that dials a primary's address. Any miss refuses the whole policy.
func resolveReserve(value string, profiles []ClientProfile) *ProviderReserve {
	policy := readReservePolicy(value)
	if policy == nil {
		return nil
	}
	find := func(name string) int {
		found := -1
		for index, profile := range profiles {
			if profile.Name != name {
				continue
			}
			if found >= 0 || profile.generated || profile.Format != "xrayProfile" {
				return -1
			}
			found = index
		}
		return found
	}
	resolved := &ProviderReserve{}
	primaries := map[string]bool{}
	for _, name := range policy.Primary {
		index := find(name)
		if index < 0 {
			return nil
		}
		resolved.Primary = append(resolved.Primary, index)
		for _, endpoint := range profileEndpoints(profiles[index].Config) {
			primaries[endpoint] = true
		}
	}
	for _, name := range policy.Reserve {
		index := find(name)
		if index < 0 {
			return nil
		}
		for _, endpoint := range profileEndpoints(profiles[index].Config) {
			if primaries[endpoint] {
				return nil
			}
		}
		resolved.Reserve = append(resolved.Reserve, index)
	}
	return resolved
}

// profileEndpoints are the server addresses a profile's outbounds dial, as "host:port", lowercased.
func profileEndpoints(config json.RawMessage) []string {
	type server struct {
		Address string          `json:"address"`
		Port    json.RawMessage `json:"port"`
	}
	var profile struct {
		Outbounds []struct {
			Settings struct {
				server
				Vnext   []server `json:"vnext"`
				Servers []server `json:"servers"`
				Peers   []struct {
					Endpoint string `json:"endpoint"`
				} `json:"peers"`
			} `json:"settings"`
		} `json:"outbounds"`
	}
	if json.Unmarshal(config, &profile) != nil {
		return nil
	}
	var endpoints []string
	add := func(host, port string) {
		if host = strings.ToLower(strings.Trim(host, "[]")); host != "" {
			endpoints = append(endpoints, net.JoinHostPort(host, port))
		}
	}
	addServer := func(s server) {
		port := strings.Trim(string(s.Port), `"`)
		if _, err := strconv.Atoi(port); err == nil {
			add(s.Address, port)
		}
	}
	for _, outbound := range profile.Outbounds {
		addServer(outbound.Settings.server)
		for _, s := range append(outbound.Settings.Vnext, outbound.Settings.Servers...) {
			addServer(s)
		}
		for _, peer := range outbound.Settings.Peers {
			if host, port, err := net.SplitHostPort(peer.Endpoint); err == nil {
				add(host, port)
			}
		}
	}
	return endpoints
}

// explicitServerName reports a profile whose own name survives cleanServerName.
func explicitServerName(profile ClientProfile) bool {
	name := oneLine(strings.TrimSpace(cleanDisplayText(profile.Name)))
	return name != "" && utf8.RuneCountInString(name) <= 256
}
