package share

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/netip"
	"slices"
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

const base64URLAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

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
	// The decoder skips CR and LF: only the alphabet itself is the canonical form.
	if value == "" || len(value) > maxReserveEncoded || strings.TrimLeft(value, base64URLAlphabet) != "" {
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
// exactly one profile of that name, named by the provider rather than by the app, an Xray profile
// whose servers' addresses are known, and no reserve that dials a primary's address. Any miss
// refuses the whole policy.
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
		endpoints, ok := profileEndpoints(profiles[index].Config)
		if !ok {
			return nil
		}
		resolved.Primary = append(resolved.Primary, index)
		for _, endpoint := range endpoints {
			primaries[endpoint] = true
		}
	}
	for _, name := range policy.Reserve {
		index := find(name)
		if index < 0 {
			return nil
		}
		endpoints, ok := profileEndpoints(profiles[index].Config)
		if !ok {
			return nil
		}
		for _, endpoint := range endpoints {
			if primaries[endpoint] {
				return nil
			}
		}
		resolved.Reserve = append(resolved.Reserve, index)
	}
	return resolved
}

// profileEndpoints are the addresses a profile's servers dial, as canonical "host:port": what
// elarni-domain's profile_endpoints reads, a name lowercased without its final dot, an IP
// address in its shortest form. ok is false for a profile whose servers cannot all be read.
func profileEndpoints(config json.RawMessage) (endpoints []string, ok bool) {
	var profile struct {
		Outbounds []struct {
			Protocol       string         `json:"protocol"`
			Settings       map[string]any `json:"settings"`
			StreamSettings map[string]any `json:"streamSettings"`
		} `json:"outbounds"`
	}
	decoder := json.NewDecoder(bytes.NewReader(config))
	decoder.UseNumber()
	if decoder.Decode(&profile) != nil {
		return nil, false
	}
	add := func(host, port string) bool {
		number, err := strconv.ParseUint(port, 10, 16)
		host = strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
		if err != nil || number == 0 || host == "" {
			return false
		}
		if address, err := netip.ParseAddr(host); err == nil {
			host = address.Unmap().WithZone("").String()
		}
		endpoints = append(endpoints, net.JoinHostPort(host, strconv.FormatUint(number, 10)))
		return true
	}
	addServer := func(server any) bool {
		fields, _ := server.(map[string]any)
		host, _ := fields["address"].(string)
		// Xray reads a port given as a number or as its digits.
		port, isText := fields["port"].(string)
		if number, isNumber := fields["port"].(json.Number); isNumber {
			port = number.String()
		} else if !isText {
			return false
		}
		return add(host, port)
	}
	for _, outbound := range profile.Outbounds {
		settings := outbound.Settings
		redirect, _ := settings["redirect"].(string)
		switch {
		case outbound.Protocol == "freedom" && redirect != "" && !strings.HasPrefix(redirect, ":"):
			host, port, err := net.SplitHostPort(redirect)
			if err != nil || !add(host, port) {
				return nil, false
			}
		case outbound.Protocol == "wireguard" || outbound.Protocol == "amneziawg":
			peers, _ := settings["peers"].([]any)
			if len(peers) == 0 {
				return nil, false
			}
			for _, peer := range peers {
				fields, _ := peer.(map[string]any)
				endpoint, _ := fields["endpoint"].(string)
				host, port, err := net.SplitHostPort(endpoint)
				if err != nil || !add(host, port) {
					return nil, false
				}
			}
		case slices.Contains([]string{"vless", "vmess", "trojan", "shadowsocks", "socks", "http", "hysteria", "tuic", "shadowquic"}, outbound.Protocol):
			// Xray reads different server fields by protocol. Never let a second
			// representation hide the endpoint that the outbound really dials.
			vnext, _ := settings["vnext"].([]any)
			servers, _ := settings["servers"].([]any)
			if _, flat := settings["address"].(string); flat {
				if len(vnext) != 0 || len(servers) != 0 || !addServer(settings) {
					return nil, false
				}
				break
			}
			if len(vnext) != 0 {
				if len(servers) != 0 {
					return nil, false
				}
				servers = vnext
			}
			if len(servers) == 0 {
				return nil, false
			}
			for _, server := range servers {
				if !addServer(server) {
					return nil, false
				}
			}
		default:
			continue
		}
		// An XHTTP download half dials an address of its own.
		stream := outbound.StreamSettings
		network, _ := stream["method"].(string)
		if network == "" {
			network, _ = stream["network"].(string)
		}
		if network = strings.ToLower(network); network != "xhttp" && network != "splithttp" {
			continue
		}
		for _, key := range []string{"xhttpSettings", "splithttpSettings"} {
			transport, _ := stream[key].(map[string]any)
			extra, _ := transport["extra"].(map[string]any)
			for _, download := range []any{transport["downloadSettings"], extra["downloadSettings"]} {
				if download != nil && !addServer(download) {
					return nil, false
				}
			}
		}
	}
	return endpoints, len(endpoints) > 0
}

// explicitServerName reports a profile whose own name survives cleanServerName.
func explicitServerName(profile ClientProfile) bool {
	name := oneLine(strings.TrimSpace(cleanDisplayText(profile.Name)))
	return name != "" && utf8.RuneCountInString(name) <= 256
}
