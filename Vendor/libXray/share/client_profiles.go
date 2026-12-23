package share

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	dnsapp "github.com/xtls/xray-core/app/dns"
	xnet "github.com/xtls/xray-core/common/net"
	dnsfeature "github.com/xtls/xray-core/features/dns"
	"net"
	"net/netip"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/xtls/xray-core/infra/conf"
	"gopkg.in/yaml.v3"
)

type ClientProfile struct {
	Format string          `json:"format"`
	Name   string          `json:"name"`
	Config json.RawMessage `json:"config,omitempty"`
	URL    string          `json:"url,omitempty"`
	// notice: every server the profile names is one no provider runs (see noticeOutbounds), so its
	// name is a provider's message rather than a server's. ImportFeedProfiles moves it to Notices.
	notice bool
	// generated: the app named it (cleanServerName); a provider's reserve policy cannot name it.
	generated bool
}

type ClientImport struct {
	Profiles     []ClientProfile   `json:"profiles"`
	Directives   []string          `json:"directives,omitempty"`
	HideURL      bool              `json:"hideURL,omitempty"`
	Migration    map[string]string `json:"-"`
	NewSourceURL string            `json:"newSourceURL,omitempty"`
	FallbackURL  string            `json:"fallbackURL,omitempty"`
	// SystemResolverDNS: a profile's DNS would ask the system resolver, outside the tunnel.
	SystemResolverDNS bool `json:"systemResolverDNS,omitempty"`
	// BuiltinProbeSubstituted reports that one or more Clash automatic groups had a custom probe
	// url stripped and replaced with Elarni's approved built-in checks under explicit caller consent.
	BuiltinProbeSubstituted bool `json:"builtinProbeSubstituted,omitempty"`
	// Skipped lists the first maxSkippedListed members that could not be imported; SkippedCount counts them all.
	Skipped      []SkippedProfile `json:"skipped,omitempty"`
	SkippedCount int              `json:"skippedCount,omitempty"`
	// Notices are a public feed's message lines ("📊 10GB left", "Device limit reached"), taken out of
	// Profiles: the first maxNotices usable texts, each once, in feed order.
	Notices []string `json:"notices,omitempty"`
	// Provider is what the provider said beside its servers, when the caller passed the feed's headers (Elarni).
	Provider *ProviderReply `json:"provider,omitempty"`
}

// SkippedProfile names a feed member that was not imported: its display name when it has a safe one,
// and its kind (a link scheme, "xray", or a Clash proxy type).
type SkippedProfile struct {
	Name string `json:"name,omitempty"`
	Kind string `json:"kind"`
}

// maxSkippedListed bounds the report a provider's feed can make the app show.
const maxSkippedListed = 32

var skippedKindPattern = regexp.MustCompile(`^[a-z][a-z0-9+.-]{0,15}$`)

// skippedMembers collects the members an import passes over, and the first one's error: with
// nothing left to import, that error is the import's, as it was for a single bad member.
type skippedMembers struct {
	list  []SkippedProfile
	count int
	first error
	// How many were left out as unencrypted servers: that reason is the import's only when it is every member's.
	unencrypted int
	// The first error for another reason, which names what else is wrong (a Clash file's says "Clash").
	firstOther error
}

// failure is the import's error when nothing is left to import.
func (s *skippedMembers) failure() error {
	if errors.Is(s.first, ErrUnencryptedServer) && s.unencrypted < s.count {
		if s.firstOther != nil {
			return s.firstOther
		}
		return fmt.Errorf("unsupported client settings")
	}
	return s.first
}

func (s *skippedMembers) add(name, kind, fallback string, err error) {
	if s.first == nil {
		s.first = err
	}
	if errors.Is(err, ErrUnencryptedServer) {
		s.unencrypted++
	} else if s.firstOther == nil {
		s.firstOther = err
	}
	s.count++
	if len(s.list) >= maxSkippedListed {
		return
	}
	name = withoutServerDescription(name)
	// Provider text: shown only when it is short, valid text without control characters.
	if !utf8.ValidString(name) || utf8.RuneCountInString(name) > 128 || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		name = ""
	}
	if !skippedKindPattern.MatchString(kind) {
		kind = fallback
	}
	s.list = append(s.list, SkippedProfile{Name: name, Kind: kind})
}

// addLink names a skipped link by its fragment and scheme, which it may not parse far enough to have.
func (s *skippedMembers) addLink(line string, err error) {
	// Only "scheme://" names a kind: a feed's text line ("status: ...") is no kind of server.
	scheme, _, found := strings.Cut(line, "://")
	if !found {
		scheme = ""
	}
	_, fragment, _ := strings.Cut(line, "#")
	name, unescapeErr := url.PathUnescape(fragment)
	if unescapeErr != nil {
		name = ""
	}
	s.add(name, strings.ToLower(scheme), "link", err)
}

func (s *skippedMembers) report(result *ClientImport) {
	result.Skipped, result.SkippedCount = s.list, s.count
}

// isSystemDNSAddress matches Xray's net.ParseAddress + app/dns.NewServer dispatch
// for "localhost" (NewLocalNameServer) and "+local" schemes (direct dial outside routing).
func isSystemDNSAddress(address string) bool {
	parsed := xnet.ParseAddress(address)
	if parsed == nil || !parsed.Family().IsDomain() {
		return false
	}
	u, err := url.Parse(parsed.Domain())
	if err != nil {
		return false
	}
	return strings.EqualFold(u.String(), "localhost") ||
		strings.HasSuffix(strings.ToLower(u.Scheme), "+local")
}

// systemResolverDNS reports a DNS block Xray answers from the system resolver or a "+local"
// direct-dialer over a socket outside the tunnel: a normalized "localhost" server, a "+local"
// scheme, or no server at all.
func systemResolverDNS(config json.RawMessage) bool {
	var profile struct {
		DNS *struct {
			Servers []json.RawMessage `json:"servers"`
		} `json:"dns"`
	}
	if json.Unmarshal(config, &profile) != nil || profile.DNS == nil {
		return false
	}
	if len(profile.DNS.Servers) == 0 {
		return true
	}
	for _, server := range profile.DNS.Servers {
		var address string
		if json.Unmarshal(server, &address) != nil {
			var object struct {
				Address string `json:"address"`
			}
			_ = json.Unmarshal(server, &object)
			address = object.Address
		}
		if isSystemDNSAddress(address) {
			return true
		}
	}
	return false
}

// Addresses no provider runs a server at: providers put a message ("📊 10GB left", "Device limit
// reached") into the remark of a line that points at one of them.
var (
	noticePrefixes = []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8::/32"),
	}
	// 1.1.1.1 and 1.0.0.1 are also Cloudflare's edge, which a CDN-fronted server can list as its
	// address; such a server names its own host (see streamHosts).
	noticeResolvers = []netip.Addr{
		netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("1.0.0.1"),
		netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("8.8.4.4"),
	}
)

// noticeOutbounds reports a profile whose proxy outbounds name at least one server and only servers
// at a loopback (localhost included), unspecified or documentation address or at port 0 or 1, or
// at a well-known resolver address when the outbound's stream settings name no host for it (no TLS
// or REALITY serverName, no host or authority of the transport): a CDN-fronted server at 1.1.1.1
// names its own domain there.
func noticeOutbounds(outbounds []conf.OutboundDetourConfig) bool {
	found := false
	for index := range outbounds {
		outbound := &outbounds[index]
		servers, ok := outboundServers(outbound)
		if !ok {
			continue
		}
		hosts := map[netip.Addr]bool{} // the zero address for a name
		for _, host := range streamHosts(outbound.StreamSetting) {
			named, _ := netip.ParseAddr(host)
			hosts[named.Unmap()] = true
		}
		for _, server := range servers {
			if server == nil || !noticeServer(server, hosts) {
				return false
			}
			found = true
		}
	}
	return found
}

func noticeServer(server *outboundServer, hosts map[netip.Addr]bool) bool {
	if server.Port == 0 || server.Port == 1 {
		return true
	}
	if server.Address != nil && server.Address.Family().IsDomain() {
		// The one name that is loopback without a lookup.
		return strings.EqualFold(server.Address.Domain(), "localhost")
	}
	if server.Address == nil || !server.Address.Family().IsIP() {
		return false
	}
	address, ok := netip.AddrFromSlice(server.Address.IP())
	if !ok {
		return false
	}
	address = address.Unmap()
	if address.IsLoopback() || address.IsUnspecified() {
		return true
	}
	for _, prefix := range noticePrefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	if !slices.Contains(noticeResolvers, address) {
		return false
	}
	// A host the stream names makes it a server; a name that is the address itself is none.
	return len(hosts) == 0 || len(hosts) == 1 && hosts[address]
}

// streamHosts lists the host names a stream sends its server: the TLS or REALITY serverName and
// the transport's host or authority. Empty ones are left out.
func streamHosts(stream *conf.StreamConfig) []string {
	if stream == nil {
		return nil
	}
	var hosts []string
	if stream.TLSSettings != nil {
		hosts = append(hosts, stream.TLSSettings.ServerName)
	}
	if stream.REALITYSettings != nil {
		hosts = append(hosts, stream.REALITYSettings.ServerName)
	}
	if stream.WSSettings != nil {
		hosts = append(hosts, stream.WSSettings.Host)
		for key, value := range stream.WSSettings.Headers {
			if strings.EqualFold(key, "host") {
				hosts = append(hosts, value)
			}
		}
	}
	if stream.HTTPUPGRADESettings != nil {
		hosts = append(hosts, stream.HTTPUPGRADESettings.Host)
	}
	for _, xhttp := range []*conf.SplitHTTPConfig{stream.XHTTPSettings, stream.SplitHTTPSettings} {
		if xhttp != nil {
			hosts = append(hosts, xhttp.Host)
		}
	}
	if stream.GRPCSettings != nil {
		hosts = append(hosts, stream.GRPCSettings.Authority)
	}
	// rawSettings is the newer name of tcpSettings.
	for _, raw := range []*conf.TCPConfig{stream.TCPSettings, stream.RAWSettings} {
		if raw == nil || len(raw.HeaderConfig) == 0 {
			continue
		}
		var header struct {
			Request struct {
				Headers map[string]conf.StringList `json:"headers"`
			} `json:"request"`
		}
		if json.Unmarshal(raw.HeaderConfig, &header) != nil {
			continue
		}
		for key, values := range header.Request.Headers {
			if strings.EqualFold(key, "host") {
				hosts = append(hosts, values...)
			}
		}
	}
	return slices.DeleteFunc(hosts, func(host string) bool { return strings.TrimSpace(host) == "" })
}

const (
	// PolicyGroupImportDisabled is the default F7 capability level (select-only).
	PolicyGroupImportDisabled = 0
	// PolicyGroupImportV1 enables parsing supported Clash fallback/url-test groups into
	// provider-local elarniGroups DTOs behind explicit trusted caller admission (Plan §3.7).
	PolicyGroupImportV1 = 1
)

var (
	// ErrUnsupportedPolicyGroupImport indicates an unknown or out-of-range F7 capability version.
	ErrUnsupportedPolicyGroupImport = errors.New("unsupported policyGroupImportVersion")
	// ErrClashCustomProbeURLRequiresConsent indicates a Clash url-test/fallback group specified
	// a custom probe url without explicit caller consent to substitute approved built-in checks.
	ErrClashCustomProbeURLRequiresConsent = errors.New("clash_probe_url_consent_required: Clash group custom probe url requires explicit substitution consent")
	// ErrInvalidElarniGroups indicates invalid, unsupported, or capability-gated elarniGroups.
	ErrInvalidElarniGroups = errors.New("invalid or unsupported elarniGroups")
	// ErrPolicyGroupImportDisabled is a refusal over what [PolicyGroupImportDisabled] leaves out: automatic server groups, a
	// Clash file's providers, or an internal field that would admit them. Every app gets it as its own code: it keeps the
	// saved subscription as it is, since an update of the app may take the same input.
	ErrPolicyGroupImportDisabled = errors.New("policy_group_import_disabled")
)

// ClientImportOptions carries trusted host-supplied import capabilities and consent flags (F7).
// These values must never be populated from untrusted YAML, JSON, HTTP headers, or provider directives.
type ClientImportOptions struct {
	PolicyGroupImportVersion      int
	AllowBuiltinProbeSubstitution bool
}

func (o ClientImportOptions) validate() error {
	if o.PolicyGroupImportVersion != PolicyGroupImportDisabled && o.PolicyGroupImportVersion != PolicyGroupImportV1 {
		return fmt.Errorf("%w: %d", ErrUnsupportedPolicyGroupImport, o.PolicyGroupImportVersion)
	}
	return nil
}

// ImportClientProfiles imports every member of a feed it can and reports the rest in Skipped:
// one unsupported line used to cost the user every server of the subscription. A feed with
// nothing left to import fails with its first member's error; one Xray object, one WireGuard
// configuration and a Clash file's structure still stand or fall as a whole.
func ImportClientProfiles(text string) (*ClientImport, error) {
	return ImportClientProfilesWithOptions(text, ClientImportOptions{})
}

// ImportClientProfilesWithOptions runs ImportClientProfiles with trusted caller-supplied F7 options.
func ImportClientProfilesWithOptions(text string, opts ClientImportOptions) (*ClientImport, error) {
	if err := opts.validate(); err != nil {
		return nil, err
	}
	input, err := NormalizeClientInput(text)
	if err != nil {
		return nil, err
	}
	text = input.Text
	result, err := importClientProfilesWithOptions(text, opts)
	if err != nil && opts.PolicyGroupImportVersion == PolicyGroupImportDisabled && needsPolicyGroupImport(text, err) {
		return nil, ErrPolicyGroupImportDisabled // the code alone, never the provider's text
	}
	if err == nil {
		for index, profile := range result.Profiles {
			result.SystemResolverDNS = result.SystemResolverDNS || systemResolverDNS(profile.Config)
			// The naming step of every format. A provider's message keeps its text until
			// ImportFeedProfiles knows whether it is one.
			profile.Name = withoutServerDescription(profile.Name)
			if !profile.notice {
				result.Profiles[index].generated = !explicitServerName(profile)
				profile.Name = cleanServerName(profile)
			}
			result.Profiles[index].Name = profile.Name
		}
		result.Migration = make(map[string]string)
		for _, line := range strings.Split(text, "\n") {
			for _, name := range []string{"new-url", "new-domain", "fallback-url"} {
				// Happ writes "#name: value", Incy "#name value".
				rest, found := strings.CutPrefix(strings.TrimSpace(line), "#"+name)
				if found && (strings.HasPrefix(rest, ":") || strings.HasPrefix(rest, " ")) {
					result.Migration[name] = strings.TrimSpace(strings.TrimPrefix(rest, ":"))
				}
			}
			key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
			if ok && strings.EqualFold(key, "#hide-url") {
				switch strings.ToLower(strings.TrimSpace(value)) {
				case "1", "true", "yes":
					result.HideURL = true
				}
			}
		}
	}
	return result, err
}

// needsPolicyGroupImport reports whether an input refused with err asks for what [ErrPolicyGroupImportDisabled] names, even
// when something else in it was refused first.
func needsPolicyGroupImport(text string, err error) bool {
	if errors.Is(err, ErrInvalidElarniGroups) {
		return true
	}
	var doc yaml.Node
	if json.Valid([]byte(text)) { // which YAML does not read whole: the surrogate pairs of an emoji, for one
		decoder := json.NewDecoder(strings.NewReader(text))
		decoder.UseNumber()
		doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{jsonNode(decoder)}}
	} else if yaml.Unmarshal([]byte(text), &doc) != nil || len(doc.Content) != 1 {
		return false
	}
	root := derefClashYAMLNode(doc.Content[0])
	if validateClashYAMLTree(&doc) != nil || root == nil || root.Kind != yaml.MappingNode {
		return false
	}
	fields := root.Content
	for i := 0; i+1 < len(fields); i += 2 {
		key := jsonKey(fields[i].Value)
		if isInternalPolicyKey(key) {
			return true
		}
		switch key {
		case "proxy-providers", "rule-providers":
			return true
		case "proxy-groups":
			for _, group := range derefClashYAMLNode(fields[i+1]).Content {
				var kind struct {
					Type string `yaml:"type"`
				}
				if group.Decode(&kind) == nil && kind.Type != "" && kind.Type != "select" {
					return true
				}
			}
		}
	}
	return false
}

// jsonNode is the next value of valid JSON as YAML would have read it, with nothing in it refused or converted.
func jsonNode(decoder *json.Decoder) *yaml.Node {
	node := &yaml.Node{Kind: yaml.ScalarNode}
	token, _ := decoder.Token()
	switch token := token.(type) {
	case json.Delim:
		if token == '[' {
			node.Kind = yaml.SequenceNode
			for decoder.More() {
				node.Content = append(node.Content, jsonNode(decoder))
			}
		} else {
			node.Kind = yaml.MappingNode
			values := map[string]int{} // a repeated key has its last value, as wherever JSON is read
			for decoder.More() {
				key, value := jsonNode(decoder), jsonNode(decoder)
				if at, repeated := values[key.Value]; repeated {
					node.Content[at] = value
					continue
				}
				values[key.Value] = len(node.Content) + 1
				node.Content = append(node.Content, key, value)
			}
		}
		_, _ = decoder.Token() // the closing bracket
	case string:
		node.SetString(token)
	case nil:
		node.Tag = "!!null"
	default:
		node.Value = fmt.Sprint(token)
	}
	return node
}

const maxNotices = 5

// ImportFeedProfiles imports a feed fetched from sourceURL, or text the user gave when sourceURL is
// empty, as ImportClientProfiles does. In a feed from a public host the profiles that are a
// provider's messages (see noticeOutbounds) leave Profiles for Notices; a feed served from this
// device or a documentation address (a test or lab feed) lists real servers there.
func ImportFeedProfiles(text, sourceURL string) (*ClientImport, error) {
	return ImportFeedProfilesWithOptions(text, sourceURL, ClientImportOptions{})
}

// ImportFeedProfilesWithOptions runs ImportFeedProfiles with trusted caller-supplied F7 options.
func ImportFeedProfilesWithOptions(text, sourceURL string, opts ClientImportOptions) (*ClientImport, error) {
	if err := opts.validate(); err != nil {
		return nil, err
	}
	result, err := ImportClientProfilesWithOptions(text, opts)
	if err != nil {
		return result, err
	}
	if !noticesApply(sourceURL) {
		for index, profile := range result.Profiles {
			if profile.notice {
				result.Profiles[index].generated = !explicitServerName(profile)
				result.Profiles[index].Name = cleanServerName(profile)
			}
		}
		return result, nil
	}
	servers := make([]ClientProfile, 0, len(result.Profiles))
	for _, profile := range result.Profiles {
		if !profile.notice {
			servers = append(servers, profile)
			continue
		}
		// Provider text, shown as it is: short, valid text without control or format characters (Cf:
		// bidi controls and zero-width characters, which can make a message read as another). The
		// zero-width joiner and non-joiner stay: emoji sequences and Persian words need them.
		text := strings.TrimSpace(profile.Name)
		if text != "" && utf8.ValidString(text) && utf8.RuneCountInString(text) <= 256 &&
			strings.IndexFunc(text, func(r rune) bool {
				return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) && r != '\u200c' && r != '\u200d'
			}) < 0 &&
			len(result.Notices) < maxNotices && !slices.Contains(result.Notices, text) {
			result.Notices = append(result.Notices, text)
		}
	}
	result.Profiles = servers
	return result, nil
}

// noticesApply reports whether the message lines of a feed fetched from feedURL are messages: its
// host is a name (not resolved; localhost aside) or an address other than a loopback, unspecified
// or documentation one.
func noticesApply(feedURL string) bool {
	u, err := url.Parse(feedURL)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || host == "localhost" {
		return false
	}
	address, err := netip.ParseAddr(host)
	if err != nil {
		return true
	}
	address = address.Unmap()
	if address.IsLoopback() || address.IsUnspecified() {
		return false
	}
	for _, prefix := range noticePrefixes {
		if prefix.Contains(address) {
			return false
		}
	}
	return true
}

const (
	maxImportedProfiles = 1024
	maxImportRecords    = 4096
)

func importClientProfilesWithOptions(text string, opts ClientImportOptions) (*ClientImport, error) {
	if len(text) > 4*1024*1024 {
		return nil, fmt.Errorf("profile input exceeds 4 MiB")
	}
	result := &ClientImport{Profiles: []ClientProfile{}}
	firstContent := text
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		firstContent = line
		break
	}
	if strings.EqualFold(firstContent, "[interface]") {
		profile, err := importWireGuard(text, false, "")
		if err != nil {
			return nil, err
		}
		return &ClientImport{Profiles: []ClientProfile{profile}}, nil
	}
	var skipped skippedMembers
	if strings.HasPrefix(text, "[") || strings.HasPrefix(text, "{") {
		var profiles []json.RawMessage
		array := strings.HasPrefix(text, "[")
		if array {
			if err := json.Unmarshal([]byte(text), &profiles); err != nil {
				return nil, fmt.Errorf("invalid Xray profile array")
			}
			if len(profiles) > maxImportRecords {
				return nil, fmt.Errorf("expected 1 to 1024 client profiles")
			}
		} else {
			profiles = []json.RawMessage{json.RawMessage(text)}
		}
		for index, raw := range profiles {
			var root map[string]json.RawMessage
			if err := json.Unmarshal(raw, &root); err != nil || root == nil {
				err := fmt.Errorf("profile %d is not an object", index+1)
				if !array {
					return nil, err
				}
				skipped.add("", "xray", "xray", err)
				continue
			}
			var name string
			_ = json.Unmarshal(root["remarks"], &name)
			if name == "" {
				_ = json.Unmarshal(root["name"], &name)
			}
			hasPolicyGroupInput := rawJSONMentionsElarniGroupsOrCapabilities(raw)
			if _, ok := root["protocol"]; ok {
				raw, _ = json.Marshal(map[string]any{"outbounds": []json.RawMessage{raw}})
			}
			notice, err := checkClientProfileWithOptions(raw, opts)
			if err != nil {
				if errors.Is(err, ErrInvalidElarniGroups) || errors.Is(err, ErrUnsupportedPolicyGroupImport) || hasPolicyGroupInput {
					return nil, err
				}
				unencrypted := errors.Is(err, ErrUnencryptedServer)
				err := fmt.Errorf("profile %d has invalid or unsupported outbound settings", index+1)
				if unencrypted {
					err = ErrUnencryptedServer
				}
				if !array {
					return nil, err
				}
				skipped.add(name, "xray", "xray", err)
				continue
			}
			// An unnamed profile is named by its protocol, transport and security (cleanServerName),
			// not its place in the feed, which a provider may change.
			result.Profiles = append(result.Profiles, ClientProfile{Format: "xrayProfile", Name: name, Config: raw, notice: notice})
			if len(result.Profiles) > maxImportedProfiles {
				return nil, fmt.Errorf("expected 1 to 1024 client profiles")
			}
		}
	} else if hasTopLevelClashProxiesKey(text) {
		return importClashProfilesWithOptions(text, opts)
	} else {
		processed, amneziaBudget := 0, maxAmneziaKeys
		for index, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			processed++
			if processed > maxImportRecords {
				return nil, fmt.Errorf("too many entries in profile input")
			}
			if strings.HasPrefix(line, "happ://routing/") || strings.HasPrefix(line, "incy://") || strings.HasPrefix(line, "elarni://routing/") {
				result.Directives = append(result.Directives, line)
				continue
			}
			if telegramURL, ok := TelegramProxyURL(line); ok {
				result.Profiles = append(result.Profiles, ClientProfile{Format: "telegram", Name: "Telegram proxy", URL: telegramURL})
				if len(result.Profiles) > maxImportedProfiles {
					return nil, fmt.Errorf("expected 1 to 1024 client profiles")
				}
				continue
			}
			if strings.HasPrefix(line, "vpn://") || strings.HasPrefix(line, "wireguard://") {
				profile, err := importWireGuardLink(line, &amneziaBudget)
				if errors.Is(err, errAmneziaKeysTooLarge) {
					return nil, err
				}
				if err != nil {
					skipped.addLink(line, fmt.Errorf("invalid WireGuard or AmneziaWG link on line %d: %w", index+1, err))
					continue
				}
				result.Profiles = append(result.Profiles, profile)
				if len(result.Profiles) > maxImportedProfiles {
					return nil, fmt.Errorf("expected 1 to 1024 client profiles")
				}
				continue
			}
			u, err := parseClientLink(line)
			if err != nil {
				skipped.addLink(line, fmt.Errorf("invalid client link on line %d", index+1))
				continue
			}
			// The bounded XDNS form keeps the link's mask as sent, which a typed outbound cannot.
			xdns := u.Scheme == "vless" && linkAsksXDNS(u)
			var outbound *conf.OutboundDetourConfig
			var raw []byte
			var name string
			if xdns {
				raw, name, err = xdnsLinkProfile(u)
			} else {
				outbound, err = (xrayShareLink{link: u, rawText: line}).outbound()
			}
			if err != nil {
				skipped.addLink(line, fmt.Errorf("invalid or unsupported client link on line %d", index+1))
				continue
			}
			if !xdns {
				// The link's own name (TUIC and ShadowQUIC keep it in the tag); an unnamed link is
				// named in the shared naming step, not after its protocol alone.
				name = outbound.Tag
				if outbound.SendThrough != nil && *outbound.SendThrough != "" {
					name = *outbound.SendThrough
				}
				outbound.SendThrough = nil // URI remarks are metadata, never a bind address.
				outbound.Tag = "proxy"
				raw, err = json.Marshal(map[string]any{"outbounds": []conf.OutboundDetourConfig{*outbound}})
			}
			notice := false
			if err == nil {
				notice, err = checkClientProfile(raw)
			}
			if err != nil {
				if !errors.Is(err, ErrUnencryptedServer) {
					err = fmt.Errorf("unsupported client settings on line %d", index+1)
				}
				skipped.addLink(line, err)
				continue
			}
			result.Profiles = append(result.Profiles, ClientProfile{Format: "xrayProfile", Name: name, Config: raw, notice: notice})
			if len(result.Profiles) > maxImportedProfiles {
				return nil, fmt.Errorf("expected 1 to 1024 client profiles")
			}
		}
	}
	if len(result.Profiles) == 0 && skipped.first != nil {
		return nil, skipped.failure()
	}
	if len(result.Profiles) == 0 || len(result.Profiles) > 1024 {
		return nil, fmt.Errorf("expected 1 to 1024 client profiles")
	}
	skipped.report(result)
	return result, nil
}

func validateClientProfile(raw json.RawMessage) error {
	_, err := checkClientProfile(raw)
	return err
}

// checkClientProfile validates a profile as validateClientProfile does and reports, from the same
// decode, whether it is a provider's message (noticeOutbounds).
func checkClientProfile(raw json.RawMessage) (notice bool, err error) {
	return checkClientProfileWithOptions(raw, ClientImportOptions{})
}

func checkClientProfileWithOptions(raw json.RawMessage, opts ClientImportOptions) (notice bool, err error) {
	if err := opts.validate(); err != nil {
		return false, err
	}
	if err := validateImportClientPolicyWithOptions(raw, opts); err != nil {
		return false, err
	}
	var config conf.Config
	if err := json.Unmarshal(raw, &config); err != nil {
		return false, err
	}
	if len(config.OutboundConfigs) == 0 || len(config.OutboundConfigs) > 1024 {
		return false, fmt.Errorf("invalid outbound count")
	}
	for index := range config.OutboundConfigs {
		protocol := config.OutboundConfigs[index].Protocol
		if protocol == "" || protocol != strings.ToLower(protocol) {
			return false, fmt.Errorf("outbound protocol must be lowercase")
		}
	}
	restoreNilRawMessages(reflect.ValueOf(&config))
	// Before Build, which moves stream settings between their old and new keys.
	notice = noticeOutbounds(config.OutboundConfigs)
	if err := config.ValidateTUICChains(); err != nil {
		return false, err
	}
	for index := range config.OutboundConfigs {
		if err := buildOutbound(&config.OutboundConfigs[index]); err != nil {
			return false, err
		}
	}
	return notice, nil
}

// ValidateClientFileAccess guards runtime startup, probe, and reload before Xray
// configuration building can execute untrusted settings or open local files.
func ValidateClientFileAccess(raw []byte) error {
	value, err := DecodeStrictJSONNumbers(raw)
	if err != nil {
		return err
	}
	return validateClientPolicy(value, "", clientPolicyOptions{
		requireNoKernelTunTrue:    true,
		strictObservatoryWildcard: true,
	})
}

// validateImportClientPolicy validates untrusted raw profiles at import time before
// elarni-domain discards provider inbounds and rewrites WireGuard noKernelTun and observatory wildcards.
func validateImportClientPolicy(raw []byte) error {
	return validateImportClientPolicyWithOptions(raw, ClientImportOptions{})
}

func validateImportClientPolicyWithOptions(raw []byte, opts ClientImportOptions) error {
	if err := opts.validate(); err != nil {
		return err
	}
	value, err := DecodeStrictJSONNumbers(raw)
	if err != nil {
		if rawJSONMentionsElarniGroupsOrCapabilities(raw) {
			return fmt.Errorf("%w: duplicate or malformed JSON", ErrInvalidElarniGroups)
		}
		return err
	}
	return validateClientPolicy(value, "", clientPolicyOptions{
		ignoreTopLevelInbounds:   true,
		policyGroupImportVersion: opts.PolicyGroupImportVersion,
	})
}

// envField returns the envFields name key decodes into, or "". Xray's JSON decoder
// matches names by Unicode case folding, so "addreſs" fills Address too.
func envField(key string) string {
	for name := range envFields {
		if strings.EqualFold(key, name) {
			return name
		}
	}
	return ""
}

// Telegram links are data until the user explicitly activates the handoff.
func TelegramProxyURL(text string) (string, bool) {
	u, err := url.Parse(text)
	if err != nil || u.User != nil {
		return "", false
	}
	if !((u.Scheme == "tg" && u.Host == "proxy" && u.Path == "") ||
		(u.Scheme == "https" && (u.Host == "t.me" || u.Host == "telegram.me") && u.Path == "/proxy")) {
		return "", false
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(query) != 3 {
		return "", false
	}
	for _, key := range []string{"server", "port", "secret"} {
		if len(query[key]) != 1 {
			return "", false
		}
	}
	server := query.Get("server")
	if server == "" || len(server) > 253 || strings.ContainsAny(server, " /?#@\r\n\t") {
		return "", false
	}
	port, err := strconv.ParseUint(query.Get("port"), 10, 16)
	if err != nil || port == 0 {
		return "", false
	}
	secret, err := hex.DecodeString(query.Get("secret"))
	if err != nil || !(len(secret) == 16 || (len(secret) == 17 && secret[0] == 0xdd) || (len(secret) > 17 && secret[0] == 0xee)) {
		return "", false
	}
	return (&url.URL{Scheme: "tg", Host: "proxy", RawQuery: query.Encode()}).String(), true
}

// ProfileHostMappingsNeedsAssets reports whether configJSON's dns.hosts section
// references geodata or external site lists and therefore requires the caller's
// asset directory to be installed before ProfileHostMappings runs.
func ProfileHostMappingsNeedsAssets(configJSON string) bool {
	var profile struct {
		DNS struct {
			Hosts map[string]json.RawMessage `json:"hosts"`
		} `json:"dns"`
	}
	if err := json.Unmarshal([]byte(configJSON), &profile); err != nil {
		return false
	}
	for rule := range profile.DNS.Hosts {
		if strings.HasPrefix(rule, "geosite:") ||
			strings.HasPrefix(rule, "geoip:") ||
			strings.HasPrefix(rule, "ext:") ||
			strings.HasPrefix(rule, "ext-domain:") ||
			strings.HasPrefix(rule, "ext-site:") {
			return true
		}
	}
	return false
}

// ProfileHostMappings uses the same matching, blocking and alias semantics as
// the running core. It performs no network queries.
func ProfileHostMappings(configJSON string, hosts []string) (map[string]any, error) {
	var profile struct {
		DNS struct {
			Hosts *conf.HostsWrapper `json:"hosts"`
		} `json:"dns"`
	}
	if err := json.Unmarshal([]byte(configJSON), &profile); err != nil {
		return nil, fmt.Errorf("invalid profile DNS")
	}
	result := map[string]any{}
	if profile.DNS.Hosts == nil {
		return result, nil
	}
	mappings, err := profile.DNS.Hosts.Build()
	if err != nil {
		return nil, fmt.Errorf("invalid profile hosts")
	}
	matcher, err := dnsapp.NewStaticHosts(mappings)
	if err != nil {
		return nil, fmt.Errorf("invalid profile hosts matcher")
	}
	for _, host := range hosts {
		if net.ParseIP(host) != nil {
			continue
		}
		values, err := matcher.Lookup(strings.TrimSuffix(host, "."), dnsfeature.IPOption{IPv4Enable: true, IPv6Enable: true})
		if err != nil || (values != nil && len(values) == 0) {
			result[host] = map[string]any{"blocked": true}
			continue
		}
		if values == nil {
			continue
		}
		if len(values) == 1 && values[0].Family().IsDomain() {
			result[host] = map[string]any{"alias": values[0].Domain()}
			continue
		}
		addresses := []string{}
		for _, value := range values {
			if value.Family().IsIP() {
				addresses = append(addresses, value.IP().String())
			}
		}
		result[host] = map[string]any{"addresses": addresses}
	}
	return result, nil
}
