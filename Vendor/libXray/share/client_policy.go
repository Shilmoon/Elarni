package share

import (
	"bytes"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/cryptobyte"
)

type clientPolicyOptions struct {
	allowKernelTunRewrite     bool
	requireNoKernelTunTrue    bool
	rejectSendThrough         bool
	rejectReverse             bool
	strictObservatoryWildcard bool
	ignoreTopLevelInbounds    bool
	allowInternalPolicyMarker bool
	policyGroupImportVersion  int
	nested                    bool
}

// IsClientProxyProtocol reports whether protocol is an allowed client proxy outbound protocol.
func IsClientProxyProtocol(protocol string) bool {
	return clientProxyProtocols[strings.ToLower(protocol)]
}

// DecodeStrictJSONNumbers decodes raw JSON bytes while rejecting duplicate, case-folded, or
// Unicode-folded object keys, excessive nesting depth, and trailing tokens. It preserves
// json.Number values for exact integer decoding.
func DecodeStrictJSONNumbers(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return decodeStrictJSONFrom(dec)
}

// FoldJSONKey folds key using encoding/json's Unicode SimpleFold rules and reports whether
// a non-ASCII key folds to ASCII (ambiguous under encoding/json).
func FoldJSONKey(key string) (folded string, ambiguous bool) {
	folded = jsonKey(key)
	return folded, !isASCII(key) && isASCII(folded)
}

// ValidateClientFileAccessWithPolicy guards trusted compiled configurations that carry
// an internal policy marker alongside a separately validated PolicyManifest.
func ValidateClientFileAccessWithPolicy(raw []byte) error {
	value, err := DecodeStrictJSONNumbers(raw)
	if err != nil {
		return err
	}
	return validateClientPolicy(value, "", clientPolicyOptions{
		requireNoKernelTunTrue:    true,
		strictObservatoryWildcard: true,
		allowInternalPolicyMarker: true,
	})
}

const (
	maxJSONNestingDepth     = 128
	maxJSONRawScanDepth     = 10_005
	reservedPolicyTagPrefix = "elarni-policy-"
	exactSelectorPrefix     = "elarni-exact:"
)

func isReservedPolicyTag(tag string) bool {
	return strings.HasPrefix(jsonKey(tag), reservedPolicyTagPrefix)
}

func isExactSelectorTag(tag string) bool {
	return strings.HasPrefix(jsonKey(tag), exactSelectorPrefix)
}

func isReservedClashTag(tag string) bool {
	return isReservedPolicyTag(tag) || isExactSelectorTag(tag)
}

// isInternalPolicyKey reports whether a folded key is one only the apps may write: an import capability or the policy of a
// compiled configuration.
func isInternalPolicyKey(folded string) bool {
	switch folded {
	case "policygroupimportversion", "allowbuiltinprobesubstitution", "clashgroupimport",
		"elarnipolicy", "elarnipolicymanifest", "policymanifest", "elarnipolicygroups", "elarnipolicyrouting":
		return true
	}
	return false
}

// rawJSONMentionsElarniGroupsOrCapabilities scans raw JSON tokens (tolerating duplicate keys)
// to report whether any non-headers, non-top-level-inbounds object key folds to elarniGroups or
// an internal policy field.
func rawJSONMentionsElarniGroupsOrCapabilities(raw []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	for { // also what follows the first value
		if found, err := jsonValueMentionsPolicy(dec, false, 0); found || err != nil {
			return found
		}
	}
}

// jsonValueMentionsPolicy scans the next value, which depth arrays and objects hold; in an ignored one no key counts.
func jsonValueMentionsPolicy(dec *json.Decoder, ignored bool, depth int) (bool, error) {
	open, err := dec.Token()
	if err != nil {
		return false, err
	}
	if _, ok := open.(json.Delim); !ok {
		return false, nil
	}
	if depth >= maxJSONRawScanDepth {
		return false, fmt.Errorf("JSON nesting depth exceeds limit")
	}
	for dec.More() {
		childIgnored := ignored
		if open == json.Delim('{') {
			token, err := dec.Token()
			if err != nil {
				return false, err
			}
			key, _ := token.(string)
			folded := jsonKey(key)
			if !ignored && (folded == "elarnigroups" || isInternalPolicyKey(folded)) {
				return true, nil
			}
			childIgnored = ignored || folded == "headers" || depth == 0 && folded == "inbounds"
		}
		if found, err := jsonValueMentionsPolicy(dec, childIgnored, depth+1); found || err != nil {
			return found, err
		}
	}
	_, err = dec.Token()
	return false, err
}

func selectorItemHasReservedPolicyTag(selector string) bool {
	if len(selector) >= len(exactSelectorPrefix) && strings.EqualFold(selector[:len(exactSelectorPrefix)], exactSelectorPrefix) {
		selector = selector[len(exactSelectorPrefix):]
	}
	return isReservedPolicyTag(selector)
}

// anyListed reports whether match takes an item of a comma-separated string or of a list.
func anyListed(val any, match func(string) bool) bool {
	switch list := val.(type) {
	case string:
		return slices.ContainsFunc(strings.Split(list, ","), match)
	case []any:
		return slices.ContainsFunc(list, func(item any) bool {
			text, ok := item.(string)
			return ok && match(text)
		})
	}
	return false
}

// decodeStrictJSON decodes raw JSON bytes using a token stream so duplicate object keys
// (identical, case-folded, or Unicode-folded) are rejected before Go map or typed struct
// unmarshaling can overwrite or merge earlier members.
func decodeStrictJSON(raw []byte) (any, error) {
	return decodeStrictJSONFrom(json.NewDecoder(bytes.NewReader(raw)))
}

// decodeStrictJSONFrom is decodeStrictJSON on a decoder the caller set up, such as one that
// keeps number literals (UseNumber).
func decodeStrictJSONFrom(dec *json.Decoder) (any, error) {
	val, err := decodeStrictJSONValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("unexpected trailing JSON token")
	}
	return val, nil
}

func decodeStrictJSONValue(dec *json.Decoder, depth int) (any, error) {
	if depth > maxJSONNestingDepth {
		return nil, fmt.Errorf("JSON nesting depth exceeds limit")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	return decodeStrictJSONToken(dec, tok, depth)
}

func decodeStrictJSONToken(dec *json.Decoder, tok json.Token, depth int) (any, error) {
	delim, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	switch delim {
	case '{':
		obj := map[string]any{}
		seen := map[string]bool{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyTok.(string)
			if !ok {
				return nil, fmt.Errorf("expected JSON object key")
			}
			folded := jsonKey(key)
			if seen[folded] || (!isASCII(key) && isASCII(folded)) {
				return nil, fmt.Errorf("duplicate or ambiguous JSON key")
			}
			seen[folded] = true
			val, err := decodeStrictJSONValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			obj[key] = val
		}
		endTok, err := dec.Token()
		if err != nil || endTok != json.Delim('}') {
			return nil, fmt.Errorf("unterminated JSON object")
		}
		return obj, nil
	case '[':
		arr := []any{}
		for dec.More() {
			val, err := decodeStrictJSONValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, val)
		}
		endTok, err := dec.Token()
		if err != nil || endTok != json.Delim(']') {
			return nil, fmt.Errorf("unterminated JSON array")
		}
		return arr, nil
	default:
		return nil, fmt.Errorf("unexpected JSON delimiter %v", delim)
	}
}

//go:embed provider_policy_lists.json
var providerPolicyListsJSON []byte

var (
	safeTCPFinalMasks       map[string]bool
	safeUDPFinalMasks       map[string]bool
	allowedClientTransports map[string]bool
	clientProxyProtocols    map[string]bool
	// envFields are the JSON fields (lowercase) whose Xray types (Address, PortList, PortRange) read
	// a value written as env:NAME from the core's environment; DNS "servers" strings and "hosts"
	// values are addresses too.
	envFields map[string]bool
)

func init() {
	var lists map[string][]string
	if err := json.Unmarshal(providerPolicyListsJSON, &lists); err != nil {
		panic(fmt.Sprintf("invalid embedded provider_policy_lists.json: %v", err))
	}
	for name, set := range map[string]*map[string]bool{
		"safeTcpFinalMasks":       &safeTCPFinalMasks,
		"safeUdpFinalMasks":       &safeUDPFinalMasks,
		"allowedClientTransports": &allowedClientTransports,
		"clientProxyProtocols":    &clientProxyProtocols,
		"envFields":               &envFields,
	} {
		*set = map[string]bool{}
		for _, item := range lists[name] {
			(*set)[item] = true
		}
	}
}

// externalGeodata reports a geodata reference outside the bundled geosite.dat/geoip.dat files.
func externalGeodata(text string) bool {
	text = strings.TrimLeft(text, "!")
	// ext: may name either bundled file: Xray reads it as geoip in IP rules.
	if rest, found := strings.CutPrefix(text, "ext:"); found {
		return !strings.HasPrefix(rest, "geosite.dat:") && !strings.HasPrefix(rest, "geoip.dat:")
	}
	for prefix, bundled := range map[string]string{"ext-site:": "geosite.dat:", "ext-domain:": "geosite.dat:", "ext-ip:": "geoip.dat:"} {
		if rest, found := strings.CutPrefix(text, prefix); found && !strings.HasPrefix(rest, bundled) {
			return true
		}
	}
	return false
}

// validateStaticECHConfigList requires echConfigList to be empty or a valid RFC 9460 static
// standard Base64 ECHConfigList wire payload (rejecting dynamic resolver URIs like https://,
// h2c://, udp://, name+..., as well as truncated or malformed binary lists).
func validateStaticECHConfigList(text string) error {
	if text == "" {
		return nil
	}
	if len(text) > 88*1024 {
		return fmt.Errorf("echConfigList exceeds maximum size")
	}
	// Strict decoding refuses all outside the alphabet but line breaks.
	decoded, err := base64.StdEncoding.Strict().DecodeString(text)
	if err != nil || strings.ContainsAny(text, "\r\n") || len(decoded) < 6 || len(decoded) > 65537 {
		return fmt.Errorf("echConfigList must be a static base64 ECHConfigList")
	}
	data := cryptobyte.String(decoded)
	var list cryptobyte.String
	if !data.ReadUint16LengthPrefixed(&list) || !data.Empty() || len(list) < 4 {
		return fmt.Errorf("echConfigList has invalid list length")
	}
	for !list.Empty() {
		var version, length uint16
		if !list.ReadUint16(&version) || !list.ReadUint16(&length) {
			return fmt.Errorf("echConfigList has truncated entry header")
		}
		var contents []byte
		if version == 0 || length == 0 || !list.ReadBytes(&contents, int(length)) {
			return fmt.Errorf("echConfigList has invalid entry")
		}
		if version == 0xfe0d {
			if err := validateECHConfigContentsV13(contents); err != nil {
				return err
			}
		}
	}
	return nil
}

// validateECHConfigContentsV13 checks the length-prefixed wire fields of an RFC 9460 / draft-13+
// (version 0xfe0d) ECHConfigContents payload.
func validateECHConfigContentsV13(contents cryptobyte.String) error {
	if len(contents) < 5 {
		return fmt.Errorf("echConfigList entry is truncated")
	}
	contents.Skip(3) // config_id(1) + kem_id(2)
	var field cryptobyte.String
	if !contents.ReadUint16LengthPrefixed(&field) || field.Empty() || len(contents) < 2 {
		return fmt.Errorf("echConfigList has invalid public key length")
	}
	if !contents.ReadUint16LengthPrefixed(&field) || len(field) < 4 || len(field)%4 != 0 || len(contents) < 2 {
		return fmt.Errorf("echConfigList has invalid cipher suites")
	}
	contents.Skip(1) // maximum_name_length
	if !contents.ReadUint8LengthPrefixed(&field) || field.Empty() || len(contents) < 2 {
		return fmt.Errorf("echConfigList has invalid public name")
	}
	if !contents.ReadUint16LengthPrefixed(&field) || !contents.Empty() {
		return fmt.Errorf("echConfigList has invalid extensions length")
	}
	return nil
}

func validateFinalMaskObject(mask map[string]any) error {
	for key, val := range mask {
		kind := jsonKey(key)
		safe := map[string]map[string]bool{"tcp": safeTCPFinalMasks, "udp": safeUDPFinalMasks}[kind]
		if safe == nil || val == nil {
			continue
		}
		items, ok := val.([]any)
		if !ok {
			return fmt.Errorf("invalid finalmask %s list", kind)
		}
		for _, item := range items {
			obj, ok := item.(map[string]any)
			if !ok {
				return fmt.Errorf("invalid finalmask %s entry", kind)
			}
			maskType, ok := foldedString(obj, "type")
			lower := strings.ToLower(maskType)
			if !ok || !safe[lower] {
				return fmt.Errorf("unsupported finalmask %s type", kind)
			}
			if kind == "udp" && lower == "noise" {
				if settings, ok := foldedValue(obj, "settings").(map[string]any); ok {
					if script := foldedValue(settings, "script"); script != nil && script != "" {
						return fmt.Errorf("finalmask noise script is unsupported")
					}
				}
			}
		}
	}
	return nil
}

func foldedValue(obj map[string]any, want string) any {
	for key, val := range obj {
		if jsonKey(key) == want {
			return val
		}
	}
	return nil
}

func foldedString(obj map[string]any, want string) (string, bool) {
	val := foldedValue(obj, want)
	if val == nil {
		return "", false
	}
	text, ok := val.(string)
	return text, ok
}

func isNonPublicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.Is4() {
		b := ip.As4()
		if b[0] == 0 { // 0.0.0.0/8 ("this network", RFC 1122)
			return true
		}
		if b[0] == 100 && b[1] >= 64 && b[1] <= 127 { // 100.64.0.0/10 (CGNAT, RFC 6598)
			return true
		}
		if b[0] >= 224 { // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved + broadcast
			return true
		}
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}

// parseWHATWGIPv4Number parses a single WHATWG URL / inet_aton IPv4 numeric part
// (decimal, 0x-hex, or leading-0 octal). Returns (value, ok).
func parseWHATWGIPv4Number(part string) (uint64, bool) {
	if part == "" {
		return 0, false
	}
	base := 10
	digits := part
	if strings.HasPrefix(part, "0x") || strings.HasPrefix(part, "0X") {
		base = 16
		digits = part[2:]
		if digits == "" {
			return 0, true // WHATWG treats bare "0x" as 0
		}
	} else if len(part) > 1 && part[0] == '0' {
		base = 8
		digits = part[1:]
	}
	val, err := strconv.ParseUint(digits, base, 32)
	return val, err == nil
}

// looksLikeNumericIPv4LastLabel reports whether the final label of a hostname triggers the
// WHATWG URL IPv4 parser ("ends in a number" check: all ASCII digits, or 0x/0X hex prefix).
func looksLikeNumericIPv4LastLabel(label string) bool {
	if label == "" {
		return false
	}
	if strings.HasPrefix(label, "0x") || strings.HasPrefix(label, "0X") {
		return strings.Trim(label[2:], "0123456789abcdefABCDEF") == ""
	}
	return strings.Trim(label, "0123456789") == ""
}

// parseWHATWGIPv4Host parses decimal/hex/octal/shorthand IPv4 hosts (e.g. 2130706433, 0x7f.1,
// 0177.0.0.1) to match Rust url::Url normalization. Returns (addr, isIPv4Candidate, valid).
func parseWHATWGIPv4Host(host string) (netip.Addr, bool, bool) {
	parts := strings.Split(host, ".")
	last := parts[len(parts)-1]
	if !looksLikeNumericIPv4LastLabel(last) {
		return netip.Addr{}, false, true
	}
	if len(parts) > 4 {
		return netip.Addr{}, true, false
	}
	nums := make([]uint64, len(parts))
	for i, part := range parts {
		n, ok := parseWHATWGIPv4Number(part)
		if !ok {
			return netip.Addr{}, true, false
		}
		if i < len(parts)-1 && n > 255 {
			return netip.Addr{}, true, false
		}
		nums[i] = n
	}
	shift := uint(8 * (5 - len(nums)))
	if shift < 32 && nums[len(nums)-1] >= (uint64(1)<<shift) {
		return netip.Addr{}, true, false
	}
	var ipv4 uint32
	for i := 0; i < len(nums)-1; i++ {
		ipv4 |= uint32(nums[i]) << uint(8*(3-i))
	}
	ipv4 |= uint32(nums[len(nums)-1])
	return netip.AddrFrom4([4]byte{
		byte(ipv4 >> 24),
		byte(ipv4 >> 16),
		byte(ipv4 >> 8),
		byte(ipv4),
	}), true, true
}

func validatePublicObservatoryURL(raw string, method string) error {
	if raw == "" {
		return nil
	}
	if strings.IndexFunc(raw, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) >= 0 {
		return fmt.Errorf("invalid observatory URL")
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil {
		return fmt.Errorf("invalid observatory URL")
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	trimmed := strings.TrimRight(host, ".")
	if (scheme != "http" && scheme != "https") || trimmed == "" {
		return fmt.Errorf("observatory URL must use http or https")
	}
	if trimmed == "localhost" || strings.HasSuffix(trimmed, ".localhost") {
		return fmt.Errorf("observatory URL cannot target localhost")
	}
	if ip, err := netip.ParseAddr(trimmed); err == nil {
		if isNonPublicIP(ip) {
			return fmt.Errorf("observatory URL cannot target a non-public IP")
		}
	} else if ip, isNumeric, ok := parseWHATWGIPv4Host(trimmed); isNumeric {
		if !ok {
			return fmt.Errorf("invalid observatory URL host")
		}
		if isNonPublicIP(ip) {
			return fmt.Errorf("observatory URL cannot target a non-public IP")
		}
	}
	if method == "" {
		method = http.MethodGet
	}
	if _, err := http.NewRequest(method, raw, nil); err != nil {
		return fmt.Errorf("invalid observatory URL")
	}
	return nil
}

func parseObservatoryDuration(val any, minDur, maxDur time.Duration, allowZero bool) (time.Duration, error) {
	if val == nil || val == "" {
		return 0, nil
	}
	text, ok := val.(string)
	if !ok {
		return 0, fmt.Errorf("invalid observatory duration")
	}
	d, err := time.ParseDuration(text)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("invalid observatory duration")
	}
	if d == 0 {
		return 0, nil
	}
	if d < minDur || d > maxDur {
		return 0, fmt.Errorf("observatory duration out of range")
	}
	return d, nil
}

func observatorySelectorMatches(tag, selector string) bool {
	if exact, ok := strings.CutPrefix(selector, "elarni-exact:"); ok {
		return tag == exact
	}
	return strings.HasPrefix(tag, selector)
}

func validateObservatorySection(section map[string]any, isBurst bool, outbounds []any, strictWildcard bool) error {
	if !isBurst {
		if probeURL := foldedValue(section, "probeurl"); probeURL != nil {
			text, ok := probeURL.(string)
			if !ok {
				return fmt.Errorf("invalid observatory probeURL")
			}
			if err := validatePublicObservatoryURL(text, http.MethodGet); err != nil {
				return err
			}
		}
		if _, err := parseObservatoryDuration(foldedValue(section, "probeinterval"), 10*time.Second, 24*time.Hour, true); err != nil {
			return err
		}
	} else {
		if rawPing := foldedValue(section, "pingconfig"); rawPing != nil {
			ping, ok := rawPing.(map[string]any)
			if !ok {
				return fmt.Errorf("invalid burstObservatory pingConfig")
			}
			if conn := foldedValue(ping, "connectivity"); conn != nil && conn != "" {
				return fmt.Errorf("burstObservatory connectivity check is not allowed")
			}
			method := http.MethodHead
			if rawMethod := foldedValue(ping, "httpmethod"); rawMethod != nil {
				text, ok := rawMethod.(string)
				if !ok {
					return fmt.Errorf("invalid burstObservatory httpMethod")
				}
				trimmed := strings.TrimSpace(text)
				if trimmed != "" {
					if trimmed != http.MethodHead && trimmed != http.MethodGet {
						return fmt.Errorf("burstObservatory httpMethod must be HEAD or GET")
					}
					method = trimmed
				}
			}
			if dest := foldedValue(ping, "destination"); dest != nil {
				text, ok := dest.(string)
				if !ok {
					return fmt.Errorf("invalid burstObservatory destination")
				}
				if err := validatePublicObservatoryURL(strings.TrimSpace(text), method); err != nil {
					return err
				}
			}
			interval, err := parseObservatoryDuration(foldedValue(ping, "interval"), 10*time.Second, 24*time.Hour, true)
			if err != nil {
				return err
			}
			if _, err := parseObservatoryDuration(foldedValue(ping, "timeout"), time.Millisecond, 60*time.Second, true); err != nil {
				return err
			}
			sampling := 10
			if rawSampling := foldedValue(ping, "sampling"); rawSampling != nil {
				var num float64
				var ok bool
				switch typed := rawSampling.(type) {
				case float64:
					num, ok = typed, true
				case json.Number:
					if parsed, err := typed.Float64(); err == nil {
						num, ok = parsed, true
					}
				}
				if !ok || num != float64(int(num)) || num < 0 || num > 256 {
					return fmt.Errorf("burstObservatory sampling out of range")
				}
				if num > 0 {
					sampling = int(num)
				}
			}
			effInterval := interval
			if effInterval == 0 {
				effInterval = time.Minute
			}
			if int64(effInterval) > math.MaxInt64/2/int64(sampling) {
				return fmt.Errorf("burstObservatory interval overflows duration")
			}
		}
	}

	rawSelectors := foldedValue(section, "subjectselector")
	if rawSelectors == nil {
		return nil
	}
	selectors, ok := rawSelectors.([]any)
	if !ok {
		return fmt.Errorf("invalid observatory subjectSelector")
	}
	type outboundRef struct {
		tag      string
		protocol string
	}
	var refs []outboundRef
	for _, item := range outbounds {
		ob, ok := item.(map[string]any)
		if !ok {
			continue
		}
		tag, _ := foldedString(ob, "tag")
		proto, _ := foldedString(ob, "protocol")
		refs = append(refs, outboundRef{tag: tag, protocol: strings.ToLower(proto)})
	}
	// Each different selector looks its outbounds up in tag order, so a long provider list costs no
	// more than its own length and the tags' instead of one comparison per selector and outbound.
	slices.SortFunc(refs, func(a, b outboundRef) int { return strings.Compare(a.tag, b.tag) })
	matchedClient := false
	seen := map[string]bool{}
	for _, item := range selectors {
		sel, ok := item.(string)
		if !ok {
			return fmt.Errorf("invalid observatory subjectSelector entry")
		}
		if seen[sel] {
			continue
		}
		seen[sel] = true
		start, _ := slices.BinarySearchFunc(refs, strings.TrimPrefix(sel, "elarni-exact:"),
			func(ref outboundRef, tag string) int { return strings.Compare(ref.tag, tag) })
		for _, ref := range refs[start:] {
			if !observatorySelectorMatches(ref.tag, sel) {
				break
			}
			if !clientProxyProtocols[ref.protocol] {
				if strictWildcard || sel != "" {
					return fmt.Errorf("observatory cannot select non-proxy outbound")
				}
				continue
			}
			matchedClient = true
		}
	}
	if len(selectors) > 0 && len(refs) > 0 && !matchedClient {
		return fmt.Errorf("observatory subjectSelector matches no proxy outbound")
	}
	return nil
}

// validateClientPolicy enforces the unified security policy across ValidateClientFileAccess and WindowsTunnelConfig.
func validateClientPolicy(value any, field string, opts clientPolicyOptions) error {
	switch item := value.(type) {
	case map[string]any:
		if !opts.nested {
			// Run F7 capability and elarniGroups checks before unrelated policy checks so map
			// iteration order or secondary errors (such as routing.script) cannot mask a
			// disallowed/malformed automatic group and allow partial array replacement.
			if err := validateNoForgedCapabilitiesOrNestedGroups(item, "", opts); err != nil {
				return err
			}
			if rawGroups, hasGroups := item["elarniGroups"]; hasGroups {
				if opts.allowInternalPolicyMarker {
					return fmt.Errorf("%w: raw elarniGroups must be compiled before startup", ErrInvalidElarniGroups)
				}
				if err := validateElarniGroups(rawGroups, item, opts.policyGroupImportVersion); err != nil {
					return err
				}
			}
		}
		seen := map[string]bool{}
		for key, child := range item {
			folded := jsonKey(key)
			if seen[folded] || (!isASCII(key) && isASCII(folded)) || externalGeodata(key) {
				return fmt.Errorf("invalid or ambiguous configuration key")
			}
			seen[folded] = true
			if key == "remarks" && field == "" { // top-level display text, never an address
				continue
			}
			if field == "" && opts.ignoreTopLevelInbounds && folded == "inbounds" {
				// Provider inbounds (e.g. router-style tproxy listeners) are discarded and
				// replaced with Elarni's own listeners during profile compilation.
				continue
			}
			if field == "headers" {
				// HTTP headers are arbitrary key-value pairs (e.g. "Interface", "Address", "Method").
				continue
			}
			text, _ := child.(string)
			switch folded {
			case "elarnirulesets":
				if opts.ignoreTopLevelInbounds || opts.nested {
					return fmt.Errorf("internal field %q is not allowed", key)
				}
			case "tag", "ruletag", "outboundtag", "balancertag", "fallbacktag", "dialerproxy":
				if !opts.allowInternalPolicyMarker && isReservedClashTag(text) {
					return fmt.Errorf("reserved policy tag is not allowed")
				}
			case "inboundtag":
				if !opts.allowInternalPolicyMarker && anyListed(child, isReservedPolicyTag) {
					return fmt.Errorf("reserved policy tag in %q is not allowed", key)
				}
			case "selector", "subjectselector":
				if !opts.allowInternalPolicyMarker && anyListed(child, selectorItemHasReservedPolicyTag) {
					return fmt.Errorf("reserved policy tag in %q is not allowed", key)
				}
			case "masterkeylog":
				if child != nil && child != "" {
					return fmt.Errorf("client profiles cannot enable TLS key logging")
				}
			case "certificatefile", "keyfile":
				if child != nil && child != "" {
					return fmt.Errorf("client certificates must be embedded in the profile")
				}
			case "script":
				if child != nil && child != "" {
					return fmt.Errorf("client profiles cannot run Lua scripts")
				}
			case "webhook":
				if child != nil {
					return fmt.Errorf("client profiles cannot enable routing webhooks")
				}
			case "reverse":
				if opts.rejectReverse && child != nil {
					return fmt.Errorf("client profiles cannot enable reverse")
				}
			case "customsockopt":
				if field == "sockopt" {
					if values, _ := child.([]any); child != nil && (values == nil || len(values) != 0) {
						return fmt.Errorf("client profiles cannot use customSockopt")
					}
				}
			case "usesystemhosts":
				if child != nil && child != false {
					return fmt.Errorf("client profiles cannot enable useSystemHosts")
				}
			case "interface":
				if field == "sockopt" && child != nil && child != "" {
					return fmt.Errorf("client profiles cannot bind an interface")
				}
			case "tproxy":
				if field == "sockopt" && child != nil && child != "" && child != "off" {
					return fmt.Errorf("client profiles cannot enable tproxy")
				}
			case "nokerneltun":
				if !opts.allowKernelTunRewrite && child != nil && child != true {
					return fmt.Errorf("client profiles cannot enable kernel TUN")
				}
			case "sendthrough":
				if opts.rejectSendThrough && child != nil && child != "" {
					return fmt.Errorf("sendThrough is not allowed")
				}
			case "xdrivesettings":
				if child != nil {
					return fmt.Errorf("xdrive transport is not allowed")
				}
			case "echconfiglist":
				if child != nil {
					str, ok := child.(string)
					if !ok {
						return fmt.Errorf("invalid echConfigList")
					}
					if err := validateStaticECHConfigList(str); err != nil {
						return err
					}
				}
			case "network", "method":
				if strings.EqualFold(text, "unix") || strings.EqualFold(text, "xdrive") {
					return fmt.Errorf("unsupported transport protocol")
				}
				if field == "streamsettings" || field == "downloadsettings" {
					if child != nil {
						str, ok := child.(string)
						if !ok || !allowedClientTransports[strings.ToLower(str)] {
							return fmt.Errorf("unsupported client transport protocol")
						}
					}
				}
			case "address", "endpoint":
				if strings.HasPrefix(text, "/") || strings.HasPrefix(text, `\`) || strings.HasPrefix(text, "@") || strings.HasPrefix(strings.ToLower(text), "unix:") {
					return fmt.Errorf("unix domain socket paths are not allowed")
				}
			case "finalmask":
				if child != nil {
					maskObj, ok := child.(map[string]any)
					if !ok {
						return fmt.Errorf("invalid finalmask")
					}
					if err := validateFinalMaskObject(maskObj); err != nil {
						return err
					}
				}
			}

			// folded as Xray's JSON decoder matches names, so "addreſs" fills Address too.
			childField := ""
			if envFields[folded] {
				childField = folded
			}
			switch folded {
			case "streamsettings", "downloadsettings", "headers":
				childField = folded
			case "sockopt", "echsockopt":
				childField = "sockopt"
			default:
				if field == "hosts" {
					childField = field
				}
			}
			childOpts := opts
			childOpts.nested = true
			if err := validateClientPolicy(child, childField, childOpts); err != nil {
				return err
			}
		}
		if field == "" {
			var outbounds []any
			if rawOutbounds, ok := foldedValue(item, "outbounds").([]any); ok {
				outbounds = rawOutbounds
			}
			if opts.requireNoKernelTunTrue {
				checkOutboundKernelTun := func(ob map[string]any) error {
					proto, _ := foldedString(ob, "protocol")
					lower := strings.ToLower(proto)
					if lower != "wireguard" && lower != "amneziawg" {
						return nil
					}
					settings, ok := foldedValue(ob, "settings").(map[string]any)
					if !ok || foldedValue(settings, "nokerneltun") != true {
						return fmt.Errorf("wireguard outbounds must explicitly set noKernelTun: true")
					}
					return nil
				}
				if err := checkOutboundKernelTun(item); err != nil {
					return err
				}
				for _, rawOb := range outbounds {
					if ob, ok := rawOb.(map[string]any); ok {
						if err := checkOutboundKernelTun(ob); err != nil {
							return err
						}
					}
				}
			}
			if rawObs := foldedValue(item, "observatory"); rawObs != nil {
				obs, ok := rawObs.(map[string]any)
				if !ok {
					return fmt.Errorf("invalid observatory configuration")
				}
				if err := validateObservatorySection(obs, false, outbounds, opts.strictObservatoryWildcard); err != nil {
					return err
				}
			}
			if rawBurst := foldedValue(item, "burstobservatory"); rawBurst != nil {
				burstObs, ok := rawBurst.(map[string]any)
				if !ok {
					return fmt.Errorf("invalid burstObservatory configuration")
				}
				if err := validateObservatorySection(burstObs, true, outbounds, opts.strictObservatoryWildcard); err != nil {
					return err
				}
			}
		}
	case []any:
		for _, child := range item {
			if err := validateClientPolicy(child, field, opts); err != nil {
				return err
			}
		}
	case string:
		if externalGeodata(item) {
			return fmt.Errorf("external geodata files are not allowed")
		}
		if !envFields[field] {
			return nil
		}
		for _, part := range strings.Split(item, ",") {
			if strings.HasPrefix(strings.TrimSpace(part), "env:") {
				return fmt.Errorf("client profiles cannot read environment variables")
			}
		}
	}
	return nil
}

// strictInt parses a 32-bit decimal in its one spelling: no plus, leading zero, -0 or exponent.
func strictInt(s string) (int, bool) {
	v, err := strconv.ParseInt(s, 10, 32)
	return int(v), err == nil && strconv.FormatInt(v, 10) == s
}

func parseStrictJSONInt(raw any) (int, bool) {
	num, ok := raw.(json.Number)
	if !ok {
		return 0, false
	}
	return strictInt(num.String())
}

func outboundDialerTargets(ob map[string]any) ([]string, bool) {
	var targets []string
	if rawProxy := foldedValue(ob, "proxysettings"); rawProxy != nil {
		proxyObj, ok := rawProxy.(map[string]any)
		if !ok {
			return nil, true
		}
		if rawTag := foldedValue(proxyObj, "tag"); rawTag != nil {
			tag, ok := rawTag.(string)
			if !ok {
				return nil, true
			}
			if tag != "" {
				targets = append(targets, tag)
			}
		}
	}
	var malformed bool
	var walk func(v any, field string)
	walk = func(v any, field string) {
		if malformed {
			return
		}
		switch typed := v.(type) {
		case map[string]any:
			if field == "headers" {
				return
			}
			for key, child := range typed {
				folded := jsonKey(key)
				if folded == "dialerproxy" {
					if child != nil {
						tag, ok := child.(string)
						if !ok {
							malformed = true
							return
						}
						if tag != "" {
							targets = append(targets, tag)
						}
					}
					continue
				}
				nextField := ""
				if folded == "headers" {
					nextField = "headers"
				}
				walk(child, nextField)
			}
		case []any:
			for _, child := range typed {
				walk(child, field)
			}
		}
	}
	walk(ob, "")
	return targets, malformed
}

// selectorMatchesAnyTag reports whether a selector picks one of the sorted tags. Each part looks up the
// first tag it may pick, so a long provider list is not compared with every tag.
func selectorMatchesAnyTag(rawSelector any, tags []string) bool {
	return anyListed(rawSelector, func(sel string) bool {
		first, _ := slices.BinarySearch(tags, strings.TrimPrefix(sel, "elarni-exact:"))
		return first < len(tags) && observatorySelectorMatches(tags[first], sel)
	})
}

// Mirrors Rust compiler::CHECKED_KEYS so raw JSON elarniGroups profiles enforce identical
// canonical key casing across Go and Rust outside arbitrary headers/hosts maps.
var elarniGroupsCanonicalKeys = map[string]string{
	"address":             "address",
	"alpn":                "alpn",
	"balancertag":         "balancerTag",
	"balancers":           "balancers",
	"burstobservatory":    "burstObservatory",
	"connectivity":        "connectivity",
	"customsockopt":       "customSockopt",
	"dest":                "dest",
	"destination":         "destination",
	"dialerproxy":         "dialerProxy",
	"dns":                 "dns",
	"domainstrategy":      "domainStrategy",
	"downloadsettings":    "downloadSettings",
	"echconfiglist":       "echConfigList",
	"echsockopt":          "echSockopt",
	"endpoint":            "endpoint",
	"extra":               "extra",
	"fallbacktag":         "fallbackTag",
	"finalmask":           "finalmask",
	"flow":                "flow",
	"grpcsettings":        "grpcSettings",
	"headers":             "headers",
	"hosts":               "hosts",
	"httpmethod":          "httpMethod",
	"httpupgradesettings": "httpupgradeSettings",
	"inboundtag":          "inboundTag",
	"inbounds":            "inbounds",
	"interface":           "interface",
	"interval":            "interval",
	"ip":                  "ip",
	"method":              "method",
	"mux":                 "mux",
	"network":             "network",
	"nokerneltun":         "noKernelTun",
	"observatory":         "observatory",
	"outboundtag":         "outboundTag",
	"outbounds":           "outbounds",
	"peers":               "peers",
	"penetrate":           "penetrate",
	"pingconfig":          "pingConfig",
	"port":                "port",
	"ports":               "ports",
	"probeinterval":       "probeInterval",
	"probeurl":            "probeURL",
	"protocol":            "protocol",
	"proxysettings":       "proxySettings",
	"quicparams":          "quicParams",
	"realitysettings":     "realitySettings",
	"redirect":            "redirect",
	"reverse":             "reverse",
	"routing":             "routing",
	"ruletag":             "ruleTag",
	"rules":               "rules",
	"sampling":            "sampling",
	"script":              "script",
	"security":            "security",
	"selector":            "selector",
	"sendthrough":         "sendThrough",
	"servername":          "serverName",
	"servernames":         "serverNames",
	"servers":             "servers",
	"settings":            "settings",
	"skipfallback":        "skipFallback",
	"sockopt":             "sockopt",
	"splithttpsettings":   "splithttpSettings",
	"streamsettings":      "streamSettings",
	"subjectselector":     "subjectSelector",
	"systemlookup":        "systemLookup",
	"tag":                 "tag",
	"target":              "target",
	"targetstrategy":      "targetStrategy",
	"tcp":                 "tcp",
	"timeout":             "timeout",
	"tlssettings":         "tlsSettings",
	"tproxy":              "tproxy",
	"transportlayer":      "transportLayer",
	"type":                "type",
	"udp":                 "udp",
	"udphop":              "udpHop",
	"usesystemhosts":      "useSystemHosts",
	"users":               "users",
	"vnext":               "vnext",
	"wssettings":          "wsSettings",
	"xdrivesettings":      "xdriveSettings",
	"xhttpsettings":       "xhttpSettings",
}

// validateNoForgedCapabilitiesOrNestedGroups refuses what only the apps may write wherever it stands, but for the marker of a
// compiled configuration, and elarniGroups below the top level.
func validateNoForgedCapabilitiesOrNestedGroups(value any, field string, opts clientPolicyOptions) error {
	nested := opts
	nested.nested = true
	switch item := value.(type) {
	case map[string]any:
		if field == "headers" {
			return nil
		}
		for key, child := range item {
			folded := jsonKey(key)
			if !opts.nested && (key == "remarks" || opts.ignoreTopLevelInbounds && folded == "inbounds") {
				continue
			}
			if isInternalPolicyKey(folded) && (opts.nested || !opts.allowInternalPolicyMarker || folded != "elarnipolicy") {
				return fmt.Errorf("%w: internal policy field is not allowed", ErrInvalidElarniGroups)
			}
			if folded == "elarnigroups" && (opts.nested || key != "elarniGroups") {
				return fmt.Errorf("%w: invalid elarniGroups placement or casing", ErrInvalidElarniGroups)
			}
			nextField := ""
			if folded == "headers" {
				nextField = "headers"
			}
			if err := validateNoForgedCapabilitiesOrNestedGroups(child, nextField, nested); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range item {
			if err := validateNoForgedCapabilitiesOrNestedGroups(child, field, nested); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateCanonicalElarniGroupProfileKeys(value any, inArbitrary bool) error {
	switch item := value.(type) {
	case map[string]any:
		for key, child := range item {
			folded := jsonKey(key)
			if !inArbitrary {
				if canonical, checked := elarniGroupsCanonicalKeys[folded]; checked && key != canonical {
					return fmt.Errorf("%w: miscased profile key", ErrInvalidElarniGroups)
				}
			}
			childArbitrary := inArbitrary || folded == "headers" || folded == "hosts"
			if err := validateCanonicalElarniGroupProfileKeys(child, childArbitrary); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range item {
			if err := validateCanonicalElarniGroupProfileKeys(child, inArbitrary); err != nil {
				return err
			}
		}
	}
	return nil
}

// validateElarniGroups gates and validates provider-local elarniGroups DTOs consistently across
// raw JSON imports, Clash YAML imports, and startup/restore checks (Plan §3.7 F7).
func validateElarniGroups(rawGroups any, root map[string]any, policyGroupImportVersion int) error {
	if err := validateCanonicalElarniGroupProfileKeys(root, false); err != nil {
		return err
	}
	groups, ok := rawGroups.([]any)
	if !ok || len(groups) > maxClashGroups {
		return fmt.Errorf("%w: invalid elarniGroups array", ErrInvalidElarniGroups)
	}
	rawOutbounds, hasOutbounds := root["outbounds"]
	if len(groups) == 0 {
		if hasOutbounds {
			if outbounds, ok := rawOutbounds.([]any); ok {
				for _, rawOb := range outbounds {
					if ob, ok := rawOb.(map[string]any); ok {
						if tag, ok := ob["tag"].(string); ok && isReservedClashTag(tag) {
							return fmt.Errorf("%w: reserved outbound tag", ErrInvalidElarniGroups)
						}
					}
				}
			}
		}
		return nil
	}
	outbounds, ok := rawOutbounds.([]any)
	if !ok || len(outbounds) == 0 || len(outbounds) > maxClashGroups {
		return fmt.Errorf("%w: invalid outbounds for elarniGroups", ErrInvalidElarniGroups)
	}
	outboundByTag := make(map[string]map[string]any, len(outbounds))
	outboundProto := make(map[string]string, len(outbounds))
	for _, rawOb := range outbounds {
		ob, ok := rawOb.(map[string]any)
		if !ok {
			return fmt.Errorf("%w: invalid outbound object", ErrInvalidElarniGroups)
		}
		tag, ok := ob["tag"].(string)
		if !ok || tag == "" || len(tag) > 256 || strings.IndexFunc(tag, unicode.IsControl) >= 0 || isReservedClashTag(tag) {
			return fmt.Errorf("%w: outbound missing valid tag", ErrInvalidElarniGroups)
		}
		if _, dup := outboundByTag[tag]; dup {
			return fmt.Errorf("%w: duplicate outbound tag", ErrInvalidElarniGroups)
		}
		proto, ok := ob["protocol"].(string)
		if !ok || proto == "" {
			return fmt.Errorf("%w: outbound missing protocol", ErrInvalidElarniGroups)
		}
		outboundByTag[tag] = ob
		outboundProto[tag] = strings.ToLower(proto)
	}

	groupTypes := make(map[string]string, len(groups))
	groupOptions := make(map[string][]string, len(groups))
	autoGroups := map[string]bool{}
	for _, rawGroup := range groups {
		obj, ok := rawGroup.(map[string]any)
		if !ok {
			return fmt.Errorf("%w: group entry must be an object", ErrInvalidElarniGroups)
		}
		for key := range obj {
			switch key {
			case "name", "type", "options", "selected", "intervalSeconds", "toleranceMs":
			default:
				return fmt.Errorf("%w: unsupported elarniGroups field", ErrInvalidElarniGroups)
			}
		}
		name, ok := obj["name"].(string)
		if !ok || name == "" || len(name) > 256 || strings.IndexFunc(name, unicode.IsControl) >= 0 || isReservedClashTag(name) {
			return fmt.Errorf("%w: invalid group name", ErrInvalidElarniGroups)
		}
		if _, dup := groupTypes[name]; dup {
			return fmt.Errorf("%w: duplicate group name", ErrInvalidElarniGroups)
		}
		if _, exists := outboundByTag[name]; !exists {
			return fmt.Errorf("%w: group missing placeholder outbound", ErrInvalidElarniGroups)
		}
		kind, ok := obj["type"].(string)
		if !ok {
			return fmt.Errorf("%w: invalid group type", ErrInvalidElarniGroups)
		}
		switch kind {
		case "select":
		case "fallback", "url-test":
			if policyGroupImportVersion != PolicyGroupImportV1 {
				return fmt.Errorf("%w: unsupported Clash group type", ErrInvalidElarniGroups)
			}
			autoGroups[name] = true
		default:
			return fmt.Errorf("%w: unsupported Clash group type", ErrInvalidElarniGroups)
		}
		rawOpts, ok := obj["options"].([]any)
		if !ok || len(rawOpts) == 0 || len(rawOpts) > maxClashGroupOptions {
			return fmt.Errorf("%w: invalid group options", ErrInvalidElarniGroups)
		}
		options := make([]string, 0, len(rawOpts))
		for _, item := range rawOpts {
			opt, ok := item.(string)
			if !ok || opt == "" || len(opt) > 256 || strings.IndexFunc(opt, unicode.IsControl) >= 0 || isReservedClashTag(opt) {
				return fmt.Errorf("%w: invalid group option", ErrInvalidElarniGroups)
			}
			if _, exists := outboundByTag[opt]; !exists {
				return fmt.Errorf("%w: group option refers to missing outbound", ErrInvalidElarniGroups)
			}
			options = append(options, opt)
		}
		selectedVal, hasSelected := obj["selected"]
		intervalVal, hasInterval := obj["intervalSeconds"]
		toleranceVal, hasTolerance := obj["toleranceMs"]
		if kind == "select" {
			if hasInterval || hasTolerance {
				return fmt.Errorf("%w: select group does not allow automatic fields", ErrInvalidElarniGroups)
			}
			selected, ok := selectedVal.(string)
			if !hasSelected || !ok || selected == "" || !slices.Contains(options, selected) {
				return fmt.Errorf("%w: select group requires valid selected member", ErrInvalidElarniGroups)
			}
		} else {
			if hasSelected {
				return fmt.Errorf("%w: automatic group does not allow selected", ErrInvalidElarniGroups)
			}
			if hasInterval {
				interval, ok := parseStrictJSONInt(intervalVal)
				if !ok || interval < minClashGroupIntervalSeconds || interval > maxClashGroupIntervalSeconds {
					return fmt.Errorf("%w: invalid intervalSeconds", ErrInvalidElarniGroups)
				}
			}
			if hasTolerance {
				if kind != "url-test" {
					return fmt.Errorf("%w: toleranceMs is only allowed on url-test groups", ErrInvalidElarniGroups)
				}
				tolerance, ok := parseStrictJSONInt(toleranceVal)
				if !ok || tolerance < 0 || tolerance > maxClashGroupToleranceMs {
					return fmt.Errorf("%w: invalid toleranceMs", ErrInvalidElarniGroups)
				}
			}
		}
		groupTypes[name] = kind
		groupOptions[name] = options
	}

	if err := validateClashGroupCycles(groupOptions); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidElarniGroups, err)
	}

	unchained := map[string]bool{} // members read already: one may stand in every group
	for name := range autoGroups {
		if outboundProto[name] != "blackhole" {
			return fmt.Errorf("%w: automatic group placeholder must be blackhole", ErrInvalidElarniGroups)
		}
		seen := map[string]bool{}
		for _, opt := range groupOptions[name] {
			if seen[opt] {
				return fmt.Errorf("%w: duplicate option in automatic group", ErrInvalidElarniGroups)
			}
			seen[opt] = true
			if _, isGroup := groupTypes[opt]; isGroup {
				return fmt.Errorf("%w: automatic group cannot nest another group", ErrInvalidElarniGroups)
			}
			if opt == "DIRECT" || opt == "REJECT" || opt == "REJECT-DROP" || !clientProxyProtocols[outboundProto[opt]] {
				return fmt.Errorf("%w: automatic group allows only terminal client proxies", ErrInvalidElarniGroups)
			}
			if unchained[opt] {
				continue
			}
			if targets, malformed := outboundDialerTargets(outboundByTag[opt]); malformed || len(targets) > 0 {
				return fmt.Errorf("%w: automatic group member cannot chain via dialerProxy", ErrInvalidElarniGroups)
			}
			unchained[opt] = true
		}
	}

	if len(autoGroups) > 0 {
		// Backwards from the automatic groups: each group is followed once, however deep the groups nest.
		namedIn := map[string][]string{}
		for name, options := range groupOptions {
			for _, opt := range options {
				if _, isGroup := groupTypes[opt]; isGroup {
					namedIn[opt] = append(namedIn[opt], name)
				}
			}
		}
		autoReaching := maps.Clone(autoGroups)
		pending := slices.Collect(maps.Keys(autoGroups))
		for len(pending) > 0 {
			name := pending[len(pending)-1]
			pending = pending[:len(pending)-1]
			for _, outer := range namedIn[name] {
				if !autoReaching[outer] {
					autoReaching[outer] = true
					pending = append(pending, outer)
				}
			}
		}
		autoTags := slices.Sorted(maps.Keys(autoReaching))
		for _, ob := range outboundByTag {
			targets, malformed := outboundDialerTargets(ob)
			if malformed {
				return fmt.Errorf("%w: malformed dialerProxy", ErrInvalidElarniGroups)
			}
			for _, target := range targets {
				if autoReaching[target] {
					return fmt.Errorf("%w: outbound dialerProxy cannot target automatic group", ErrInvalidElarniGroups)
				}
			}
		}
		if routing, ok := foldedValue(root, "routing").(map[string]any); ok {
			if balancers, ok := foldedValue(routing, "balancers").([]any); ok {
				for _, rawBal := range balancers {
					bal, ok := rawBal.(map[string]any)
					if !ok {
						continue
					}
					if fb, ok := foldedString(bal, "fallbacktag"); ok && autoReaching[fb] {
						return fmt.Errorf("%w: balancer fallbackTag cannot target automatic group", ErrInvalidElarniGroups)
					}
					if selectorMatchesAnyTag(foldedValue(bal, "selector"), autoTags) {
						return fmt.Errorf("%w: balancer selector cannot match automatic group", ErrInvalidElarniGroups)
					}
				}
			}
		}
		for _, sectionKey := range []string{"observatory", "burstobservatory"} {
			if section, ok := foldedValue(root, sectionKey).(map[string]any); ok {
				if selectorMatchesAnyTag(foldedValue(section, "subjectselector"), autoTags) {
					return fmt.Errorf("%w: observatory subjectSelector cannot match automatic group", ErrInvalidElarniGroups)
				}
			}
		}
	}
	return nil
}
