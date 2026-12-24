package share

import (
	"bytes"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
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
	val, err := decodeStrictJSONValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("unexpected trailing JSON token")
	}
	return val, nil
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
	type frame struct {
		isObject  bool
		expectKey bool
		ignored   bool
		nextIgn   bool
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	stack := make([]frame, 0, 16)
	for {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		inIgnored := len(stack) > 0 && stack[len(stack)-1].ignored
		if delim, ok := tok.(json.Delim); ok {
			switch delim {
			case '{', '[':
				if len(stack) >= maxJSONRawScanDepth {
					return false
				}
				childIgnored := inIgnored
				if len(stack) > 0 {
					top := &stack[len(stack)-1]
					if top.isObject && !top.expectKey {
						childIgnored = childIgnored || top.nextIgn
						top.nextIgn = false
						top.expectKey = true
					}
				}
				stack = append(stack, frame{
					isObject:  delim == '{',
					expectKey: delim == '{',
					ignored:   childIgnored,
				})
			case '}', ']':
				if len(stack) == 0 {
					return false
				}
				stack = stack[:len(stack)-1]
			}
			continue
		}
		if len(stack) > 0 {
			top := &stack[len(stack)-1]
			if top.isObject {
				if top.expectKey {
					key, ok := tok.(string)
					if !ok {
						return false
					}
					folded := jsonKey(key)
					if !top.ignored && (folded == "elarnigroups" || isInternalPolicyKey(folded)) {
						return true
					}
					top.nextIgn = folded == "headers" || (len(stack) == 1 && folded == "inbounds")
					top.expectKey = false
				} else {
					top.nextIgn = false
					top.expectKey = true
				}
			}
		}
	}
}

func selectorItemHasReservedPolicyTag(selector string) bool {
	if len(selector) >= len(exactSelectorPrefix) && strings.EqualFold(selector[:len(exactSelectorPrefix)], exactSelectorPrefix) {
		selector = selector[len(exactSelectorPrefix):]
	}
	return isReservedPolicyTag(selector)
}

func stringListHasReservedPolicyTag(val any) bool {
	switch list := val.(type) {
	case string:
		for _, part := range strings.Split(list, ",") {
			if isReservedPolicyTag(part) {
				return true
			}
		}
	case []any:
		for _, item := range list {
			if s, ok := item.(string); ok && isReservedPolicyTag(s) {
				return true
			}
		}
	}
	return false
}

func selectorHasReservedPolicyTag(val any) bool {
	switch sel := val.(type) {
	case string:
		for _, part := range strings.Split(sel, ",") {
			if selectorItemHasReservedPolicyTag(part) {
				return true
			}
		}
	case []any:
		for _, item := range sel {
			if s, ok := item.(string); ok && selectorItemHasReservedPolicyTag(s) {
				return true
			}
		}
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

type providerPolicyLists struct {
	SafeTCPFinalMasks       []string `json:"safeTcpFinalMasks"`
	SafeUDPFinalMasks       []string `json:"safeUdpFinalMasks"`
	AllowedClientTransports []string `json:"allowedClientTransports"`
	ClientProxyProtocols    []string `json:"clientProxyProtocols"`
	EnvFields               []string `json:"envFields"`
}

type parsedProviderPolicyLists struct {
	safeTCPFinalMasks       map[string]bool
	safeUDPFinalMasks       map[string]bool
	allowedClientTransports map[string]bool
	clientProxyProtocols    map[string]bool
	envFields               map[string]bool
}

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
	lists, err := parseProviderPolicyLists(providerPolicyListsJSON)
	if err != nil {
		panic(fmt.Sprintf("invalid embedded provider_policy_lists.json: %v", err))
	}
	safeTCPFinalMasks = lists.safeTCPFinalMasks
	safeUDPFinalMasks = lists.safeUDPFinalMasks
	allowedClientTransports = lists.allowedClientTransports
	clientProxyProtocols = lists.clientProxyProtocols
	envFields = lists.envFields
}

func parseProviderPolicyLists(raw []byte) (parsedProviderPolicyLists, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var lists providerPolicyLists
	if err := dec.Decode(&lists); err != nil {
		return parsedProviderPolicyLists{}, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return parsedProviderPolicyLists{}, fmt.Errorf("unexpected trailing JSON token")
	}
	buildSet := func(name string, items []string) (map[string]bool, error) {
		if len(items) == 0 {
			return nil, fmt.Errorf("%s must not be empty", name)
		}
		set := make(map[string]bool, len(items))
		for _, item := range items {
			if set[item] {
				return nil, fmt.Errorf("%s contains duplicate entry %q", name, item)
			}
			if item != strings.ToLower(item) {
				return nil, fmt.Errorf("%s contains non-lowercase entry %q", name, item)
			}
			set[item] = true
		}
		return set, nil
	}
	var out parsedProviderPolicyLists
	var err error
	if out.safeTCPFinalMasks, err = buildSet("safeTcpFinalMasks", lists.SafeTCPFinalMasks); err != nil {
		return parsedProviderPolicyLists{}, err
	}
	if out.safeUDPFinalMasks, err = buildSet("safeUdpFinalMasks", lists.SafeUDPFinalMasks); err != nil {
		return parsedProviderPolicyLists{}, err
	}
	if out.allowedClientTransports, err = buildSet("allowedClientTransports", lists.AllowedClientTransports); err != nil {
		return parsedProviderPolicyLists{}, err
	}
	if out.clientProxyProtocols, err = buildSet("clientProxyProtocols", lists.ClientProxyProtocols); err != nil {
		return parsedProviderPolicyLists{}, err
	}
	if out.envFields, err = buildSet("envFields", lists.EnvFields); err != nil {
		return parsedProviderPolicyLists{}, err
	}
	return out, nil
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
	for i := 0; i < len(text); i++ {
		c := text[i]
		isB64 := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '='
		if !isB64 {
			return fmt.Errorf("echConfigList must be a static base64 ECHConfigList")
		}
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(text)
	if err != nil || len(decoded) < 6 || len(decoded) > 65537 {
		return fmt.Errorf("echConfigList must be a static base64 ECHConfigList")
	}
	listLen := int(binary.BigEndian.Uint16(decoded[:2]))
	if listLen < 4 || listLen != len(decoded)-2 {
		return fmt.Errorf("echConfigList has invalid list length")
	}
	offset := 2
	entries := 0
	for offset < len(decoded) {
		if offset+4 > len(decoded) {
			return fmt.Errorf("echConfigList has truncated entry header")
		}
		version := binary.BigEndian.Uint16(decoded[offset : offset+2])
		entryLen := int(binary.BigEndian.Uint16(decoded[offset+2 : offset+4]))
		offset += 4
		if version == 0 || entryLen == 0 || offset+entryLen > len(decoded) {
			return fmt.Errorf("echConfigList has invalid entry")
		}
		if version == 0xfe0d {
			if err := validateECHConfigContentsV13(decoded[offset : offset+entryLen]); err != nil {
				return err
			}
		}
		offset += entryLen
		entries++
	}
	if entries == 0 {
		return fmt.Errorf("echConfigList contains no entries")
	}
	return nil
}

// validateECHConfigContentsV13 checks the length-prefixed wire fields of an RFC 9460 / draft-13+
// (version 0xfe0d) ECHConfigContents payload.
func validateECHConfigContentsV13(contents []byte) error {
	// config_id(1) + kem_id(2) + pk_len(2)
	if len(contents) < 5 {
		return fmt.Errorf("echConfigList entry is truncated")
	}
	off := 3
	pkLen := int(binary.BigEndian.Uint16(contents[off : off+2]))
	off += 2
	if pkLen == 0 || off+pkLen+2 > len(contents) {
		return fmt.Errorf("echConfigList has invalid public key length")
	}
	off += pkLen
	csLen := int(binary.BigEndian.Uint16(contents[off : off+2]))
	off += 2
	if csLen < 4 || csLen%4 != 0 || off+csLen+2 > len(contents) {
		return fmt.Errorf("echConfigList has invalid cipher suites")
	}
	off += csLen
	// maximum_name_length(1) + public_name_len(1)
	off++
	nameLen := int(contents[off])
	off++
	if nameLen == 0 || off+nameLen+2 > len(contents) {
		return fmt.Errorf("echConfigList has invalid public name")
	}
	off += nameLen
	extLen := int(binary.BigEndian.Uint16(contents[off : off+2]))
	off += 2
	if off+extLen != len(contents) {
		return fmt.Errorf("echConfigList has invalid extensions length")
	}
	return nil
}

func validateFinalMaskObject(mask map[string]any) error {
	for key, val := range mask {
		folded := jsonKey(key)
		switch folded {
		case "tcp":
			if val == nil {
				continue
			}
			items, ok := val.([]any)
			if !ok {
				return fmt.Errorf("invalid finalmask tcp list")
			}
			for _, item := range items {
				obj, ok := item.(map[string]any)
				if !ok {
					return fmt.Errorf("invalid finalmask tcp entry")
				}
				maskType, ok := foldedString(obj, "type")
				if !ok || !safeTCPFinalMasks[strings.ToLower(maskType)] {
					return fmt.Errorf("unsupported finalmask tcp type")
				}
			}
		case "udp":
			if val == nil {
				continue
			}
			items, ok := val.([]any)
			if !ok {
				return fmt.Errorf("invalid finalmask udp list")
			}
			for _, item := range items {
				obj, ok := item.(map[string]any)
				if !ok {
					return fmt.Errorf("invalid finalmask udp entry")
				}
				maskType, ok := foldedString(obj, "type")
				lower := strings.ToLower(maskType)
				if !ok || !safeUDPFinalMasks[lower] {
					return fmt.Errorf("unsupported finalmask udp type")
				}
				if lower == "noise" {
					if settings, ok := foldedValue(obj, "settings").(map[string]any); ok {
						if script := foldedValue(settings, "script"); script != nil && script != "" {
							return fmt.Errorf("finalmask noise script is unsupported")
						}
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
	var val uint64
	for i := 0; i < len(digits); i++ {
		c := digits[i]
		var d uint64
		switch {
		case c >= '0' && c <= '9':
			d = uint64(c - '0')
		case base == 16 && c >= 'a' && c <= 'f':
			d = uint64(c-'a') + 10
		case base == 16 && c >= 'A' && c <= 'F':
			d = uint64(c-'A') + 10
		default:
			return 0, false
		}
		if d >= uint64(base) {
			return 0, false
		}
		if val > (math.MaxUint32-d)/uint64(base) {
			return 0, false
		}
		val = val*uint64(base) + d
	}
	return val, true
}

// looksLikeNumericIPv4LastLabel reports whether the final label of a hostname triggers the
// WHATWG URL IPv4 parser ("ends in a number" check: all ASCII digits, or 0x/0X hex prefix).
func looksLikeNumericIPv4LastLabel(label string) bool {
	if label == "" {
		return false
	}
	if strings.HasPrefix(label, "0x") || strings.HasPrefix(label, "0X") {
		for i := 2; i < len(label); i++ {
			c := label[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
		return true
	}
	for i := 0; i < len(label); i++ {
		if label[i] < '0' || label[i] > '9' {
			return false
		}
	}
	return true
}

// parseWHATWGIPv4Host parses decimal/hex/octal/shorthand IPv4 hosts (e.g. 2130706433, 0x7f.1,
// 0177.0.0.1) to match Rust url::Url normalization. Returns (addr, isIPv4Candidate, valid).
func parseWHATWGIPv4Host(host string) (netip.Addr, bool, bool) {
	parts := strings.Split(host, ".")
	if len(parts) == 0 {
		return netip.Addr{}, false, false
	}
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
	if shift == 32 && nums[len(nums)-1] > math.MaxUint32 {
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
		if allowZero {
			return 0, nil
		}
		return 0, fmt.Errorf("observatory duration must be positive")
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
			case "elarnigroups":
				if opts.allowInternalPolicyMarker || opts.nested || key != "elarniGroups" {
					return fmt.Errorf("%w: invalid elarniGroups placement or casing", ErrInvalidElarniGroups)
				}
			case "elarnirulesets":
				if opts.ignoreTopLevelInbounds || opts.nested {
					return fmt.Errorf("internal field %q is not allowed", key)
				}
			case "tag", "ruletag", "outboundtag", "balancertag", "fallbacktag", "dialerproxy":
				if !opts.allowInternalPolicyMarker && isReservedClashTag(text) {
					return fmt.Errorf("reserved policy tag is not allowed")
				}
			case "inboundtag":
				if !opts.allowInternalPolicyMarker && stringListHasReservedPolicyTag(child) {
					return fmt.Errorf("reserved policy tag in %q is not allowed", key)
				}
			case "selector", "subjectselector":
				if !opts.allowInternalPolicyMarker && selectorHasReservedPolicyTag(child) {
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

			childField := envField(key)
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

func parseStrictJSONInt(raw any) (int, bool) {
	num, ok := raw.(json.Number)
	if !ok {
		return 0, false
	}
	s := num.String()
	if s == "" {
		return 0, false
	}
	start := 0
	if s[0] == '-' {
		start = 1
		if len(s) == 1 || s[1] == '0' {
			return 0, false
		}
	}
	if len(s)-start > 1 && s[start] == '0' {
		return 0, false
	}
	for i := start; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	val, err := strconv.ParseInt(s, 10, 32)
	if err != nil {
		return 0, false
	}
	return int(val), true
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
	check := func(sel string) bool {
		first, _ := slices.BinarySearch(tags, strings.TrimPrefix(sel, "elarni-exact:"))
		return first < len(tags) && observatorySelectorMatches(tags[first], sel)
	}
	switch sel := rawSelector.(type) {
	case string:
		for _, part := range strings.Split(sel, ",") {
			if check(part) {
				return true
			}
		}
	case []any:
		for _, item := range sel {
			if s, ok := item.(string); ok && check(s) {
				return true
			}
		}
	}
	return false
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
		seen := make(map[string]bool, len(item))
		for key, child := range item {
			folded := jsonKey(key)
			if seen[folded] || (!isASCII(key) && isASCII(folded)) {
				return fmt.Errorf("%w: ambiguous profile key", ErrInvalidElarniGroups)
			}
			seen[folded] = true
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
	if policyGroupImportVersion != PolicyGroupImportDisabled && policyGroupImportVersion != PolicyGroupImportV1 {
		return fmt.Errorf("%w: %d", ErrUnsupportedPolicyGroupImport, policyGroupImportVersion)
	}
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
