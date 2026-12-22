package share

import (
	"bytes"
	"encoding/json"
	"math"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/xtls/xray-core/transport/internet/finalmask/xdns"
	"golang.org/x/net/idna"
)

// The stable categories of an XDNS candidate refusal. elarni-domain emits the same strings;
// testdata/xdns_cases.json pins both.
const (
	xdnsCategoryJSON      = "json"
	xdnsCategoryGraph     = "graph"
	xdnsCategoryProtocol  = "protocol"
	xdnsCategoryTransport = "transport"
	xdnsCategoryTLS       = "tls"
	xdnsCategoryDomain    = "domain"
	xdnsCategoryMask      = "mask"
	xdnsCategoryCapacity  = "capacity"
	xdnsCategoryResolver  = "resolver"
	xdnsCategoryAddress   = "address"
	xdnsCategoryPolicy    = "policy"
)

// xdnsRefusal says why a profile is outside the grammar. Detail names a field class and never
// holds a name, an address, an ID or other input text.
type xdnsRefusal struct {
	Category string
	Detail   string
}

func (r *xdnsRefusal) Error() string {
	return "XDNS profile refused (" + r.Category + "): " + r.Detail
}

func xdnsRefuse(category, detail string) error {
	return &xdnsRefusal{Category: category, Detail: detail}
}

const (
	xdnsMinCapacity  = 64 // decoded bytes one question must carry
	xdnsMaxQuestions = 32 // questions one mKCP segment may take
)

// validateXDNSCandidate is the closed provider grammar for one XDNS client profile: a full
// profile object or one bare outbound, which is wrapped as import wraps it. Nothing in
// production calls it; every entry point still refuses the XDNS mask (client_policy.go).
//
// The first failure wins, in this order, which the case corpus pins: json; graph; then, on the
// XDNS outbound, protocol, transport, tls, domain, mask, capacity and resolver; address for the
// server and the resolvers; and policy for the rest of the profile.
func validateXDNSCandidate(raw []byte) error {
	// The client policy reads the profile as every entry point decodes it. The grammar reads a
	// second decode that keeps number literals, so it can tell 53 from 53.0.
	// Go's decoder would read an invalid byte as U+FFFD instead of failing.
	if !utf8.Valid(raw) {
		return xdnsRefuse(xdnsCategoryJSON, "not valid UTF-8")
	}
	plain, err := decodeStrictJSON(raw)
	if err != nil {
		return xdnsRefuse(xdnsCategoryJSON, "not strict JSON")
	}
	literal := json.NewDecoder(bytes.NewReader(raw))
	literal.UseNumber()
	value, err := decodeStrictJSONFrom(literal)
	if err != nil {
		return xdnsRefuse(xdnsCategoryJSON, "not strict JSON")
	}
	root, outbounds, err := xdnsProfile(value)
	if err != nil {
		return err
	}
	rest, restOutbounds, err := xdnsProfile(plain)
	if err != nil {
		return err
	}
	if err := xdnsGraph(root, outbounds); err != nil {
		return err
	}
	outbound := outbounds[0]
	server, err := xdnsServer(outbound)
	if err != nil {
		return err
	}
	stream, _ := outbound["streamSettings"].(map[string]any)
	mtu, err := xdnsTransport(stream)
	if err != nil {
		return err
	}
	if err := xdnsTLS(stream); err != nil {
		return err
	}
	resolvers, err := xdnsMask(stream["finalmask"], mtu)
	if err != nil {
		return err
	}
	if server.IsValid() && !xdnsPublicAddress(server) {
		return xdnsRefuse(xdnsCategoryAddress, "server address is not public")
	}
	for _, resolver := range resolvers {
		if !xdnsPublicAddress(resolver) {
			return xdnsRefuse(xdnsCategoryAddress, "resolver address is not public")
		}
	}
	restStream, _ := restOutbounds[0]["streamSettings"].(map[string]any)
	delete(restStream, "finalmask")
	// The client policy skips provider inbounds, remarks and header maps; the mask is refused there too.
	if xdnsMaskWithin(rest) {
		return xdnsRefuse(xdnsCategoryPolicy, "XDNS mask outside the first outbound")
	}
	if validateClientPolicy(rest, "", clientPolicyOptions{ignoreTopLevelInbounds: true}) != nil {
		return xdnsRefuse(xdnsCategoryPolicy, "the rest of the profile fails the client policy")
	}
	return nil
}

// xdnsProfile returns a decoded input as a profile, wrapping a bare outbound as import wraps
// it, and the profile's outbound objects.
func xdnsProfile(value any) (map[string]any, []map[string]any, error) {
	root, ok := value.(map[string]any)
	if !ok {
		return nil, nil, xdnsRefuse(xdnsCategoryJSON, "not an object")
	}
	if _, bare := root["protocol"]; bare {
		root = map[string]any{"outbounds": []any{root}}
	}
	var outbounds []map[string]any
	if rawOutbounds, present := root["outbounds"]; present {
		items, ok := rawOutbounds.([]any)
		if !ok {
			return nil, nil, xdnsRefuse(xdnsCategoryJSON, "outbounds is not an array")
		}
		for _, item := range items {
			outbound, ok := item.(map[string]any)
			if !ok {
				return nil, nil, xdnsRefuse(xdnsCategoryJSON, "outbounds entry is not an object")
			}
			outbounds = append(outbounds, outbound)
		}
	}
	return root, outbounds, nil
}

// xdnsCarrier reports an outbound whose stream FinalMask lists a UDP mask of type xdns, under
// keys and a type in any case, as Xray reads them.
func xdnsCarrier(outbound map[string]any) bool {
	stream, _ := foldedValue(outbound, "streamsettings").(map[string]any)
	mask, _ := foldedValue(stream, "finalmask").(map[string]any)
	return xdnsMaskType(mask)
}

// XDNSCarrierTags reads a client configuration for its running core: for the tag of each outbound,
// "" for one without a tag, whether an outbound under it is an XDNS carrier (xdnsCarrier).
func XDNSCarrierTags(configJSON []byte) (map[string]bool, error) {
	value, err := decodeStrictJSON(configJSON)
	if err != nil {
		return nil, err
	}
	root, _ := value.(map[string]any)
	outbounds, _ := foldedValue(root, "outbounds").([]any)
	tags := map[string]bool{}
	for _, item := range outbounds {
		outbound, _ := item.(map[string]any)
		tag, _ := foldedString(outbound, "tag")
		tags[tag] = tags[tag] || xdnsCarrier(outbound)
	}
	return tags, nil
}

func xdnsMaskType(mask map[string]any) bool {
	udp, _ := foldedValue(mask, "udp").([]any)
	for _, item := range udp {
		if entry, ok := item.(map[string]any); ok {
			if kind, ok := foldedString(entry, "type"); ok && strings.EqualFold(kind, "xdns") {
				return true
			}
		}
	}
	return false
}

// xdnsMaskWithin reports an XDNS mask in a FinalMask anywhere under value.
func xdnsMaskWithin(value any) bool {
	switch item := value.(type) {
	case map[string]any:
		for key, child := range item {
			if mask, ok := child.(map[string]any); ok && jsonKey(key) == "finalmask" && xdnsMaskType(mask) {
				return true
			}
			if xdnsMaskWithin(child) {
				return true
			}
		}
	case []any:
		for _, child := range item {
			if xdnsMaskWithin(child) {
				return true
			}
		}
	}
	return false
}

// xdnsGraph checks the profile around the XDNS outbound: it is the first outbound and the only
// carrier, the others only send direct, block or answer DNS, and nothing chains to it, balances
// over it or probes it.
func xdnsGraph(root map[string]any, outbounds []map[string]any) error {
	carriers := 0
	for _, outbound := range outbounds {
		if xdnsCarrier(outbound) {
			carriers++
		}
	}
	if carriers != 1 || !xdnsCarrier(outbounds[0]) {
		return xdnsRefuse(xdnsCategoryGraph, "the first outbound must be the only XDNS outbound")
	}
	tag, _ := outbounds[0]["tag"].(string)
	for _, outbound := range outbounds[1:] {
		switch outbound["protocol"] {
		case "freedom", "blackhole", "dns":
		default:
			return xdnsRefuse(xdnsCategoryGraph, "another outbound is not freedom, blackhole or dns")
		}
		if xdnsRefersTo(outbound, tag) {
			return xdnsRefuse(xdnsCategoryGraph, "another outbound refers to the XDNS outbound")
		}
	}
	// Anywhere else too, the XDNS outbound itself and the inbounds included.
	if tag != "" && xdnsRefersTo(root, tag) {
		return xdnsRefuse(xdnsCategoryGraph, "the profile refers to the XDNS outbound")
	}
	routing, _ := foldedValue(root, "routing").(map[string]any)
	balancers, _ := foldedValue(routing, "balancers").([]any)
	for _, item := range balancers {
		balancer, _ := item.(map[string]any)
		// Xray reads a selector as a list or as one comma-separated string (conf.StringList).
		selectors, _ := foldedValue(balancer, "selector").([]any)
		if text, ok := foldedValue(balancer, "selector").(string); ok {
			for _, part := range strings.Split(text, ",") {
				selectors = append(selectors, part)
			}
		}
		for _, selector := range selectors {
			if text, ok := selector.(string); ok && observatorySelectorMatches(tag, text) {
				return xdnsRefuse(xdnsCategoryGraph, "a balancer selects the XDNS outbound")
			}
		}
	}
	for key := range root {
		if folded := jsonKey(key); folded == "observatory" || folded == "burstobservatory" {
			return xdnsRefuse(xdnsCategoryGraph, "observatory is present")
		}
	}
	return nil
}

// xdnsRefersTo reports a proxySettings tag, sendThrough or dialerProxy under value equal to tag.
func xdnsRefersTo(value any, tag string) bool {
	switch item := value.(type) {
	case map[string]any:
		for key, child := range item {
			name, isText := child.(string)
			switch jsonKey(key) {
			case "proxysettings":
				settings, _ := child.(map[string]any)
				name, isText = foldedString(settings, "tag")
			case "sendthrough", "dialerproxy":
			default:
				isText = false
			}
			if (isText && name == tag) || xdnsRefersTo(child, tag) {
				return true
			}
		}
	case []any:
		for _, child := range item {
			if xdnsRefersTo(child, tag) {
				return true
			}
		}
	}
	return false
}

// xdnsOnlyKeys reports that obj has no key outside allowed, in the exact spelling.
func xdnsOnlyKeys(obj map[string]any, allowed ...string) bool {
	for key := range obj {
		found := false
		for _, name := range allowed {
			found = found || key == name
		}
		if !found {
			return false
		}
	}
	return true
}

// xdnsExactKeys reports that obj has every key of keys and no other.
func xdnsExactKeys(obj map[string]any, keys ...string) bool {
	return obj != nil && len(obj) == len(keys) && xdnsOnlyKeys(obj, keys...)
}

// xdnsInt reads an integer field, or def where it is absent. Only a JSON integer counts: 53.0,
// 5.3e1 and -0 are refused, as Xray's builder refuses them for its integer fields.
func xdnsInt(obj map[string]any, key string, def int) (int, bool) {
	raw, present := obj[key]
	if !present {
		return def, true
	}
	number, _ := raw.(json.Number)
	value, err := strconv.Atoi(string(number))
	return value, err == nil && strconv.Itoa(value) == string(number)
}

func xdnsIntIn(obj map[string]any, key string, def, low, high int) (int, bool) {
	value, ok := xdnsInt(obj, key, def)
	return value, ok && value >= low && value <= high
}

// xdnsFalse reports a flag that is absent or false.
func xdnsFalse(obj map[string]any, key string) bool {
	value, present := obj[key]
	return !present || value == false
}

// xdnsOne returns the only member of a one-object array.
func xdnsOne(value any) (map[string]any, bool) {
	items, _ := value.([]any)
	if len(items) != 1 {
		return nil, false
	}
	obj, ok := items[0].(map[string]any)
	return obj, ok
}

// xdnsServer checks the outbound's own keys and its one VLESS server in either settings shape.
// It returns the server address when that is an IP literal.
func xdnsServer(outbound map[string]any) (netip.Addr, error) {
	refuse := func(detail string) (netip.Addr, error) {
		return netip.Addr{}, xdnsRefuse(xdnsCategoryProtocol, detail)
	}
	if !xdnsOnlyKeys(outbound, "tag", "protocol", "settings", "streamSettings", "mux") {
		return refuse("outbound key outside the grammar")
	}
	if tag, present := outbound["tag"]; present {
		if _, ok := tag.(string); !ok {
			return refuse("tag is not a string")
		}
	}
	if mux, present := outbound["mux"]; present {
		if settings, _ := mux.(map[string]any); !xdnsExactKeys(settings, "enabled") || settings["enabled"] != false {
			return refuse("mux is not disabled")
		}
	}
	if outbound["protocol"] != "vless" {
		return refuse("protocol is not vless")
	}
	server, _ := outbound["settings"].(map[string]any)
	user := server
	if _, nested := server["vnext"]; nested {
		if !xdnsExactKeys(server, "vnext") {
			return refuse("settings hold another key beside vnext")
		}
		var one, single bool
		server, one = xdnsOne(server["vnext"])
		user, single = xdnsOne(server["users"])
		if !one || !single || !xdnsExactKeys(server, "address", "port", "users") || !xdnsExactKeys(user, "id", "encryption") {
			return refuse("settings are not one server with one user")
		}
	} else if !xdnsExactKeys(server, "address", "port", "id", "encryption") {
		return refuse("settings are not one server with one user")
	}
	if id, _ := user["id"].(string); !xdnsUUID.MatchString(id) {
		return refuse("id is not a canonical lowercase UUID")
	}
	if user["encryption"] != "none" {
		return refuse("encryption is not none")
	}
	if _, ok := xdnsIntIn(server, "port", 0, 2, 65535); !ok {
		return refuse("port is not an integer from 2 to 65535")
	}
	address, _ := server["address"].(string)
	if addr, ok := xdnsCanonicalIP(address); ok {
		return addr, nil
	}
	if _, ok := xdnsName(address); !ok {
		return refuse("address is not a DNS name or a canonical IP literal")
	}
	return netip.Addr{}, nil
}

// xdnsUUID is the canonical lowercase form.
var xdnsUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// xdnsTransport checks that the stream is mKCP inside the qualified envelope and returns the
// effective MTU.
func xdnsTransport(stream map[string]any) (int, error) {
	refuse := func(detail string) (int, error) { return 0, xdnsRefuse(xdnsCategoryTransport, detail) }
	if !xdnsOnlyKeys(stream, "network", "method", "security", "tlsSettings", "kcpSettings", "finalmask") {
		return refuse("streamSettings key outside the grammar")
	}
	network, hasNetwork := stream["network"]
	method, hasMethod := stream["method"]
	isKCP := func(value any) bool { return value == "kcp" || value == "mkcp" }
	if (!hasNetwork && !hasMethod) || (hasNetwork && !isKCP(network)) || (hasMethod && !isKCP(method)) {
		return refuse("network and method do not name mKCP alone")
	}
	kcp := map[string]any{}
	if raw, present := stream["kcpSettings"]; present {
		var ok bool
		if kcp, ok = raw.(map[string]any); !ok {
			return refuse("kcpSettings is not an object")
		}
	}
	if !xdnsOnlyKeys(kcp, "mtu", "tti", "uplinkCapacity", "downlinkCapacity", "cwndMultiplier", "maxSendingWindow", "congestion") {
		return refuse("kcpSettings key outside the grammar")
	}
	mtu, ok := xdnsIntIn(kcp, "mtu", 1350, 512, 1350)
	if !ok {
		return refuse("kcpSettings mtu outside 512 to 1350")
	}
	for _, field := range []struct {
		key            string
		def, low, high int
	}{
		{"tti", 50, 50, 250}, {"uplinkCapacity", 5, 1, 5}, {"downlinkCapacity", 20, 1, 20},
		{"cwndMultiplier", 1, 1, 1}, {"maxSendingWindow", 2097152, mtu, 2097152},
	} {
		if _, ok := xdnsIntIn(kcp, field.key, field.def, field.low, field.high); !ok {
			return refuse("kcpSettings " + field.key + " outside the qualified range")
		}
	}
	if !xdnsFalse(kcp, "congestion") {
		return refuse("kcpSettings congestion is not false")
	}
	return mtu, nil
}

// xdnsTLS checks verified TLS to a named server with no trust or resumption option.
func xdnsTLS(stream map[string]any) error {
	if stream["security"] != "tls" {
		return xdnsRefuse(xdnsCategoryTLS, "security is not tls")
	}
	settings, ok := stream["tlsSettings"].(map[string]any)
	if !ok || !xdnsOnlyKeys(settings, "serverName", "allowInsecure", "enableSessionResumption") {
		return xdnsRefuse(xdnsCategoryTLS, "tlsSettings is missing or has a key outside the grammar")
	}
	serverName, _ := settings["serverName"].(string)
	if _, ok := xdnsName(serverName); !ok {
		return xdnsRefuse(xdnsCategoryTLS, "serverName is not a DNS name")
	}
	if !xdnsFalse(settings, "allowInsecure") || !xdnsFalse(settings, "enableSessionResumption") {
		return xdnsRefuse(xdnsCategoryTLS, "allowInsecure or enableSessionResumption is not false")
	}
	return nil
}

var xdnsReservedLastLabels = map[string]bool{"local": true, "localhost": true, "internal": true, "invalid": true,
	"test": true, "lan": true, "home": true, "arpa": true, "onion": true}

// xdnsName returns a DNS name of the grammar in lowercase without its one optional trailing
// dot: ASCII letter-digit-hyphen labels, at least two, each A-label valid for lookup and standing
// for text of the few letters xdnsOutsideALabelText allows, and a last label that is neither
// reserved for local use nor numeric, as the last label of an IPv4 literal is.
func xdnsName(text string) (string, bool) {
	name := strings.ToLower(strings.TrimSuffix(text, "."))
	if !isASCII(text) || len(name) > 253 {
		return "", false
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return "", false
	}
	for _, label := range labels {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for i := 0; i < len(label); i++ {
			if c := label[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return "", false
			}
		}
		if strings.HasPrefix(label, "xn--") {
			if ascii, err := idna.Lookup.ToASCII(label); err != nil || ascii != label {
				return "", false
			}
			if text, err := idna.Lookup.ToUnicode(label); err != nil || strings.ContainsFunc(text, xdnsOutsideALabelText) {
				return "", false
			}
		}
	}
	last := labels[len(labels)-1]
	if xdnsReservedLastLabels[last] || looksLikeNumericIPv4LastLabel(last) {
		return "", false
	}
	return name, true
}

// xdnsOutsideALabelText reports a letter the text of an A-label may not hold. The text is
// lowercase ASCII letters, digits and hyphens with Russian letters or the lowercase letters of
// Latin-1 except the sharp s: no joiner, combining mark or right-to-left script, where IDNA
// libraries disagree, and elarni-domain's copy of the grammar keeps the same list.
func xdnsOutsideALabelText(r rune) bool {
	switch {
	case 'a' <= r && r <= 'z', '0' <= r && r <= '9', r == '-':
	case 0x430 <= r && r <= 0x44f, r == 0x451:
	case 0xe0 <= r && r <= 0xf6, 0xf8 <= r && r <= 0xff:
	default:
		return true
	}
	return false
}

// xdnsMask checks the FinalMask: one XDNS UDP mask, its tunnel names, the settings of each
// domain, what a question carries and the resolvers. It returns the resolver addresses.
func xdnsMask(raw any, mtu int) ([]netip.Addr, error) {
	refuse := func(category, detail string) ([]netip.Addr, error) { return nil, xdnsRefuse(category, detail) }
	mask, _ := raw.(map[string]any)
	entry, one := xdnsOne(mask["udp"])
	settings, isObject := entry["settings"].(map[string]any)
	if !xdnsExactKeys(mask, "udp") || !one || !xdnsExactKeys(entry, "type", "settings") || entry["type"] != "xdns" || !isObject {
		return refuse(xdnsCategoryDomain, "finalmask is not one XDNS UDP mask with settings")
	}
	rawDomains, _ := settings["domains"].([]any)
	if len(rawDomains) < 1 || len(rawDomains) > 4 {
		return refuse(xdnsCategoryDomain, "domains is not a list of 1 to 4 objects")
	}
	var domains []map[string]any
	var names [][]string // of each domain, normalized
	total := 0
	for _, item := range rawDomains {
		domain, ok := item.(map[string]any)
		if !ok {
			return refuse(xdnsCategoryDomain, "domains is not a list of 1 to 4 objects")
		}
		var own []string
		if rawNames, present := domain["names"]; present {
			items, ok := rawNames.([]any)
			if !ok {
				return refuse(xdnsCategoryDomain, "names is not a list")
			}
			for _, item := range items {
				text, _ := item.(string)
				name, ok := xdnsName(text)
				if !ok {
					return refuse(xdnsCategoryDomain, "a tunnel name is not a public DNS name")
				}
				if total++; total > 4 {
					return refuse(xdnsCategoryDomain, "not 1 to 4 tunnel names")
				}
				for _, others := range append(names, own) {
					for _, other := range others {
						if name == other || strings.HasSuffix(name, "."+other) || strings.HasSuffix(other, "."+name) {
							return refuse(xdnsCategoryDomain, "tunnel names repeat or overlap")
						}
					}
				}
				own = append(own, name)
			}
		}
		domains, names = append(domains, domain), append(names, own)
	}
	if total < 1 {
		return refuse(xdnsCategoryDomain, "not 1 to 4 tunnel names")
	}

	if !xdnsOnlyKeys(settings, "domains", "resolvers", "extraPoll", "queriesPerSecond") {
		return refuse(xdnsCategoryMask, "mask settings key outside the grammar")
	}
	if _, ok := xdnsIntIn(settings, "queriesPerSecond", 100, 1, xdns.MaxQueriesPerSecond); !ok {
		return refuse(xdnsCategoryMask, "queriesPerSecond is not 1 to 1000")
	}
	if poll, ok := xdnsInt(settings, "extraPoll", 0); !ok || poll != 0 {
		return refuse(xdnsCategoryMask, "extraPoll is not 0")
	}
	type limits struct{ length, label, edns0 int }
	effective := make([]limits, len(domains))
	for i, domain := range domains {
		if !xdnsOnlyKeys(domain, "names", "lenLimit", "labelLimit", "types", "edns0") {
			return refuse(xdnsCategoryMask, "domain key outside the grammar")
		}
		if rawTypes, present := domain["types"]; present {
			if types, _ := rawTypes.([]any); len(types) != 1 || types[0] != json.Number("16") {
				return refuse(xdnsCategoryMask, "types is not TXT alone")
			}
		}
		edns0, ok := xdnsInt(domain, "edns0", 0)
		if !ok || (edns0 != 0 && (edns0 < 512 || edns0 > xdns.MaxEDNS0)) {
			return refuse(xdnsCategoryMask, "edns0 is not 0 or 512 to 16384")
		}
		// 0 is Xray's spelling of the default, as an absent key is.
		length, lengthOK := xdnsIntIn(domain, "lenLimit", 0, 0, 255)
		label, labelOK := xdnsIntIn(domain, "labelLimit", 0, 0, 63)
		if !lengthOK || !labelOK {
			return refuse(xdnsCategoryMask, "lenLimit or labelLimit outside the engine maxima")
		}
		if length == 0 {
			length = 255
		}
		if label == 0 {
			label = 63
		}
		effective[i] = limits{length, label, edns0}
	}

	for i, own := range names {
		for _, name := range own {
			built, err := xdns.NewDomain(name, effective[i].length, effective[i].label, []uint16{xdns.TypeTXT}, uint16(effective[i].edns0))
			if err != nil || built.Capacity() < xdnsMinCapacity {
				return refuse(xdnsCategoryCapacity, "a question carries fewer than 64 bytes")
			}
			if questions, ok := xdnsQuestions(mtu, built.Capacity()); !ok || questions > xdnsMaxQuestions {
				return refuse(xdnsCategoryCapacity, "an mKCP segment takes more than 32 questions")
			}
		}
	}

	rawResolvers, _ := settings["resolvers"].([]any)
	if len(rawResolvers) < 1 || len(rawResolvers) > 2 {
		return refuse(xdnsCategoryResolver, "resolvers is not a list of 1 to 2 objects")
	}
	var resolvers []netip.Addr
	for _, item := range rawResolvers {
		resolver, ok := item.(map[string]any)
		if !ok || !xdnsOnlyKeys(resolver, "addrs", "worker") {
			return refuse(xdnsCategoryResolver, "resolver key outside the grammar")
		}
		if worker, ok := xdnsInt(resolver, "worker", 0); !ok || (worker != 0 && worker != 32) {
			return refuse(xdnsCategoryResolver, "worker is not 0 or 32")
		}
		rawAddrs, present := resolver["addrs"]
		addrs, ok := rawAddrs.([]any)
		if present && !ok {
			return refuse(xdnsCategoryResolver, "addrs is not a list")
		}
		for _, item := range addrs {
			text, _ := item.(string)
			addr, ok := xdnsResolverAddr(text)
			if !ok {
				return refuse(xdnsCategoryResolver, "resolver address is not a canonical IP literal over UDP port 53")
			}
			if len(resolvers) == 2 {
				return refuse(xdnsCategoryResolver, "not 1 to 2 resolver addresses")
			}
			if len(resolvers) == 1 && resolvers[0] == addr {
				return refuse(xdnsCategoryResolver, "resolver addresses repeat")
			}
			resolvers = append(resolvers, addr)
		}
	}
	if len(resolvers) < 1 {
		return refuse(xdnsCategoryResolver, "not 1 to 2 resolver addresses")
	}
	return resolvers, nil
}

// xdnsQuestions is how many questions one mKCP segment of mtu bytes takes at a question
// capacity: one behind a 12-byte header, or fragments behind 15 bytes each (xdns/client.go).
func xdnsQuestions(mtu, capacity int) (int, bool) {
	if capacity <= 15 || mtu < 0 || mtu > math.MaxInt32 {
		return 0, false
	}
	if mtu <= capacity-12 {
		return 1, true
	}
	room := capacity - 15
	return (mtu + room - 1) / room, true
}

// xdnsCanonicalIP reads an IP literal written exactly as netip prints it, with no zone and not
// IPv4-mapped, so one address has one spelling.
func xdnsCanonicalIP(text string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(text)
	return addr, err == nil && addr.Zone() == "" && !addr.Is4In6() && addr.String() == text
}

// xdnsResolverAddr reads the accepted resolver spellings: udp://IPv4, udp://IPv4:53,
// udp://[IPv6], udp://[IPv6]:53, IPv4, IPv4:53 and [IPv6]:53.
func xdnsResolverAddr(text string) (netip.Addr, bool) {
	rest, scheme := strings.CutPrefix(text, "udp://")
	if strings.HasPrefix(rest, "[") {
		end := strings.IndexByte(rest, ']')
		if end < 0 {
			return netip.Addr{}, false
		}
		addr, ok := xdnsCanonicalIP(rest[1:end])
		port := rest[end+1:]
		return addr, ok && addr.Is6() && (port == ":53" || (port == "" && scheme))
	}
	// A bare IPv6 literal is refused: Xray's builder takes its last group for a port.
	if addr, ok := xdnsCanonicalIP(rest); ok {
		return addr, addr.Is4()
	}
	host, hasPort := strings.CutSuffix(rest, ":53")
	addr, ok := xdnsCanonicalIP(host)
	return addr, hasPort && ok && addr.Is4()
}

var xdnsSpecialRanges = func() []netip.Prefix {
	var ranges []netip.Prefix
	for _, text := range []string{
		"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32", // documentation
		"198.18.0.0/15", "192.0.0.0/24", "192.88.99.0/24", // benchmarking, IETF protocol assignments, 6to4 relays
		"64:ff9b::/96", "64:ff9b:1::/48", "2001::/32", "2002::/16", // NAT64, Teredo, 6to4
		"2001:10::/28", "2001:20::/28", "100::/64", "fc00::/7", // ORCHID, ORCHIDv2, discard-only, unique local
	} {
		ranges = append(ranges, netip.MustParsePrefix(text))
	}
	return ranges
}()

// xdnsPublicAddress reports an address the server or a resolver may have. It is a variable so
// that tests can substitute a predicate; nothing in production assigns it.
var xdnsPublicAddress = func(addr netip.Addr) bool {
	if addr.Is4In6() || isNonPublicIP(addr) {
		return false
	}
	for _, prefix := range xdnsSpecialRanges {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}
