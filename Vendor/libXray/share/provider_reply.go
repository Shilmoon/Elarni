package share

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ProviderReply is what a subscription's provider said beside its servers (Elarni): the response
// headers and the body's directives, read once for every app. A missing field means the provider
// said nothing usable about it.
type ProviderReply struct {
	// Title is the Profile-Title header as display text; which name the subscription shows is the app's.
	Title               string        `json:"title,omitempty"`
	Usage               ProviderUsage `json:"usage"`
	UpdateIntervalHours int           `json:"updateIntervalHours,omitempty"`
	Announcement        string        `json:"announcement,omitempty"`
	BannerText          string        `json:"bannerText,omitempty"`
	BannerButtonText    string        `json:"bannerButtonText,omitempty"`
	RoutingEnabled      *bool         `json:"routingEnabled,omitempty"`
	HideSettings        *bool         `json:"hideSettings,omitempty"`
	DeviceRegistered    *bool         `json:"deviceRegistered,omitempty"`
	// HideURL is set when any channel asks for it: a provider's privacy request wins over a disagreeing one.
	HideURL bool          `json:"hideURL"`
	Links   ProviderLinks `json:"links"`
	// Routing lists the provider's routing links, the header's first; links addressed to Elarni win
	// over other clients' (3x-ui sends its Happ routing to every client). The app applies the last
	// one it accepts.
	Routing []string `json:"routing"`
	// Notices are codes the app words: unsupported_directives, system_resolver_dns,
	// builtin_probe_substituted.
	Notices []string `json:"notices"`
	// Reserve is the provider's reserve policy resolved against the feed's servers (provider_reserve.go).
	Reserve *ProviderReserve `json:"reserve,omitempty"`
	// PerApp is the per-app routing the provider suggests for this platform (provider_per_app.go).
	PerApp *ProviderPerApp `json:"perApp,omitempty"`
}

// ProviderUsage is the Subscription-Userinfo header: bytes, and expire in Unix seconds.
type ProviderUsage struct {
	Upload   *int64 `json:"upload,omitempty"`
	Download *int64 `json:"download,omitempty"`
	Total    *int64 `json:"total,omitempty"`
	Expire   *int64 `json:"expire,omitempty"`
}

// ProviderLinks are the pages a provider offers the user.
type ProviderLinks struct {
	Support string `json:"support,omitempty"`
	Account string `json:"account,omitempty"`
	Banner  string `json:"banner,omitempty"`
}

const maxProviderText = 16 * 1024

// ReadProviderReply reads the lowercased headers fetchSubscription returned and the feed's import.
// Provider headers and body directives are untrusted and never control policyGroupImportVersion or
// probe-substitution consent.
func ReadProviderReply(headers map[string]string, imported *ClientImport) *ProviderReply {
	reply := &ProviderReply{Routing: []string{}, Notices: []string{}}
	reply.Title = providerTitle(headers["profile-title"])
	reply.Usage = providerUsage(headers["subscription-userinfo"])
	reply.UpdateIntervalHours = providerHours(headers["profile-update-interval"])
	reply.Announcement = providerText(headers["announce"])
	reply.BannerText = providerText(headers["banner-text"])
	reply.BannerButtonText = providerText(headers["banner-button-text"])
	reply.RoutingEnabled = providerFlag(headers["routing-enable"])
	reply.HideSettings = providerFlag(headers["hide-settings"])
	reply.DeviceRegistered = providerFlag(headers["x-hwid-active"])
	switch strings.ToLower(strings.TrimSpace(headers["hide-url"])) {
	case "1", "true", "yes":
		reply.HideURL = true
	}
	reply.Links.Support, _ = ProviderURL(headers["support-url"], false)
	reply.Links.Account, _ = ProviderURL(headers["profile-web-page-url"], false)
	reply.Links.Banner, _ = ProviderURL(headers["banner-button-url"], false)
	if premium, ok := ProviderURL(headers["premium-url"], false); ok {
		reply.Links.Banner = premium
	}
	if imported == nil {
		imported = &ClientImport{}
	}
	reply.HideURL = reply.HideURL || imported.HideURL
	reply.Reserve = resolveReserve(headers["elarni-reserve"], imported.Profiles)
	reply.PerApp = readPerApp(headers, imported.perApp, runtime.GOOS)
	routing := []string{}
	if headers["routing"] != "" {
		routing = append(routing, headers["routing"])
	}
	unsupported := false
	for _, directive := range imported.Directives {
		if isRoutingLink(directive) {
			routing = append(routing, directive)
		} else {
			unsupported = true
		}
	}
	if unsupported {
		reply.Notices = append(reply.Notices, "unsupported_directives")
	}
	if imported.SystemResolverDNS {
		reply.Notices = append(reply.Notices, "system_resolver_dns")
	}
	if imported.BuiltinProbeSubstituted {
		reply.Notices = append(reply.Notices, "builtin_probe_substituted")
	}
	if reply.RoutingEnabled == nil || *reply.RoutingEnabled {
		own := []string{}
		for _, link := range routing {
			if strings.HasPrefix(link, "elarni://routing/") {
				own = append(own, link)
			}
		}
		if len(own) > 0 {
			routing = own
		}
		reply.Routing = routing
	}
	return reply
}

func isRoutingLink(value string) bool {
	for _, prefix := range []string{"happ://routing/", "incy://routing/", "elarni://routing/"} {
		if strings.HasPrefix(value, prefix) {
			return true
		}
	}
	return false
}

// providerUsage reads "upload=1; download=2; total=3; expire=4". A key given twice is unknown,
// whatever its values: the header disagrees with itself.
func providerUsage(header string) ProviderUsage {
	values := map[string]*int64{}
	seen := map[string]int{}
	for _, part := range strings.Split(header, ";") {
		key, value, ok := strings.Cut(part, "=")
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		switch key {
		case "upload", "download", "total", "expire":
		default:
			continue
		}
		seen[key]++
		if number, valid := wholeNumber(value); ok && valid {
			values[key] = &number
		}
	}
	for key, count := range seen {
		if count > 1 {
			delete(values, key)
		}
	}
	return ProviderUsage{Upload: values["upload"], Download: values["download"], Total: values["total"], Expire: values["expire"]}
}

// wholeNumber reads ASCII digits that fit a non-negative int64.
func wholeNumber(text string) (int64, bool) {
	if text == "" || strings.IndexFunc(text, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
		return 0, false
	}
	number, err := strconv.ParseInt(text, 10, 64)
	return number, err == nil
}

// providerHours reads 3x-ui's Profile-Update-Interval: whole hours, at most a week.
func providerHours(header string) int {
	text := strings.TrimSpace(header)
	if len(text) > 6 {
		return 0
	}
	hours, ok := wholeNumber(text)
	if !ok || hours == 0 {
		return 0
	}
	return int(min(hours, 168))
}

func providerFlag(header string) *bool {
	var value bool
	switch strings.ToLower(header) {
	case "1", "true":
		value = true
	case "0", "false":
	default:
		return nil
	}
	return &value
}

// providerText is a provider's display text: at most 16 KiB, "base64:" texts decoded, line breaks
// made "\n", and controls that are not line breaks or tabs removed, bidi overrides and isolates
// too, which can make a text read as another. One stray control does not cost the message.
func providerText(header string) string {
	if len(header) > maxProviderText {
		return ""
	}
	text := strings.TrimSpace(header)
	if len(text) >= 7 && strings.EqualFold(text[:7], "base64:") {
		decoded, ok := decodeProviderBase64(text[7:])
		if !ok {
			return ""
		}
		text = decoded
	}
	if !utf8.ValidString(text) {
		return ""
	}
	return strings.TrimSpace(cleanDisplayText(text))
}

// providerTitle is a name: provider text on one line, 1 to 256 characters.
func providerTitle(header string) string {
	text := oneLine(providerText(header))
	if utf8.RuneCountInString(text) > 256 {
		return ""
	}
	return text
}

var lineBreaks = strings.NewReplacer("\r\n", "\n", "\r", "\n", "\u0085", "\n", " ", "\n", " ", "\n")

func cleanDisplayText(text string) string {
	return strings.Map(func(r rune) rune {
		if r != '\n' && r != '\t' && unicode.IsControl(r) || r >= '‪' && r <= '‮' || r >= '⁦' && r <= '⁩' {
			return -1
		}
		return r
	}, lineBreaks.Replace(text))
}

// oneLine joins the lines of text with single spaces.
func oneLine(text string) string {
	// A title or a name is one line of words: a TAB inside it is a space too.
	lines := strings.Split(strings.ReplaceAll(text, "\t", " "), "\n")
	parts := lines[:0]
	for _, line := range lines {
		if line = strings.TrimSpace(line); line != "" {
			parts = append(parts, line)
		}
	}
	return strings.Join(parts, " ")
}

// decodeProviderBase64 decodes a "base64:" text in any alphabet, padded or not, as the apps did
// through elarni-domain: no line breaks inside, canonical trailing bits, valid UTF-8.
func decodeProviderBase64(text string) (string, bool) {
	text = strings.TrimSpace(text)
	if text == "" || strings.ContainsAny(text, "\r\n") {
		return "", false
	}
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if decoded, err := encoding.Strict().DecodeString(text); err == nil {
			return string(decoded), utf8.Valid(decoded)
		}
	}
	return "", false
}

// ProviderURL accepts a provider link: an absolute http(s) URL of at most 16 KiB with a host, a
// valid port and no user information, without raw spaces or controls, kept as written. A page
// shown to the user may have a fragment (a support page's "#/support" route); a feed may not.
func ProviderURL(text string, feed bool) (string, bool) {
	if text == "" || len(text) > maxProviderText || !utf8.ValidString(text) ||
		strings.IndexFunc(text, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return "", false
	}
	u, err := url.Parse(text)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.Hostname() == "" ||
		strings.HasSuffix(u.Host, ":") || !validEscapes(u.RawQuery) || feed && strings.Contains(text, "#") {
		return "", false
	}
	if port := u.Port(); port != "" {
		if number, err := strconv.Atoi(port); err != nil || number < 1 || number > 65535 {
			return "", false
		}
	}
	return text, true
}

// validEscapes reports whether every "%" of text starts an escape of two hex digits (url.Parse
// checks the path and fragment, not the query).
func validEscapes(text string) bool {
	for index := strings.IndexByte(text, '%'); index >= 0; index = strings.IndexByte(text, '%') {
		if index+2 >= len(text) || !isHex(text[index+1]) || !isHex(text[index+2]) {
			return false
		}
		text = text[index+3:]
	}
	return true
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

// cleanServerName is a server's name as every app shows and matches it: provider text on one
// line, at most 256 characters; otherwise a generated one, of its protocol, transport and security.
func cleanServerName(profile ClientProfile) (name string, generated bool) {
	name = oneLine(strings.TrimSpace(cleanDisplayText(profile.Name)))
	if name != "" && utf8.RuneCountInString(name) <= 256 {
		return name, false
	}
	if profile.Format == "telegram" {
		return "Telegram proxy", true
	}
	return generatedServerName(profile.Config), true
}

var protocolNames = map[string]string{"vless": "VLESS", "vmess": "VMess", "trojan": "Trojan", "shadowsocks": "Shadowsocks",
	"socks": "SOCKS", "http": "HTTP", "hysteria": "Hysteria2", "tuic": "TUIC", "shadowquic": "ShadowQUIC",
	"wireguard": "WireGuard", "amneziawg": "AmneziaWG"}

// generatedServerName names a server as Apple did: "VLESS · tcp · reality".
func generatedServerName(config json.RawMessage) string {
	var profile struct {
		Outbounds []struct {
			Protocol       string `json:"protocol"`
			StreamSettings struct {
				Network  string `json:"network"`
				Security string `json:"security"`
			} `json:"streamSettings"`
		} `json:"outbounds"`
	}
	if json.Unmarshal(config, &profile) != nil || len(profile.Outbounds) == 0 {
		return "Xray profile"
	}
	outbound := profile.Outbounds[0]
	protocol := outbound.Protocol
	display := protocolNames[protocol]
	if display == "" {
		display = protocol
	}
	if len(profile.Outbounds) > 1 {
		display = "Xray profile"
	}
	label := func(value, fallback string) string {
		value = oneLine(strings.TrimSpace(cleanDisplayText(value)))
		if value == "" || utf8.RuneCountInString(value) > 64 {
			return fallback
		}
		return value
	}
	wireguard := protocol == "wireguard" || protocol == "amneziawg"
	transport, security := label(outbound.StreamSettings.Network, "tcp"), label(outbound.StreamSettings.Security, "none")
	switch {
	case protocol == "tuic" || protocol == "shadowquic":
		transport, security = "QUIC", "TLS"
	case wireguard:
		transport, security = label(outbound.StreamSettings.Network, "UDP"), label(outbound.StreamSettings.Security, "encrypted")
	}
	return label(display, "Xray profile") + " · " + transport + " · " + security
}
