package share

import (
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// New server turns the fields a user types into the share link an import of that server would carry, so a
// typed server is stored, deduplicated, selected and edited like an imported one. Its advanced text, a link
// or an Xray configuration, must also be exactly one server. Nothing here reaches the network: a subscription
// URL, a routing link or a list of servers is refused, never fetched or imported.

// ServerFields is New server's form. Protocol is one of socks, http, https, vless, vmess, trojan or
// shadowsocks; Transport tcp (the default), ws or grpc; Security none, tls or reality.
type ServerFields struct {
	Protocol    string `json:"protocol"`
	Name        string `json:"name,omitempty"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Username    string `json:"username,omitempty"`
	Password    string `json:"password,omitempty"`
	ID          string `json:"id,omitempty"`
	Method      string `json:"method,omitempty"`
	Flow        string `json:"flow,omitempty"`
	Transport   string `json:"transport,omitempty"`
	Path        string `json:"path,omitempty"`
	HostHeader  string `json:"hostHeader,omitempty"`
	ServiceName string `json:"serviceName,omitempty"`
	Security    string `json:"security,omitempty"`
	SNI         string `json:"sni,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	PublicKey   string `json:"publicKey,omitempty"`
	ShortID     string `json:"shortId,omitempty"`
}

// ComposedServer is New server's answer: the text an import adds as exactly one server, or the first field
// that keeps it from being one: a form field's JSON name, "server" when the fields are each valid but make
// no server the importer accepts, or "config" for the advanced text.
type ComposedServer struct {
	Text  string `json:"text,omitempty"`
	Field string `json:"field,omitempty"`
}

// ShadowsocksMethods are the ciphers New server offers, as Xray names them.
var ShadowsocksMethods = []string{
	"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
	"aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
}

var (
	serverHostName = regexp.MustCompile(`^[\p{L}\p{N}]([\p{L}\p{N}_-]*[\p{L}\p{N}])?(\.[\p{L}\p{N}_]([\p{L}\p{N}_-]*[\p{L}\p{N}])?)*\.?$`)
	realityShortID = regexp.MustCompile(`^[0-9a-fA-F]{0,16}$`)
)

// ComposeServer answers New server for its form's [fields], or for its advanced [text] when fields is nil.
func ComposeServer(fields *ServerFields, text string) ComposedServer {
	if fields == nil {
		if text = strings.TrimSpace(text); text == "" || !oneServer(text) {
			return ComposedServer{Field: "config"}
		}
		input, _ := NormalizeClientInput(text)
		server := input.Text
		// An object goes in a one-element array, which the importer reads as this one server and which no
		// decoder of an object reads otherwise (a routing profile, a stored group's elarniLocalNodes).
		if strings.HasPrefix(server, "{") {
			server = "[" + server + "]"
		}
		if !settled(server) {
			return ComposedServer{Field: "config"}
		}
		return ComposedServer{Text: server}
	}
	link, field := composeServerLink(*fields)
	if field != "" {
		return ComposedServer{Field: field}
	}
	if !settled(link) {
		return ComposedServer{Field: "server"}
	}
	return ComposedServer{Text: link}
}

// settled reports whether an import reads [text] as it is, one server, with no further decoding: each
// importer normalizes its input again, and text that one more Base64 layer hides would decode to something
// else there (a subscription link).
func settled(text string) bool {
	input, err := NormalizeClientInput(text)
	return err == nil && input.Kind == ClientInputLink && input.Text == text && oneServer(text)
}

// oneServer reports whether an import of [text] adds exactly one server and nothing else: no subscription
// to fetch, no routing, no line it leaves out.
func oneServer(text string) bool {
	input, err := NormalizeClientInput(text)
	if err != nil || input.Kind != ClientInputLink {
		return false
	}
	imported, err := ImportClientProfiles(input.Text)
	return err == nil && len(imported.Profiles) == 1 && len(imported.Directives) == 0 &&
		imported.SkippedCount == 0 && len(imported.Notices) == 0
}

func composeServerLink(fields ServerFields) (string, string) {
	protocol := strings.ToLower(strings.TrimSpace(fields.Protocol))
	scheme := map[string]string{"socks": "socks", "http": "http", "https": "https", "vless": "vless",
		"vmess": "vmess", "trojan": "trojan", "shadowsocks": "ss"}[protocol]
	if scheme == "" {
		return "", "protocol"
	}
	name := strings.TrimSpace(fields.Name)
	if strings.IndexFunc(name, unicode.IsControl) >= 0 || len([]rune(name)) > 128 {
		return "", "name"
	}
	host := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(fields.Host), "["), "]")
	if ip := net.ParseIP(host); ip == nil && !serverHostName.MatchString(host) {
		return "", "host"
	}
	if fields.Port < 1 || fields.Port > 65535 {
		return "", "port"
	}
	// Credentials are taken as typed: a space or a symbol can be part of a password.
	for field, value := range map[string]string{"username": fields.Username, "password": fields.Password, "id": fields.ID} {
		if strings.IndexFunc(value, unicode.IsControl) >= 0 {
			return "", field
		}
	}
	transport := strings.ToLower(strings.TrimSpace(fields.Transport))
	security := strings.ToLower(strings.TrimSpace(fields.Security))
	query := url.Values{}
	link := url.URL{Scheme: scheme, Host: net.JoinHostPort(host, strconv.Itoa(fields.Port)), Fragment: name}
	switch protocol {
	case "socks", "http", "https":
		if fields.Password != "" && fields.Username == "" {
			return "", "username"
		}
		if fields.Username != "" {
			link.User = url.UserPassword(fields.Username, fields.Password)
		}
		if transport != "" && transport != "tcp" {
			return "", "transport"
		}
		if security != "" && security != map[bool]string{true: "tls", false: "none"}[protocol == "https"] {
			return "", "security"
		}
		return link.String(), ""
	case "shadowsocks":
		if !slices.Contains(ShadowsocksMethods, fields.Method) {
			return "", "method"
		}
		if fields.Password == "" {
			return "", "password"
		}
		if transport != "" && transport != "tcp" {
			return "", "transport"
		}
		if security != "" && security != "none" {
			return "", "security"
		}
		link.User = url.UserPassword(fields.Method, fields.Password)
		return link.String(), ""
	case "vless", "vmess":
		if strings.TrimSpace(fields.ID) == "" || strings.ContainsAny(fields.ID, " \t") {
			return "", "id"
		}
		link.User = url.User(fields.ID)
		if protocol == "vless" {
			query.Set("encryption", "none")
		}
	case "trojan":
		if fields.Password == "" {
			return "", "password"
		}
		link.User = url.User(fields.Password)
	}
	if transport == "" {
		transport = "tcp"
	}
	switch transport {
	case "tcp":
	case "ws":
		if fields.Path != "" && !strings.HasPrefix(fields.Path, "/") {
			return "", "path"
		}
		setNonEmpty(query, "path", fields.Path)
		setNonEmpty(query, "host", strings.TrimSpace(fields.HostHeader))
	case "grpc":
		setNonEmpty(query, "serviceName", strings.TrimSpace(fields.ServiceName))
	default:
		return "", "transport"
	}
	query.Set("type", transport)
	if security == "" {
		security = map[bool]string{true: "tls", false: "none"}[protocol == "trojan"]
	}
	allowed := map[string][]string{"vless": {"none", "tls", "reality"}, "vmess": {"none", "tls"}, "trojan": {"tls"}}[protocol]
	if !slices.Contains(allowed, security) {
		return "", "security"
	}
	query.Set("security", security)
	if security != "none" {
		setNonEmpty(query, "sni", strings.TrimSpace(fields.SNI))
		setNonEmpty(query, "fp", strings.TrimSpace(fields.Fingerprint))
	}
	if security == "reality" {
		if strings.TrimSpace(fields.SNI) == "" {
			return "", "sni"
		}
		if strings.TrimSpace(fields.PublicKey) == "" {
			return "", "publicKey"
		}
		if !realityShortID.MatchString(strings.TrimSpace(fields.ShortID)) {
			return "", "shortId"
		}
		query.Set("pbk", strings.TrimSpace(fields.PublicKey))
		setNonEmpty(query, "sid", strings.TrimSpace(fields.ShortID))
	}
	if flow := strings.TrimSpace(fields.Flow); flow != "" {
		// Vision runs over a raw TLS or REALITY connection only.
		if protocol != "vless" || flow != "xtls-rprx-vision" || transport != "tcp" || security == "none" {
			return "", "flow"
		}
		query.Set("flow", flow)
	}
	link.RawQuery = query.Encode()
	return link.String(), ""
}

func setNonEmpty(query url.Values, key, value string) {
	if value != "" {
		query.Set(key, value)
	}
}
