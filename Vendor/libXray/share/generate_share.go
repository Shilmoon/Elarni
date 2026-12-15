package share

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"reflect"
	"strconv"
	"strings"

	"github.com/xtls/xray-core/infra/conf"
	"google.golang.org/protobuf/proto"
)

// Convert XrayJson to share links.
// VMess will generate VMessAEAD link.
func ConvertXrayJsonToShareLinks(xrayBytes []byte) (string, error) {
	var xray conf.Config
	if err := json.Unmarshal(xrayBytes, &xray); err != nil {
		return "", err
	}

	outbounds := xray.OutboundConfigs
	if len(outbounds) == 0 {
		return "", fmt.Errorf("no valid outbounds")
	}

	hasProfileSections := xray.RouterConfig != nil || xray.DNSConfig != nil || xray.FakeDNS != nil ||
		xray.Policy != nil || xray.Observatory != nil || xray.BurstObservatory != nil
	links := make([]string, 0, len(outbounds))
	for _, outbound := range outbounds {
		// An XDNS profile is shared as its bounded VLESS link when that says all of it, and whole
		// otherwise: the typed link below would rewrite its mask.
		if xdnsStream(outbound.StreamSetting) {
			if link, ok := xdnsShareLink(xrayBytes); ok {
				return link, nil
			}
			return string(bytes.TrimSpace(xrayBytes)), nil
		}
		link, err := shareLink(outbound)
		if outbound.Protocol == "tuic" && (err != nil || len(outbounds) != 1 || hasProfileSections) {
			// The callers tell the profile from links by its first character.
			return string(bytes.TrimSpace(xrayBytes)), nil
		}
		// A ShadowQUIC server whose settings its link cannot carry is shared as its profile when it is
		// alone or part of a profile carrying custom routing/DNS/policy; beside plain servers it is left out.
		if outbound.Protocol == "shadowquic" &&
			((errors.Is(err, errShadowQUICLinkLoses) && (len(outbounds) == 1 || hasProfileSections)) ||
				(err == nil && hasProfileSections)) {
			return string(bytes.TrimSpace(xrayBytes)), nil
		}
		if err != nil || link == nil {
			continue
		}
		// A profile carrying routing/DNS/policy/observatory (single or multi-outbound), or a single
		// server whose link would lose settings, is shared as its full JSON profile.
		if hasProfileSections || (outbound.Protocol != "tuic" && len(outbounds) == 1 && linkLoses(&outbound)) {
			return string(bytes.TrimSpace(xrayBytes)), nil
		}
		text := link.String()
		if text != "" {
			links = append(links, text)
		}
	}
	if len(links) == 0 {
		return "", fmt.Errorf("no valid outbounds")
	}
	shareText := strings.Join(links, "\n")
	return shareText, nil
}

func shareLink(proxy conf.OutboundDetourConfig) (*url.URL, error) {
	shareUrl := &url.URL{}

	switch proxy.Protocol {
	case "tuic":
		if err := tuicLink(proxy, shareUrl); err != nil {
			return nil, err
		}
		return shareUrl, nil
	case "shadowquic":
		if err := shadowQUICLink(proxy, shareUrl); err != nil {
			return nil, err
		}
		return shareUrl, nil
	case "shadowsocks":
		err := shadowsocksLink(proxy, shareUrl)
		if err != nil {
			return nil, err
		}
		if plugin := simpleObfsPlugin(proxy.StreamSetting); plugin != "" {
			shareUrl.RawQuery = "plugin=" + url.QueryEscape(plugin)
			return shareUrl, nil
		}
	case "vmess":
		err := vmessLink(proxy, shareUrl)
		if err != nil {
			return nil, err
		}
	case "vless":
		err := vlessLink(proxy, shareUrl)
		if err != nil {
			return nil, err
		}
	case "socks":
		err := socksLink(proxy, shareUrl)
		if err != nil {
			return nil, err
		}
	case "http":
		err := httpLink(proxy, shareUrl)
		if err != nil {
			return nil, err
		}
	case "trojan":
		err := trojanLink(proxy, shareUrl)
		if err != nil {
			return nil, err
		}
	case "hysteria":
		err := hysteriaLink(proxy, shareUrl)
		if err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unsupported outbound protocol %q", proxy.Protocol)
	}
	streamSettingsQuery(proxy, shareUrl)

	return shareUrl, nil
}

// linkLoses reports whether the outbound sets something no link parameter carries, so that its link
// would import as another server.
func linkLoses(outbound *conf.OutboundDetourConfig) bool {
	if outbound.MuxSettings != nil && outbound.MuxSettings.Enabled {
		return true
	}
	if outbound.TargetStrategy != "" && !strings.EqualFold(outbound.TargetStrategy, "asis") {
		return true
	}
	stream := outbound.StreamSetting
	if outbound.Protocol == "shadowsocks" && simpleObfsPlugin(stream) != "" {
		// The plugin says all of the stream.
		stream = nil
	}
	return userLoses(outbound) || streamLoses(stream)
}

// simpleObfsPlugin is the SIP002 plugin that says a Shadowsocks stream behind simple-obfs's HTTP
// request, as simpleObfsStream imports it, or "" for a stream the plugin does not say all of.
func simpleObfsPlugin(stream *conf.StreamConfig) string {
	if stream == nil {
		return ""
	}
	raw := stream.RAWSettings
	if raw == nil {
		raw = stream.TCPSettings
	}
	if raw == nil {
		return ""
	}
	var header struct {
		Type    string                     `json:"type"`
		Request *conf.AuthenticatorRequest `json:"request"`
	}
	if json.Unmarshal(raw.HeaderConfig, &header) != nil || header.Type != "http" || header.Request == nil || header.Request.Headers["Host"] == nil {
		return ""
	}
	plugin := "obfs-local;obfs=http;obfs-host=" + strings.Join(*header.Request.Headers["Host"], ",")
	if len(header.Request.Path) > 0 {
		plugin += ";obfs-uri=" + strings.Join(header.Request.Path, ",")
	}
	said, err := simpleObfsStream(strings.Split(plugin, ";")[1:])
	if err != nil {
		return ""
	}
	// Build a copy: Build moves settings between the old and new keys.
	text, err := json.Marshal(stream)
	var copied conf.StreamConfig
	if err != nil || json.Unmarshal(text, &copied) != nil {
		return ""
	}
	restoreNilRawMessages(reflect.ValueOf(&copied))
	want, wantErr := copied.Build()
	got, gotErr := said.Build()
	if wantErr != nil || gotErr != nil || !proto.Equal(want, got) {
		return ""
	}
	return plugin
}

// userLoses reports user settings the vless:// and vmess:// links have no parameter for: a VLESS reverse
// proxy, pre-connections or Vision padding seeds, VMess experiments. A user level or email only picks a
// local policy and labels statistics in a client, so a link without them imports as the same server.
func userLoses(outbound *conf.OutboundDetourConfig) bool {
	vlessSet := func(reverse *conf.VLessReverseConfig, testpre uint32, testseed []uint32) bool {
		return reverse != nil || testpre != 0 || len(testseed) > 0
	}
	switch outbound.Protocol {
	case "vless":
		settings, err := decodeOutboundSettings[conf.VLessOutboundConfig](*outbound)
		if err != nil || vlessSet(settings.Reverse, settings.Testpre, settings.Testseed) {
			return true
		}
		for _, server := range settings.Vnext {
			if server == nil {
				continue
			}
			for _, raw := range server.Users {
				// As Xray reads a member of "users".
				var user struct {
					Reverse  *conf.VLessReverseConfig `json:"reverse"`
					Testpre  uint32                   `json:"testpre"`
					Testseed []uint32                 `json:"testseed"`
				}
				if json.Unmarshal(raw, &user) != nil || vlessSet(user.Reverse, user.Testpre, user.Testseed) {
					return true
				}
			}
		}
	case "vmess":
		settings, err := decodeOutboundSettings[conf.VMessOutboundConfig](*outbound)
		if err != nil || settings.Experiments != "" {
			return true
		}
		for _, server := range settings.Receivers {
			if server == nil {
				continue
			}
			for _, raw := range server.Users {
				// As Xray reads a member of "users".
				var user conf.VMessAccount
				if json.Unmarshal(raw, &user) != nil || user.Experiments != "" {
					return true
				}
			}
		}
	case "http":
		settings, err := decodeOutboundSettings[conf.HTTPClientConfig](*outbound)
		if err != nil || len(settings.Headers) > 0 {
			return true
		}
	}
	return false
}

// streamLoses reports transport and TLS settings that streamSettingsQuery has no parameter for.
func streamLoses(stream *conf.StreamConfig) bool {
	if stream == nil {
		return false
	}
	if stream.Address != nil || stream.Port != 0 {
		return true
	}
	if tls := stream.TLSSettings; tls != nil && (len(tls.Certs) > 0 ||
		tls.EnableSessionResumption ||
		tls.DisableSystemRoot ||
		tls.MinVersion != "" ||
		tls.MaxVersion != "" ||
		tls.CipherSuites != "" ||
		tls.RejectUnknownSNI ||
		(tls.CurvePreferences != nil && len(*tls.CurvePreferences) > 0) ||
		tls.MasterKeyLog != "" ||
		tls.ECHServerKeys != "" ||
		setJSON(tls.ECHSocketSettings) != nil ||
		tls.UseSystemCA) {
		return true
	}
	if reality := stream.REALITYSettings; reality != nil && reality.Show {
		return true
	}
	// A "Host" header is said as the link's host.
	if ws := stream.WSSettings; ws != nil && (!onlyHostHeader(ws.Headers) || ws.AcceptProxyProtocol || ws.HeartbeatPeriod > 0) {
		return true
	}
	if upgrade := stream.HTTPUPGRADESettings; upgrade != nil && (!onlyHostHeader(upgrade.Headers) || upgrade.AcceptProxyProtocol) {
		return true
	}
	if grpc := stream.GRPCSettings; grpc != nil && (grpc.UserAgent != "" || grpc.IdleTimeout > 0 || grpc.HealthCheckTimeout > 0 || grpc.PermitWithoutStream || grpc.InitialWindowsSize > 0) {
		return true
	}
	if kcp := stream.KCPSettings; kcp != nil && (kcp.UpCap != nil || kcp.DownCap != nil || kcp.CwndMultiplier != nil || kcp.MaxSendingWindow != nil) {
		return true
	}
	if hy := stream.HysteriaSettings; hy != nil && (hy.UdpIdleTimeout != 0 || setJSON(&hy.Masquerade) != nil) {
		return true
	}
	for _, raw := range []*conf.TCPConfig{stream.RAWSettings, stream.TCPSettings} {
		if raw == nil {
			continue
		}
		if raw.AcceptProxyProtocol {
			return true
		}
		if len(bytes.TrimSpace(raw.HeaderConfig)) == 0 {
			continue
		}
		var header struct {
			Type    string `json:"type"`
			Request *struct {
				Version string                     `json:"version"`
				Method  string                     `json:"method"`
				Headers map[string]json.RawMessage `json:"headers"`
			} `json:"request"`
		}
		if json.Unmarshal(raw.HeaderConfig, &header) != nil {
			return true
		}
		request := header.Request
		if !strings.EqualFold(header.Type, "http") || request == nil {
			continue
		}
		// Xray's own request line, version 1.1 and GET, is what the link's header imports as.
		if (request.Version != "" && request.Version != "1.1") || (request.Method != "" && request.Method != "GET") {
			return true
		}
		// Of the request headers the link says Host. The response is the server's side: a client sends none.
		for key := range request.Headers {
			if !strings.EqualFold(key, "host") {
				return true
			}
		}
	}
	return setJSON(stream.SocketSettings) != nil
}

func onlyHostHeader(headers map[string]string) bool {
	for key := range headers {
		if !strings.EqualFold(key, "host") {
			return false
		}
	}
	return true
}

// transportHost is the host a WebSocket or HTTPUpgrade request names, a "Host" header when the settings
// name none: Xray reads the header so for WebSocket, and Clash files keep the host there for both.
func transportHost(host string, headers map[string]string) string {
	if host != "" {
		return host
	}
	for key, value := range headers {
		if strings.EqualFold(key, "host") {
			return value
		}
	}
	return ""
}

func decodeOutboundSettings[T any](
	proxy conf.OutboundDetourConfig,
) (*T, error) {
	if proxy.Settings == nil {
		return nil, fmt.Errorf("missing %s outbound settings", proxy.Protocol)
	}
	raw := bytes.TrimSpace(*proxy.Settings)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil, fmt.Errorf("missing %s outbound settings", proxy.Protocol)
	}

	var settings T
	if err := json.Unmarshal(raw, &settings); err != nil {
		return nil, fmt.Errorf(
			"invalid %s outbound settings: %w",
			proxy.Protocol,
			err,
		)
	}
	return &settings, nil
}

// shareUser is the one user of a "vnext" or "servers" member, in the fields the links carry.
type shareUser struct {
	ID         string `json:"id"`
	Flow       string `json:"flow"`
	Encryption string `json:"encryption"`
	Security   string `json:"security"`
	Username   string `json:"user"`
	Password   string `json:"pass"`
}

// oneShareUser reads the user of a list that Xray allows one member: Xray JSON written by hand or by a
// panel names its server in "vnext" or "servers" instead of the flat fields.
func oneShareUser(protocol string, users []json.RawMessage) (*shareUser, error) {
	if len(users) != 1 {
		return nil, fmt.Errorf("%s outbound has %d users", protocol, len(users))
	}
	var user shareUser
	if err := json.Unmarshal(users[0], &user); err != nil {
		return nil, fmt.Errorf("invalid %s user: %w", protocol, err)
	}
	return &user, nil
}

// shareHost is the link's host and port; an outbound without a server has no link.
func shareHost(protocol string, address *conf.Address, port uint16) (string, error) {
	if address == nil || address.Address == nil {
		return "", fmt.Errorf("%s outbound has no server address", protocol)
	}
	return fmt.Sprintf("%s:%d", address, port), nil
}

func shadowsocksLink(proxy conf.OutboundDetourConfig, link *url.URL) error {
	settings, err := decodeOutboundSettings[conf.ShadowsocksClientConfig](proxy)
	if err != nil {
		return err
	}
	if settings.Address == nil && len(settings.Servers) == 1 && settings.Servers[0] != nil {
		server := settings.Servers[0]
		settings.Address, settings.Port, settings.Cipher, settings.Password = server.Address, server.Port, server.Cipher, server.Password
	}

	link.Fragment = shareName(proxy)
	link.Scheme = "ss"

	if link.Host, err = shareHost(proxy.Protocol, settings.Address, settings.Port); err != nil {
		return err
	}
	if isShadowsocksAEAD2022(settings.Cipher) {
		userInfo := escapeShadowsocksUserInfo(settings.Cipher) + ":" +
			escapeShadowsocksUserInfo(settings.Password)
		link.Opaque = "//" + userInfo + "@" + link.Host
		link.Host = ""
	} else {
		password := fmt.Sprintf("%s:%s", settings.Cipher, settings.Password)
		username := base64.StdEncoding.EncodeToString([]byte(password))
		link.User = url.User(username)
	}

	return nil
}

func isShadowsocksAEAD2022(cipher string) bool {
	switch strings.ToLower(cipher) {
	case "2022-blake3-aes-128-gcm",
		"2022-blake3-aes-256-gcm",
		"2022-blake3-chacha20-poly1305":
		return true
	default:
		return false
	}
}

func escapeShadowsocksUserInfo(value string) string {
	return strings.ReplaceAll(url.QueryEscape(value), "+", "%20")
}

func vmessLink(proxy conf.OutboundDetourConfig, link *url.URL) error {
	settings, err := decodeOutboundSettings[conf.VMessOutboundConfig](proxy)
	if err != nil {
		return err
	}
	if settings.Address == nil && len(settings.Receivers) == 1 && settings.Receivers[0] != nil {
		server := settings.Receivers[0]
		user, err := oneShareUser(proxy.Protocol, server.Users)
		if err != nil {
			return err
		}
		settings.Address, settings.Port, settings.ID, settings.Security = server.Address, server.Port, user.ID, user.Security
	}

	link.Fragment = shareName(proxy)
	link.Scheme = "vmess"

	if link.Host, err = shareHost(proxy.Protocol, settings.Address, settings.Port); err != nil {
		return err
	}
	link.User = url.User(settings.ID)
	if len(settings.Security) > 0 {
		link.RawQuery = addQuery(link.RawQuery, "encryption", settings.Security)
	}

	return nil
}

func vlessLink(proxy conf.OutboundDetourConfig, link *url.URL) error {
	settings, err := decodeOutboundSettings[conf.VLessOutboundConfig](proxy)
	if err != nil {
		return err
	}
	if settings.Address == nil && len(settings.Vnext) == 1 && settings.Vnext[0] != nil {
		server := settings.Vnext[0]
		user, err := oneShareUser(proxy.Protocol, server.Users)
		if err != nil {
			return err
		}
		settings.Address, settings.Port = server.Address, server.Port
		settings.Id, settings.Flow, settings.Encryption = user.ID, user.Flow, user.Encryption
	}

	link.Fragment = shareName(proxy)
	link.Scheme = "vless"

	if link.Host, err = shareHost(proxy.Protocol, settings.Address, settings.Port); err != nil {
		return err
	}
	link.User = url.User(settings.Id)
	if len(settings.Flow) > 0 {
		link.RawQuery = addQuery(link.RawQuery, "flow", settings.Flow)
	}
	if len(settings.Encryption) > 0 {
		link.RawQuery = addQuery(link.RawQuery, "encryption", settings.Encryption)
	}

	return nil
}

func socksLink(proxy conf.OutboundDetourConfig, link *url.URL) error {
	settings, err := decodeOutboundSettings[conf.SocksClientConfig](proxy)
	if err != nil {
		return err
	}
	if settings.Address == nil && len(settings.Servers) == 1 && settings.Servers[0] != nil {
		server := settings.Servers[0]
		settings.Address, settings.Port = server.Address, server.Port
		// A SOCKS server may have no user at all.
		if len(server.Users) > 0 {
			user, err := oneShareUser(proxy.Protocol, server.Users)
			if err != nil {
				return err
			}
			settings.Username, settings.Password = user.Username, user.Password
		}
	}

	link.Fragment = shareName(proxy)
	link.Scheme = "socks"

	if link.Host, err = shareHost(proxy.Protocol, settings.Address, settings.Port); err != nil {
		return err
	}
	if strings.Contains(settings.Username, ":") {
		// The base64 form is split at its first colon, which would cut this name.
		link.User = url.UserPassword(settings.Username, settings.Password)
	} else {
		password := fmt.Sprintf("%s:%s", settings.Username, settings.Password)
		username := base64.StdEncoding.EncodeToString([]byte(password))
		link.User = url.User(username)
	}

	return nil
}

func httpLink(proxy conf.OutboundDetourConfig, link *url.URL) error {
	settings, err := decodeOutboundSettings[conf.HTTPClientConfig](proxy)
	if err != nil {
		return err
	}
	if settings.Address == nil && len(settings.Servers) == 1 && settings.Servers[0] != nil {
		server := settings.Servers[0]
		settings.Address, settings.Port = server.Address, server.Port
		if len(server.Users) > 0 {
			user, err := oneShareUser(proxy.Protocol, server.Users)
			if err != nil {
				return err
			}
			settings.Username, settings.Password = user.Username, user.Password
		}
	}

	link.Fragment = shareName(proxy)
	link.Scheme = "http"
	if proxy.StreamSetting != nil && strings.EqualFold(proxy.StreamSetting.Security, "tls") {
		link.Scheme = "https"
	}

	if link.Host, err = shareHost(proxy.Protocol, settings.Address, settings.Port); err != nil {
		return err
	}
	if settings.Username != "" || settings.Password != "" {
		link.User = url.UserPassword(settings.Username, settings.Password)
	}

	return nil
}

func trojanLink(proxy conf.OutboundDetourConfig, link *url.URL) error {
	settings, err := decodeOutboundSettings[conf.TrojanClientConfig](proxy)
	if err != nil {
		return err
	}
	if settings.Address == nil && len(settings.Servers) == 1 && settings.Servers[0] != nil {
		server := settings.Servers[0]
		settings.Address, settings.Port, settings.Password = server.Address, server.Port, server.Password
	}

	link.Fragment = shareName(proxy)
	link.Scheme = "trojan"

	if link.Host, err = shareHost(proxy.Protocol, settings.Address, settings.Port); err != nil {
		return err
	}
	link.User = url.User(settings.Password)

	return nil
}

func hysteriaLink(proxy conf.OutboundDetourConfig, link *url.URL) error {
	settings, err := decodeOutboundSettings[conf.HysteriaClientConfig](proxy)
	if err != nil {
		return err
	}

	link.Fragment = shareName(proxy)
	link.Scheme = "hysteria2"

	if link.Host, err = shareHost(proxy.Protocol, settings.Address, settings.Port); err != nil {
		return err
	}

	if proxy.StreamSetting != nil && proxy.StreamSetting.HysteriaSettings != nil {
		link.User = url.User(proxy.StreamSetting.HysteriaSettings.Auth)
	}

	return nil
}

func streamSettingsQuery(proxy conf.OutboundDetourConfig, link *url.URL) {
	streamSettings := proxy.StreamSetting
	if streamSettings == nil {
		if proxy.Protocol == "hysteria" {
			return
		}
		// Plain TCP is said as it is for a profile that has stream settings: a Trojan link without
		// "security" means TLS, and the link of a server must not change once it was imported.
		streamSettings = &conf.StreamConfig{}
	}
	query := link.RawQuery

	network := "raw"
	if streamSettings.Method != nil {
		network = shareNetwork(string(*streamSettings.Method))
	} else if streamSettings.Network != nil {
		network = shareNetwork(string(*streamSettings.Network))
	}

	if network == "hysteria" {
		// TLS params
		if streamSettings.TLSSettings != nil {
			sni := streamSettings.TLSSettings.ServerName
			if len(sni) > 0 {
				query = addQuery(query, "sni", sni)
			}
			fp := streamSettings.TLSSettings.Fingerprint
			if len(fp) > 0 {
				query = addQuery(query, "fp", fp)
			}
			alpn := streamSettings.TLSSettings.ALPN
			if alpn != nil && len(*alpn) > 0 {
				query = addQuery(query, "alpn", strings.Join(*alpn, ","))
			}
			ech := streamSettings.TLSSettings.ECHConfigList
			if len(ech) > 0 {
				query = addQuery(query, "ech", ech)
			}
			pcs := streamSettings.TLSSettings.PinnedPeerCertSha256
			if len(pcs) > 0 {
				query = addQuery(query, "pcs", pcs)
			}
			vcn := streamSettings.TLSSettings.VerifyPeerCertByName
			if len(vcn) > 0 {
				query = addQuery(query, "vcn", vcn)
			}
			if streamSettings.TLSSettings.AllowInsecure {
				query = addQuery(query, "insecure", "1")
			}
		}

		// QuicParams (bandwidth)
		if streamSettings.FinalMask != nil {
			for _, parameter := range hysteriaMaskQuery(streamSettings.FinalMask) {
				query = addQuery(query, parameter[0], parameter[1])
			}
		}
		link.RawQuery = query
		return
	}

	query = addQuery(query, "type", network)

	if len(streamSettings.Security) == 0 {
		streamSettings.Security = "none"
	}
	query = addQuery(query, "security", streamSettings.Security)

	switch network {
	case "raw", "tcp":
		// Xray reads either key and prefers the new one, as it does for XHTTP below.
		rawSettings := streamSettings.RAWSettings
		if rawSettings == nil {
			rawSettings = streamSettings.TCPSettings
		}
		if rawSettings == nil {
			break
		}

		headerConfig := rawSettings.HeaderConfig
		if headerConfig == nil {
			break
		}
		var header XrayRawSettingsHeader
		err := json.Unmarshal(headerConfig, &header)
		if err != nil {
			break
		}

		headerType := header.Type
		if len(headerType) > 0 {
			query = addQuery(query, "headerType", headerType)
			if header.Request == nil {
				break
			}
			path := header.Request.Path
			if len(path) > 0 {
				query = addQuery(query, "path", strings.Join(path, ","))
			}
			if header.Request.Headers == nil {
				break
			}
			host := header.Request.Headers.Host
			if len(host) > 0 {
				query = addQuery(query, "host", strings.Join(host, ","))
			}
		}
	case "kcp":
		if streamSettings.KCPSettings == nil {
			break
		}
		seed := streamSettings.KCPSettings.Seed
		if seed != nil && len(*seed) > 0 {
			query = addQuery(query, "seed", *seed)
		}
		// Links say mtu and tti as v2rayN and Xray's own share links do.
		if mtu := streamSettings.KCPSettings.Mtu; mtu != nil {
			query = addQuery(query, "mtu", strconv.FormatUint(uint64(*mtu), 10))
		}
		if tti := streamSettings.KCPSettings.Tti; tti != nil {
			query = addQuery(query, "tti", strconv.FormatUint(uint64(*tti), 10))
		}

		headerConfig := streamSettings.KCPSettings.HeaderConfig
		if headerConfig == nil {
			break
		}
		var header XrayFakeHeader
		err := json.Unmarshal(headerConfig, &header)
		if err != nil {
			break
		}

		headerType := header.Type
		if len(headerType) > 0 {
			query = addQuery(query, "headerType", headerType)
		}
	case "ws":
		if streamSettings.WSSettings == nil {
			break
		}
		path := streamSettings.WSSettings.Path
		if len(path) > 0 {
			query = addQuery(query, "path", path)
		}
		host := transportHost(streamSettings.WSSettings.Host, streamSettings.WSSettings.Headers)
		if len(host) > 0 {
			query = addQuery(query, "host", host)
		}
	case "grpc":
		if streamSettings.GRPCSettings == nil {
			break
		}
		mode := streamSettings.GRPCSettings.MultiMode
		if mode {
			query = addQuery(query, "mode", "multi")
		} else {
			query = addQuery(query, "mode", "gun")
		}
		serviceName := streamSettings.GRPCSettings.ServiceName
		if len(serviceName) > 0 {
			query = addQuery(query, "serviceName", serviceName)
		}
		authority := streamSettings.GRPCSettings.Authority
		if len(authority) > 0 {
			query = addQuery(query, "authority", authority)
		}
	case "httpupgrade":
		if streamSettings.HTTPUPGRADESettings == nil {
			break
		}
		host := transportHost(streamSettings.HTTPUPGRADESettings.Host, streamSettings.HTTPUPGRADESettings.Headers)
		if len(host) > 0 {
			query = addQuery(query, "host", host)
		}
		path := streamSettings.HTTPUPGRADESettings.Path
		if len(path) > 0 {
			query = addQuery(query, "path", path)
		}
	case "xhttp":
		xhttpSettings := streamSettings.XHTTPSettings
		if xhttpSettings == nil {
			xhttpSettings = streamSettings.SplitHTTPSettings
		}
		if xhttpSettings == nil {
			break
		}
		host := xhttpSettings.Host
		if len(host) > 0 {
			query = addQuery(query, "host", host)
		}
		path := xhttpSettings.Path
		if len(path) > 0 {
			query = addQuery(query, "path", path)
		}
		mode := xhttpSettings.Mode
		if len(mode) > 0 {
			query = addQuery(query, "mode", mode)
		}
		if extra := xhttpExtra(xhttpSettings); extra != "" {
			query = addQuery(query, "extra", extra)
		}
	}

	switch streamSettings.Security {
	case "tls":
		if streamSettings.TLSSettings == nil {
			// TLS with every setting at its default still has a name to say below.
			streamSettings.TLSSettings = &conf.TLSConfig{}
		}
		fp := streamSettings.TLSSettings.Fingerprint
		if len(fp) > 0 {
			query = addQuery(query, "fp", fp)
		}
		sni := streamSettings.TLSSettings.ServerName
		if sni == "" && network == "ws" && streamSettings.WSSettings != nil && transportHost(streamSettings.WSSettings.Host, streamSettings.WSSettings.Headers) != "" &&
			!isIPHost(link.Hostname()) {
			// Xray sends the server's own name; a link without "sni" is read as the WebSocket host.
			sni = link.Hostname()
		}
		if len(sni) > 0 {
			query = addQuery(query, "sni", sni)
		}
		alpn := streamSettings.TLSSettings.ALPN
		if alpn != nil && len(*alpn) > 0 {
			query = addQuery(query, "alpn", strings.Join(*alpn, ","))
		}
		ech := streamSettings.TLSSettings.ECHConfigList
		if len(ech) > 0 {
			query = addQuery(query, "ech", ech)
		}
		pcs := streamSettings.TLSSettings.PinnedPeerCertSha256
		if len(pcs) > 0 {
			query = addQuery(query, "pcs", pcs)
		}
		vcn := streamSettings.TLSSettings.VerifyPeerCertByName
		if len(vcn) > 0 {
			query = addQuery(query, "vcn", vcn)
		}
		if streamSettings.TLSSettings.AllowInsecure {
			query = addQuery(query, "insecure", "1")
		}
	case "reality":
		if streamSettings.REALITYSettings == nil {
			break
		}
		fp := streamSettings.REALITYSettings.Fingerprint
		if len(fp) > 0 {
			query = addQuery(query, "fp", fp)
		}
		sni := streamSettings.REALITYSettings.ServerName
		if len(sni) > 0 {
			query = addQuery(query, "sni", sni)
		}
		// Xray reads the key from either name and prefers "password".
		pbk := streamSettings.REALITYSettings.Password
		if len(pbk) == 0 {
			pbk = streamSettings.REALITYSettings.PublicKey
		}
		if len(pbk) > 0 {
			query = addQuery(query, "pbk", pbk)
		}
		sid := streamSettings.REALITYSettings.ShortId
		if len(sid) > 0 {
			query = addQuery(query, "sid", sid)
		}
		pqv := streamSettings.REALITYSettings.Mldsa65Verify
		if len(pqv) > 0 {
			query = addQuery(query, "pqv", pqv)
		}
		spx := streamSettings.REALITYSettings.SpiderX
		if len(spx) > 0 {
			query = addQuery(query, "spx", spx)
		}
	}

	if streamSettings.FinalMask != nil {
		if mask := setJSON(streamSettings.FinalMask); mask != nil {
			query = addQuery(query, "fm", string(mask))
		}
	}

	link.RawQuery = query
}

// shareNetwork gives a transport the name share links use; Xray JSON also takes the long ones.
func shareNetwork(name string) string {
	switch name = strings.ToLower(name); name {
	case "websocket":
		return "ws"
	case "splithttp":
		return "xhttp"
	case "mkcp":
		return "kcp"
	default:
		return name
	}
}

// xhttpExtra is the link's "extra": the XHTTP settings a link has no parameter of its own for, read the
// way Xray reads them (a profile's own "extra" replaces the settings beside the path). It names only
// what the server sets, so the link stays short enough for a QR code.
func xhttpExtra(settings *conf.SplitHTTPConfig) string {
	effective := *settings
	if raw := bytes.TrimSpace(settings.Extra); len(raw) > 0 && !bytes.Equal(raw, []byte("null")) {
		effective = conf.SplitHTTPConfig{}
		if json.Unmarshal(raw, &effective) != nil {
			return ""
		}
	}
	effective.Host, effective.Path, effective.Mode, effective.Extra = "", "", "", nil
	return string(setJSON(&effective))
}

// setJSON is the settings behind a pointer as JSON that names only the fields that are set; nil when
// none is. Xray reads a null "extra" or "h2Params" as a value, so settings kept inside a profile must not
// carry the unset ones.
func setJSON(settings any) json.RawMessage {
	value := reflect.ValueOf(settings)
	if value.Kind() != reflect.Pointer || value.IsNil() {
		return nil
	}
	restoreNilRawMessages(value)
	set := setFields(value.Elem())
	if set == nil {
		return nil
	}
	// Through a map, so that settings a profile keeps as raw JSON come out in one key order.
	text, err := json.Marshal(set)
	var ordered any
	decoder := json.NewDecoder(bytes.NewReader(text))
	decoder.UseNumber()
	if err != nil || decoder.Decode(&ordered) != nil {
		return nil
	}
	if text, err = json.Marshal(ordered); err != nil {
		return nil
	}
	return text
}

// hysteriaMaskQuery writes a Hysteria2 mask as the link's own parameters when they say all of it, the
// form other clients read, and as "fm" alone otherwise: the importer refuses the two when they disagree.
func hysteriaMaskQuery(mask *conf.FinalMask) [][2]string {
	var up, down, ports, obfs, obfsPassword, minPacketSize, maxPacketSize string
	var interval conf.Int32Range
	if mask.QuicParams != nil {
		up, down = string(mask.QuicParams.BrutalUp), string(mask.QuicParams.BrutalDown)
	}
	for _, layer := range mask.Udp {
		if layer.Settings == nil {
			continue
		}
		switch strings.ToLower(layer.Type) {
		case "udphop":
			var hop conf.UDPHop
			if json.Unmarshal(*layer.Settings, &hop) == nil && len(hop.RemotePorts.Range) > 0 {
				ports, interval = hop.RemotePorts.String(), hop.Interval
			}
		case "salamander":
			var salamander conf.Salamander
			if json.Unmarshal(*layer.Settings, &salamander) == nil {
				obfs, obfsPassword = "salamander", salamander.Password
				// A packet size range makes it gecko, which links say as 3x-ui and v2rayN do.
				if salamander.PacketSize.To > 0 {
					obfs = "gecko"
					minPacketSize, maxPacketSize = strconv.Itoa(int(salamander.PacketSize.From)), strconv.Itoa(int(salamander.PacketSize.To))
				}
			}
		}
	}
	if own, err := buildHy2FinalMask(up, down, ports, interval, obfs, obfsPassword, minPacketSize, maxPacketSize); err != nil || !sameMask(own, mask) {
		if text := setJSON(mask); text != nil {
			return [][2]string{{"fm", string(text)}}
		}
		return nil
	}
	var query [][2]string
	add := func(key, value string) {
		if value != "" {
			query = append(query, [2]string{key, value})
		}
	}
	add("up", up)
	add("down", down)
	add("ports", ports)
	if interval.Left != 0 || interval.Right != 0 {
		add("hop-interval", interval.String())
	}
	add("obfs", obfs)
	if obfs != "" {
		query = append(query, [2]string{"obfs-password", obfsPassword})
	}
	add("minPacketSize", minPacketSize)
	add("maxPacketSize", maxPacketSize)
	return query
}

// sameMask compares two masks by the settings they set, however each spells them.
func sameMask(a, b *conf.FinalMask) bool {
	text := func(mask *conf.FinalMask) string {
		if mask == nil {
			return ""
		}
		spelled := *mask
		spelled.Udp = append([]conf.Mask(nil), mask.Udp...)
		for index, layer := range spelled.Udp {
			var settings any
			switch strings.ToLower(layer.Type) {
			case "udphop":
				settings = &conf.UDPHop{}
			case "salamander":
				settings = &conf.Salamander{}
			}
			if settings == nil || layer.Settings == nil || json.Unmarshal(*layer.Settings, settings) != nil {
				continue
			}
			raw := setJSON(settings)
			spelled.Udp[index].Type, spelled.Udp[index].Settings = strings.ToLower(layer.Type), &raw
		}
		return string(setJSON(&spelled))
	}
	return text(a) == text(b)
}

func isIPHost(host string) bool {
	_, err := netip.ParseAddr(host)
	return err == nil
}

var jsonMarshalerType = reflect.TypeFor[json.Marshaler]()

// setFields is an addressable value as JSON without the fields left at their zero value, which read
// back the same; nil when nothing is set. Ranges and addresses marshal through their pointer methods.
func setFields(value reflect.Value) any {
	if value.IsZero() {
		return nil
	}
	if value.Kind() == reflect.Pointer && !value.Type().Implements(jsonMarshalerType) {
		// An empty object or a false behind a pointer is still a setting.
		if value = value.Elem(); value.Kind() != reflect.Struct || reflect.PointerTo(value.Type()).Implements(jsonMarshalerType) {
			return value.Addr().Interface()
		}
		return structFields(value)
	}
	if value.Kind() == reflect.Struct && !value.Type().Implements(jsonMarshalerType) &&
		!reflect.PointerTo(value.Type()).Implements(jsonMarshalerType) {
		return structFields(value)
	}
	if value.Kind() != reflect.Pointer && value.CanAddr() {
		return value.Addr().Interface()
	}
	return value.Interface()
}

func structFields(value reflect.Value) map[string]any {
	fields := map[string]any{}
	for index := range value.NumField() {
		field := value.Type().Field(index)
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if !field.IsExported() || name == "-" {
			continue
		}
		set := setFields(value.Field(index))
		if set == nil {
			continue
		}
		if embedded, ok := set.(map[string]any); ok && field.Anonymous && name == "" {
			for key, member := range embedded {
				fields[key] = member
			}
			continue
		}
		if name == "" {
			name = field.Name
		}
		fields[name] = set
	}
	return fields
}

func addQuery(rawQuery string, key, value string) string {
	v, err := url.ParseQuery(rawQuery)
	if err != nil {
		newPart := key + "=" + url.QueryEscape(value)
		if rawQuery == "" {
			return newPart
		}
		return rawQuery + "&" + newPart
	}
	v.Add(key, value)
	return v.Encode()
}
