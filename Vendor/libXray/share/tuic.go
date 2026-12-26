package share

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/xtls/xray-core/infra/conf"
	"gopkg.in/yaml.v3"
)

func (proxy xrayShareLink) tuicOutbound() (*conf.OutboundDetourConfig, error) {
	u := proxy.link
	// NekoBox writes "host:port/?query"; any other path is not TUIC's.
	if u.Opaque != "" || (u.Path != "" && u.Path != "/") || u.User == nil {
		return nil, fmt.Errorf("invalid TUIC v5 URI")
	}
	if strings.Contains(u.Hostname(), ":") && !strings.HasPrefix(u.Host, "[") {
		return nil, fmt.Errorf("TUIC IPv6 URI requires brackets")
	}
	uuid := u.User.Username()
	password, present := u.User.Password()
	if !present {
		// v2rayN percent-encodes the colon, so the password arrives inside the user name.
		uuid, password, present = strings.Cut(uuid, ":")
	}
	if !present {
		return nil, fmt.Errorf("TUIC v5 requires UUID and password")
	}
	port, err := clientPort(u)
	if err != nil {
		return nil, fmt.Errorf("invalid TUIC server port")
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, fmt.Errorf("invalid TUIC URI parameters")
	}
	for key, values := range query {
		switch key {
		// The "fp" some panels add to every link says nothing here: TUIC's QUIC handshake has no
		// browser fingerprint, and the core no setting for one.
		case "sni", "alpn", "congestion_control", "udp_relay_mode", "allow_insecure", "allowInsecure", "insecure", "fp", "reduce_rtt", "disable_sni":
		default:
			return nil, fmt.Errorf("unsupported TUIC URI parameter")
		}
		if len(values) != 1 {
			return nil, fmt.Errorf("duplicate TUIC URI parameter")
		}
	}
	// Panels write the names in any case; the core reads them in lower case.
	settings := &conf.TUICClientConfig{Address: new(parseAddress(u.Hostname())), Port: port, UUID: uuid, Password: &password,
		CongestionControl: strings.ToLower(query.Get("congestion_control")), UDPRelayMode: strings.ToLower(query.Get("udp_relay_mode"))}
	// sing-box and Clash name the 0-RTT handshake reduce_rtt.
	if reduce, ok := query["reduce_rtt"]; ok {
		switch reduce[0] {
		case "0", "false":
		case "1", "true":
			settings.ZeroRTTHandshake = true
		default:
			return nil, fmt.Errorf("invalid TUIC reduce_rtt flag")
		}
	}
	if disable, ok := query["disable_sni"]; ok {
		switch disable[0] {
		case "0", "false":
		case "1", "true":
			// The core names the server in every TLS handshake.
			return nil, fmt.Errorf("TUIC disable_sni is not supported")
		default:
			return nil, fmt.Errorf("invalid TUIC disable_sni flag")
		}
	}
	tls := &conf.TLSConfig{ServerName: u.Hostname(), ALPN: new(conf.StringList([]string{"h3"}))}
	if sni, ok := query["sni"]; ok {
		if sni[0] == "" {
			return nil, fmt.Errorf("empty TUIC SNI")
		}
		tls.ServerName = sni[0]
	}
	if alpn, ok := query["alpn"]; ok {
		tls.ALPN = new(conf.StringList(strings.Split(alpn[0], ",")))
	}
	// Panels write the flag under any of the aliases other link types accept; they must agree.
	var insecureSeen bool
	for _, key := range []string{"allow_insecure", "allowInsecure", "insecure"} {
		values, ok := query[key]
		if !ok {
			continue
		}
		var insecure bool
		switch values[0] {
		case "0", "false":
		case "1", "true":
			insecure = true
		default:
			return nil, fmt.Errorf("invalid TUIC verification flag")
		}
		if insecureSeen && insecure != tls.AllowInsecure {
			return nil, fmt.Errorf("conflicting TUIC verification flags")
		}
		insecureSeen, tls.AllowInsecure = true, insecure
	}
	return tuicOutbound(settings, tls, u.Fragment)
}

func tuicOutbound(settings *conf.TUICClientConfig, tls *conf.TLSConfig, name string) (*conf.OutboundDetourConfig, error) {
	if _, err := settings.Build(); err != nil {
		return nil, err
	}
	raw, err := convertJsonToRawMessage(settings)
	if err != nil {
		return nil, err
	}
	outbound := &conf.OutboundDetourConfig{Protocol: "tuic", Settings: &raw, StreamSetting: &conf.StreamConfig{Security: "tls", TLSSettings: tls}}
	if _, err := outbound.Build(); err != nil {
		return nil, err
	}
	// TUIC profiles are runnable even through the legacy converter. Keep the
	// display name in the tag; SendThrough is a real socket bind address.
	outbound.Tag = name
	return outbound, nil
}

func (proxy ClashProxy) tuicOutbound() (*conf.OutboundDetourConfig, error) {
	password := proxy.Password
	settings := &conf.TUICClientConfig{Address: new(parseAddress(proxy.Server)), Port: proxy.Port, UUID: proxy.Uuid, Password: &password,
		CongestionControl: proxy.CongestionController, UDPRelayMode: proxy.UDPRelayMode, ZeroRTTHandshake: proxy.ReduceRTT}
	if proxy.HeartbeatInterval != nil {
		ms := *proxy.HeartbeatInterval
		if ms <= 0 || ms > int64((time.Duration(1<<63-1))/time.Millisecond) {
			return nil, fmt.Errorf("invalid TUIC heartbeat interval")
		}
		settings.Heartbeat = (time.Duration(ms) * time.Millisecond).String()
	}
	sni := proxy.Sni
	if sni == "" {
		sni = proxy.Servername
	}
	if sni == "" {
		sni = proxy.Server
	}
	alpn := conf.StringList(proxy.Alpn)
	if proxy.Alpn == nil {
		alpn = conf.StringList{"h3"}
	}
	outbound, err := tuicOutbound(settings, &conf.TLSConfig{ServerName: sni, ALPN: &alpn, AllowInsecure: proxy.SkipCertVerify, PinnedPeerCertSha256: proxy.PinSHA256}, proxy.Name)
	if err != nil {
		return nil, err
	}
	if proxy.IPVersion != "" {
		strategies := map[string]string{"dual": "AsIs", "ipv4": "ForceIPv4", "ipv6": "ForceIPv6", "ipv4-prefer": "UseIPv4v6", "ipv6-prefer": "UseIPv6v4"}
		strategy, ok := strategies[proxy.IPVersion]
		if !ok {
			return nil, fmt.Errorf("invalid TUIC IP version")
		}
		outbound.TargetStrategy = strategy
	}
	return outbound, nil
}

// clashValue is what a key of a strict Clash proxy may hold.
type clashValue int

const (
	clashAny clashValue = iota + 1
	clashText
	clashFlag
	clashOnlyTrue
	clashOnlyFalse
)

var tuicClashFields = map[string]clashValue{"name": clashText, "type": clashAny, "server": clashText, "port": clashAny, "uuid": clashText, "password": clashText,
	"sni": clashText, "servername": clashText, "alpn": clashAny, "skip-cert-verify": clashFlag, "congestion-controller": clashText, "udp-relay-mode": clashText,
	"reduce-rtt": clashFlag, "heartbeat-interval": clashAny, "ip-version": clashText, "pin-sha256": clashText, "udp": clashOnlyTrue, "tls": clashOnlyTrue}

// strictClashFields reads a proxy's keys and refuses one that allowed does not list or whose value
// it does not take. The user key and the password must be there, or the error is missing.
func strictClashFields(node *yaml.Node, protocol string, allowed map[string]clashValue, user, missing string) (map[string]any, error) {
	var fields map[string]any
	if err := node.Decode(&fields); err != nil {
		return nil, err
	}
	for key := range fields {
		if allowed[key] == 0 {
			return nil, fmt.Errorf("unsupported %s Clash field", protocol)
		}
	}
	for _, key := range []string{user, "password"} {
		if _, ok := fields[key].(string); !ok {
			return nil, errors.New(missing)
		}
	}
	for key, value := range fields {
		if _, ok := value.(string); !ok && allowed[key] == clashText {
			return nil, fmt.Errorf("invalid %s text field", protocol)
		}
	}
	for key, value := range fields {
		want := allowed[key]
		flag, ok := value.(bool)
		if want >= clashFlag && !ok || want == clashOnlyTrue && !flag || want == clashOnlyFalse && flag {
			return nil, fmt.Errorf("unsupported %s boolean field", protocol)
		}
	}
	return fields, nil
}

// TUIC is strict even in the legacy converter: do not discard transport/security tuning.
func (proxy *ClashProxy) UnmarshalYAML(node *yaml.Node) error {
	type plain ClashProxy
	if err := node.Decode((*plain)(proxy)); err != nil {
		return err
	}
	proxy.Network = strings.ToLower(proxy.Network)
	if proxy.Type == "shadowquic" {
		return proxy.decodeShadowQUIC(node)
	}
	if proxy.Type != "tuic" {
		return nil
	}
	fields, err := strictClashFields(node, "TUIC", tuicClashFields, "uuid", "TUIC v5 requires text UUID and password")
	if err != nil {
		return err
	}
	if proxy.Sni != "" && proxy.Servername != "" && proxy.Sni != proxy.Servername {
		return fmt.Errorf("conflicting TUIC TLS names")
	}
	if value, exists := fields["heartbeat-interval"]; exists {
		if _, ok := value.(int); !ok {
			if _, ok := value.(int64); !ok {
				return fmt.Errorf("TUIC heartbeat must be integer milliseconds")
			}
		}
	}
	return nil
}

func tuicLink(proxy conf.OutboundDetourConfig, link *url.URL) error {
	settings, err := decodeOutboundSettings[conf.TUICClientConfig](proxy)
	if err != nil {
		return err
	}
	if _, err := proxy.Build(); err != nil {
		return err
	}
	if settings.ZeroRTTHandshake || (settings.Heartbeat != "" && settings.Heartbeat != "10s") || proxy.SendThrough != nil || proxy.TargetStrategy != "" || proxy.StreamSetting.SocketSettings != nil {
		return fmt.Errorf("TUIC options require sharing the complete profile")
	}
	tls := proxy.StreamSetting.TLSSettings
	// Comparing supported fields against the complete TLS object avoids lossy export.
	representable := &conf.TLSConfig{ServerName: tls.ServerName, ALPN: tls.ALPN, AllowInsecure: tls.AllowInsecure}
	actual, _ := json.Marshal(tls)
	expected, _ := json.Marshal(representable)
	if string(actual) != string(expected) {
		return fmt.Errorf("TUIC TLS policy requires sharing the complete profile")
	}
	for _, alpn := range *tls.ALPN {
		if strings.Contains(alpn, ",") {
			return fmt.Errorf("TUIC ALPN requires full profile")
		}
	}
	link.Scheme, link.Host, link.User, link.Fragment = "tuic", settings.Address.String()+":"+strconv.Itoa(int(settings.Port)), url.UserPassword(settings.UUID, *settings.Password), shareName(proxy)
	query := url.Values{}
	if tls.ServerName != "" {
		query.Set("sni", tls.ServerName)
	}
	query.Set("alpn", strings.Join(*tls.ALPN, ","))
	if tls.AllowInsecure {
		query.Set("allow_insecure", "1")
	}
	if settings.CongestionControl != "" {
		query.Set("congestion_control", settings.CongestionControl)
	}
	if settings.UDPRelayMode != "" {
		query.Set("udp_relay_mode", settings.UDPRelayMode)
	}
	link.RawQuery = query.Encode()
	return nil
}
