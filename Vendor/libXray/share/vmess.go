package share

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/xtls/xray-core/infra/conf"
)

// https://github.com/2dust/v2rayN/wiki/%E5%88%86%E4%BA%AB%E9%93%BE%E6%8E%A5%E6%A0%BC%E5%BC%8F%E8%AF%B4%E6%98%8E(ver-2)
type vmessQrCode struct {
	Ps   string      `json:"ps,omitempty"`
	Add  string      `json:"add,omitempty"`
	Port interface{} `json:"port,omitempty"`
	Id   string      `json:"id,omitempty"`
	Scy  string      `json:"scy,omitempty"`
	Net  string      `json:"net,omitempty"`
	Type string      `json:"type,omitempty"`
	Host string      `json:"host,omitempty"`
	Path string      `json:"path,omitempty"`
	Tls  string      `json:"tls,omitempty"`
	Sni  string      `json:"sni,omitempty"`
	Alpn string      `json:"alpn,omitempty"`
	Fp   string      `json:"fp,omitempty"`

	// v2rayN's certificate policy: insecure "1", verify-by-name and pinned SHA-256.
	Insecure string `json:"insecure,omitempty"`
	Vcn      string `json:"vcn,omitempty"`
	Pcs      string `json:"pcs,omitempty"`
	// Marzban writes "allowInsecure": 1; other panels a string or a boolean.
	AllowInsecure json.RawMessage `json:"allowInsecure,omitempty"`

	// Marzban's REALITY settings, beside "tls": "reality".
	Pbk string `json:"pbk,omitempty"`
	Sid string `json:"sid,omitempty"`
	Spx string `json:"spx,omitempty"`
	Pqv string `json:"pqv,omitempty"`
}

func parseVMessQrCode(text string) (*conf.OutboundDetourConfig, error) {
	var qrcode vmessQrCode
	if err := json.Unmarshal([]byte(text), &qrcode); err != nil {
		return nil, err
	}
	// The format has no FinalMask field, so an "fm" is left unread. One that asks for XDNS, as an
	// object or as its text, would import as a plain mKCP server.
	if value, err := decodeStrictJSON([]byte(text)); err == nil {
		fields, _ := value.(map[string]any)
		fm := foldedValue(fields, "fm")
		if mask, isText := fm.(string); isText {
			fm, _ = decodeStrictJSON([]byte(mask))
		}
		if xdnsLinkFinalMask(fm) {
			return nil, errXDNSCarrier
		}
	}
	return qrcode.outbound()
}

func (proxy vmessQrCode) outbound() (*conf.OutboundDetourConfig, error) {
	outbound := &conf.OutboundDetourConfig{}
	outbound.Protocol = "vmess"
	setOutboundName(outbound, proxy.Ps)

	settings := conf.VMessOutboundConfig{}
	settings.Address = parseAddress(proxy.Add)
	portStr := fmt.Sprintf("%v", proxy.Port)
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return nil, fmt.Errorf("invalid endpoint port")
	}
	settings.Port = uint16(port)
	settings.ID = proxy.Id
	settings.Security = proxy.Scy

	settingsRawMessage, err := convertJsonToRawMessage(settings)
	if err != nil {
		return nil, err
	}
	outbound.Settings = &settingsRawMessage

	streamSettings, err := buildStreamFromTransportFields(transportFieldsFromVmessQR(proxy))
	if err != nil {
		return nil, err
	}
	if err := proxy.parseSecurity(streamSettings); err != nil {
		return nil, err
	}
	outbound.StreamSetting = streamSettings
	return outbound, nil
}

func (proxy vmessQrCode) parseSecurity(streamSettings *conf.StreamConfig) error {
	tlsSettings := &conf.TLSConfig{}
	tlsSettings.Fingerprint = shareFingerprint(proxy.Fp)
	tlsSettings.ServerName = proxy.Sni
	// Either key turns verification off.
	switch string(bytes.TrimSpace(proxy.AllowInsecure)) {
	case `1`, `"1"`, `true`, `"true"`:
		tlsSettings.AllowInsecure = true
	default:
		tlsSettings.AllowInsecure = proxy.Insecure == "1"
	}
	tlsSettings.VerifyPeerCertByName = proxy.Vcn
	tlsSettings.PinnedPeerCertSha256 = proxy.Pcs
	if proxy.Alpn != "" {
		tlsSettings.ALPN = new(conf.StringList(strings.Split(proxy.Alpn, ",")))
	}

	if security := strings.ToLower(strings.TrimSpace(proxy.Tls)); security == "" {
		streamSettings.Security = "none"
	} else {
		streamSettings.Security = security
	}

	network, err := streamSettings.Network.Build()
	if err != nil {
		return err
	}
	// some link omits too many params, here is some fixing
	if network == "websocket" && tlsSettings.ServerName == "" &&
		streamSettings.WSSettings != nil && streamSettings.WSSettings.Host != "" {
		tlsSettings.ServerName = streamSettings.WSSettings.Host
	}

	switch streamSettings.Security {
	case "tls":
		streamSettings.TLSSettings = tlsSettings
	case "reality":
		// Without the server's public key a REALITY handshake cannot be made.
		if proxy.Pbk == "" {
			return fmt.Errorf("VMess REALITY server without a public key")
		}
		streamSettings.REALITYSettings = &conf.REALITYConfig{
			Fingerprint: tlsSettings.Fingerprint, ServerName: proxy.Sni,
			Password: proxy.Pbk, PublicKey: proxy.Pbk, ShortId: proxy.Sid, SpiderX: proxy.Spx, Mldsa65Verify: proxy.Pqv,
		}
	}
	return nil
}
