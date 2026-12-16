package share

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet/tls"
)

// versionedFingerprint is a browser fingerprint named with its version, as "chrome_120".
var versionedFingerprint = regexp.MustCompile(`^(chrome|firefox|safari|ios|android|edge|360|qq)_[0-9][0-9a-z_]*$`)

// shareFingerprint is the uTLS fingerprint a link names. Some links name a browser with its version,
// which Xray does not know by that name: the browser's own preset, its current version, stands for it.
func shareFingerprint(name string) string {
	lower := strings.ToLower(name)
	if lower == "unsafe" || tls.GetFingerprint(lower) != nil {
		return name
	}
	if match := versionedFingerprint.FindStringSubmatch(lower); match != nil {
		return match[1]
	}
	return name
}

func (proxy xrayShareLink) streamSettings(link *url.URL) (*conf.StreamConfig, error) {
	query := link.Query()

	fields := transportFieldsFromURLQuery(query)
	var err error
	if fields.FMJSON, _, err = linkFinalMask(link.RawQuery, query); err != nil {
		return nil, err
	}
	streamSettings, err := buildStreamFromTransportFields(fields)
	if err != nil {
		return nil, err
	}

	if err := proxy.parseSecurityFromURL(link, streamSettings); err != nil {
		return nil, err
	}
	return streamSettings, nil
}

func (proxy xrayShareLink) parseSecurityFromURL(link *url.URL, streamSettings *conf.StreamConfig) error {
	query := link.Query()

	tlsSettings := &conf.TLSConfig{}
	realitySettings := &conf.REALITYConfig{}

	fp := shareFingerprint(query.Get("fp"))
	tlsSettings.Fingerprint = fp
	realitySettings.Fingerprint = fp

	sni := query.Get("sni")
	tlsSettings.ServerName = sni
	realitySettings.ServerName = sni

	// Standard Base64 or "name+https://resolver": a "+" in it is never a space.
	tlsSettings.ECHConfigList = plusKeptQueryValue(link.RawQuery, "ech", query.Get("ech"))
	tlsSettings.PinnedPeerCertSha256 = query.Get("pcs")
	if tlsSettings.PinnedPeerCertSha256 == "" {
		// Hysteria2 links carry the pin as pinSHA256.
		tlsSettings.PinnedPeerCertSha256 = query.Get("pinSHA256")
	}
	tlsSettings.VerifyPeerCertByName = query.Get("vcn")

	if alpn := query.Get("alpn"); alpn != "" {
		tlsSettings.ALPN = new(conf.StringList(strings.Split(alpn, ",")))
	}

	// Clients spell the certificate policy three ways.
	for _, key := range []string{"insecure", "allowInsecure", "allow_insecure"} {
		if value := query.Get(key); value == "1" || value == "true" {
			tlsSettings.AllowInsecure = true
		}
	}

	pbk := query.Get("pbk")
	realitySettings.Password = pbk
	realitySettings.PublicKey = pbk
	realitySettings.ShortId = query.Get("sid")
	realitySettings.Mldsa65Verify = query.Get("pqv")
	realitySettings.SpiderX = query.Get("spx")

	security := strings.ToLower(strings.TrimSpace(query.Get("security")))
	if security == "" {
		streamSettings.Security = "none"
	} else {
		streamSettings.Security = security
	}

	switch proxy.link.Scheme {
	case "trojan":
		if security == "" {
			streamSettings.Security = "tls"
		}
	case "hysteria2", "hy2", "https":
		if streamSettings.Security == "none" {
			streamSettings.Security = "tls"
		}
	}

	network, err := streamSettings.Network.Build()
	if err != nil {
		return err
	}
	if network == "websocket" && tlsSettings.ServerName == "" &&
		streamSettings.WSSettings != nil && streamSettings.WSSettings.Host != "" {
		tlsSettings.ServerName = streamSettings.WSSettings.Host
	}

	switch streamSettings.Security {
	case "tls":
		streamSettings.TLSSettings = tlsSettings
	case "reality":
		streamSettings.REALITYSettings = realitySettings
	}
	return nil
}
