package share

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/xtls/xray-core/infra/conf"
)

// errXDNSCarrier refuses a link whose "fm" asks for XDNS wherever a link becomes a typed
// outbound: only the bounded VLESS form (xdnsLinkProfile) carries the mask, and no other link is
// read as an XDNS profile or as the plain server it would be without the mask.
var errXDNSCarrier = errors.New("XDNS is only accepted on a VLESS link")

// xdnsLinkFinalMask reports a decoded "fm" that asks for XDNS: an object whose udp list has an
// entry of type xdns, in any case.
func xdnsLinkFinalMask(fm any) bool {
	mask, _ := fm.(map[string]any)
	return xdnsMaskType(mask)
}

// linkAsksXDNS reports a link with such an "fm" among however many it names.
func linkAsksXDNS(link *url.URL) bool {
	for _, text := range link.Query()["fm"] {
		if mask, _ := strictFinalMask(text); xdnsLinkFinalMask(mask) {
			return true
		}
	}
	return false
}

// xdnsStream reports stream settings whose FinalMask lists an XDNS UDP mask, as Xray reads them.
func xdnsStream(stream *conf.StreamConfig) bool {
	if stream != nil && stream.FinalMask != nil {
		for _, mask := range stream.FinalMask.Udp {
			if strings.EqualFold(mask.Type, "xdns") {
				return true
			}
		}
	}
	return false
}

// xdnsLiteralJSON decodes strict JSON with its number literals kept.
func xdnsLiteralJSON(raw []byte) (any, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	return decodeStrictJSONFrom(decoder)
}

// xdnsLinkNumber is a decimal integer with no sign and no leading zero.
var xdnsLinkNumber = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)

// xdnsLinkProfile converts the bounded VLESS share form of an XDNS profile,
//
//	vless://ID@HOST:PORT?encryption=none&security=tls&sni=NAME&type=kcp&mtu=N&tti=N&fm=MASK#name
//
// to the profile it says and the link's name. Each field comes at most once and no other field
// is taken, so nothing the link names is dropped; "encryption", "mtu" and "tti" may be absent.
// The mask is kept as the link's strict JSON, number literals included, not through Xray's types.
// The profile is not checked here: the caller's client policy decides whether it is accepted.
func xdnsLinkProfile(u *url.URL) (raw []byte, name string, err error) {
	refuse := func(detail string) ([]byte, string, error) { return nil, "", errors.New("XDNS link: " + detail) }
	if u.Scheme != "vless" {
		return nil, "", errXDNSCarrier
	}
	fields := map[string]string{}
	for _, part := range strings.Split(u.RawQuery, "&") {
		if part == "" {
			continue
		}
		rawKey, rawValue, _ := strings.Cut(part, "=")
		key, keyErr := url.QueryUnescape(rawKey)
		value, valueErr := url.QueryUnescape(rawValue)
		switch key {
		case "encryption", "security", "sni", "type", "mtu", "tti", "fm":
		default:
			return refuse("a field outside the form")
		}
		if _, seen := fields[key]; seen || keyErr != nil || valueErr != nil {
			return refuse("a field is repeated or malformed")
		}
		fields[key] = value
	}
	text, present, err := linkFinalMask(u.RawQuery, u.Query())
	if err != nil || !present {
		return refuse("no FinalMask")
	}
	if _, err := strictFinalMask(text); err != nil {
		return nil, "", err
	}
	mask, err := xdnsLiteralJSON([]byte(text))
	if err != nil || !xdnsLinkFinalMask(mask) {
		return refuse("the FinalMask is not an XDNS mask")
	}
	if encryption, named := fields["encryption"]; named && encryption != "none" {
		return refuse("encryption is not none")
	}
	if fields["security"] != "tls" || fields["sni"] == "" || (fields["type"] != "kcp" && fields["type"] != "mkcp") {
		return refuse("not TLS to a named server over mKCP")
	}
	stream := map[string]any{"network": "kcp", "security": "tls",
		"tlsSettings": map[string]any{"serverName": fields["sni"]}, "finalmask": mask}
	kcp := map[string]any{}
	for _, key := range []string{"mtu", "tti"} {
		if value, named := fields[key]; named {
			if !xdnsLinkNumber.MatchString(value) {
				return refuse(key + " is not a decimal integer")
			}
			kcp[key] = json.Number(value)
			stream["kcpSettings"] = kcp
		}
	}
	port, err := clientPort(u)
	if err != nil {
		return nil, "", err
	}
	id, err := url.PathUnescape(u.User.String())
	if err != nil {
		return nil, "", err
	}
	raw, err = json.Marshal(map[string]any{"outbounds": []any{map[string]any{
		"tag": "proxy", "protocol": "vless", "streamSettings": stream,
		"settings": map[string]any{"vnext": []any{map[string]any{"address": u.Hostname(), "port": port,
			"users": []any{map[string]any{"id": id, "encryption": "none"}}}}},
	}}})
	return raw, u.Fragment, err
}

// xdnsShareLink is the bounded VLESS link of an XDNS profile, with "remarks" as its name, when
// the link says all of the profile: converting it gives the same profile back, the outbound's
// tag aside. The mask is written as the profile writes it, key order included.
func xdnsShareLink(raw []byte) (string, bool) {
	value, err := xdnsLiteralJSON(raw)
	root, _ := value.(map[string]any)
	outbound, one := xdnsOne(root["outbounds"])
	var written struct {
		Outbounds []struct {
			StreamSettings struct {
				FinalMask json.RawMessage `json:"finalmask"`
			} `json:"streamSettings"`
		} `json:"outbounds"`
	}
	var mask bytes.Buffer
	if err != nil || !one || !utf8.Valid(raw) || json.Unmarshal(raw, &written) != nil || len(written.Outbounds) != 1 ||
		json.Compact(&mask, written.Outbounds[0].StreamSettings.FinalMask) != nil {
		return "", false
	}
	name, named := root["remarks"].(string)
	_, hasName := root["remarks"]
	_, tagged := outbound["tag"].(string)
	if _, hasTag := outbound["tag"]; hasName != named || hasTag != tagged {
		return "", false
	}
	settings, _ := outbound["settings"].(map[string]any)
	server, _ := xdnsOne(settings["vnext"])
	user, _ := xdnsOne(server["users"])
	stream, _ := outbound["streamSettings"].(map[string]any)
	tls, _ := stream["tlsSettings"].(map[string]any)
	kcp, _ := stream["kcpSettings"].(map[string]any)
	address, _ := server["address"].(string)
	port, _ := server["port"].(json.Number)
	id, _ := user["id"].(string)
	sni, _ := tls["serverName"].(string)
	query := "encryption=none&security=tls&sni=" + url.QueryEscape(sni) + "&type=kcp"
	for _, key := range []string{"mtu", "tti"} {
		if number, ok := kcp[key].(json.Number); ok {
			query += "&" + key + "=" + url.QueryEscape(string(number))
		}
	}
	link := (&url.URL{Scheme: "vless", User: url.User(id), Host: net.JoinHostPort(address, string(port)),
		RawQuery: query + "&fm=" + url.QueryEscape(mask.String()), Fragment: name}).String()

	parsed, err := parseClientLink(link)
	if err != nil {
		return "", false
	}
	converted, convertedName, err := xdnsLinkProfile(parsed)
	if err != nil || convertedName != name {
		return "", false
	}
	again, err := xdnsLiteralJSON(converted)
	delete(root, "remarks")
	outbound["tag"] = "proxy"
	if err != nil || !reflect.DeepEqual(again, any(root)) {
		return "", false
	}
	return link, true
}
