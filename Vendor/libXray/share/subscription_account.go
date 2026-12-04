package share

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"
)

// 3x-ui serves its account page as JSON ("?format=info", or a subscription link that names that
// page): "sId", "enabled", "isOnline", byte counters and links to the subscription in each format.
type accountPage struct {
	fields map[string]json.RawMessage
}

func readAccountPage(body string) (accountPage, bool) {
	trimmed := bytes.TrimSpace([]byte(body))
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return accountPage{}, false
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(trimmed, &fields) != nil {
		return accountPage{}, false
	}
	page := accountPage{fields}
	_, id := page.text("sId")
	_, enabled := page.flag("enabled")
	return page, id && enabled
}

// text is a JSON string; null is not one.
func (p accountPage) text(key string) (string, bool) {
	raw := bytes.TrimSpace(p.fields[key])
	var value string
	if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &value) != nil {
		return "", false
	}
	return value, true
}

func (p accountPage) flag(key string) (bool, bool) {
	raw := bytes.TrimSpace(p.fields[key])
	switch string(raw) {
	case "true":
		return true, true
	case "false":
		return false, true
	}
	return false, false
}

// number is a non-negative whole JSON number: no fraction, exponent, sign or quotes.
func (p accountPage) number(key string) (int64, bool) {
	return wholeNumber(string(bytes.TrimSpace(p.fields[key])))
}

// formatLinks are the page's links to the subscription in each format that a feed may use. With
// origins given, only the links on one of them count: 3x-ui writes its links from its own listener,
// so one behind a reverse proxy names a port nobody reaches (a live 3x-ui 3.11 behind nginx on
// :2096 named :12096), and an app that keeps such a link fails every refresh in that format.
func (p accountPage) formatLinks(origins ...string) map[string]string {
	links := map[string]string{}
	for format, key := range map[string]string{"raw": "subUrl", "json": "subJsonUrl", "clash": "subClashUrl"} {
		if text, ok := p.text(key); ok {
			if link, ok := ProviderURL(text, true); ok && (len(origins) == 0 || slices.Contains(origins, origin(link))) {
				links[format] = link
			}
		}
	}
	return links
}

// effectiveURL is a URL as a server sees it: scheme and host in lower case, the default port
// written out, an empty path as "/"; the path and query keep their escapes.
func effectiveURL(text string) (*url.URL, bool) {
	u, err := url.Parse(text)
	if err != nil || u.Hostname() == "" {
		return nil, false
	}
	scheme := strings.ToLower(u.Scheme)
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[scheme]
	}
	u.Scheme, u.Host = scheme, net.JoinHostPort(strings.ToLower(u.Hostname()), port)
	if u.Path == "" && u.RawPath == "" {
		u.Path = "/"
	}
	u.User, u.Fragment, u.RawFragment = nil, "", ""
	return u, true
}

func sameURL(a, b string) bool {
	left, okLeft := effectiveURL(a)
	right, okRight := effectiveURL(b)
	if !okLeft || !okRight {
		return a == b
	}
	return left.String() == right.String()
}

func origin(text string) string {
	u, ok := effectiveURL(text)
	if !ok {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// subscriptionOrigins are the origins a fetch of request reaches as the subscription itself: its
// URL, its mirrors and the provider's fallback URL, which all present the subscription's device ID.
func subscriptionOrigins(request SubscriptionFetchRequest) []string {
	origins := []string{origin(request.URL)}
	for _, host := range request.FallbackHosts {
		if mirror, err := SubscriptionMigrationURL(request.URL, nil, map[string]string{"new-domain": host}); err == nil && mirror != "" {
			origins = append(origins, origin(mirror))
		}
	}
	if fallback := SubscriptionFallbackURL(request.URL, nil, map[string]string{"fallback-url": request.FallbackURL}); fallback != "" {
		origins = append(origins, origin(fallback))
	}
	return origins
}

var migrationKeys = []string{"new-url", "new-domain", "fallback-url"}

// followAccountPage takes a subscription whose link answers with 3x-ui's account page to the feed
// that page names (Elarni): JSON, raw or Clash, in that order, through the same approvals. Only
// once, and never back to the page itself. On the subscription's own origins the feed request is
// the subscription's (its device ID and connect overrides); elsewhere it is that host's own. The
// reply names the formats the page offered, and keeps what the page's headers said about hiding
// the URL and moving the subscription.
func followAccountPage(request SubscriptionFetchRequest, fetch func(SubscriptionFetchRequest) (any, error)) (any, error) {
	first := request
	first.reportDestinations = true
	result, err := fetch(first)
	reply, ok := result.(map[string]any)
	if err != nil || !ok {
		return result, err
	}
	destinations, _ := reply["destinations"].([]string)
	delete(reply, "destinations")
	body, _ := reply["body"].(string)
	page, ok := readAccountPage(body)
	if !ok {
		return reply, nil
	}
	links := page.formatLinks()
	final, _ := reply["url"].(string)
	target := ""
	for _, format := range []string{"json", "raw", "clash"} {
		if link := links[format]; link != "" && !sameURL(link, final) && !sameURL(link, request.URL) {
			target = link
			break
		}
	}
	if target == "" {
		return nil, errors.New("invalid_feed")
	}
	next := request
	next.URL = target
	next.EncounteredChain, _ = reply["approvedChain"].([]string)
	next.destinations = destinations
	if slices.Contains(subscriptionOrigins(request), origin(target)) {
		next.identity = request.URL
	} else {
		next.ConnectAddress, next.HTTPHost = "", ""
	}
	if strings.HasPrefix(target, "http:") {
		// Connect overrides and TLS fragmentation are for HTTPS; a cleartext feed gets its own warning.
		next.ConnectAddress, next.HTTPHost, next.FragmentLength, next.FragmentInterval = "", "", "", ""
	}
	// The mirrors, the fallback URL and the stored copy's validators belong to the subscription's link.
	next.FallbackHosts, next.FallbackURL, next.ETag, next.LastModified = nil, "", "", ""
	result, err = fetch(next)
	followed, ok := result.(map[string]any)
	if err != nil || !ok {
		return result, err
	}
	if _, warning := followed["warning"]; warning {
		return followed, nil
	}
	body, _ = followed["body"].(string)
	if _, again := readAccountPage(body); again {
		return nil, errors.New("invalid_feed")
	}
	// The next refresh asks the subscription's link again, which these validators do not describe.
	delete(followed, "etag")
	delete(followed, "lastModified")
	// The links kept are those on an origin that answers as the subscription or served this feed.
	followed["formatLinks"] = page.formatLinks(append(subscriptionOrigins(request), origin(final), origin(target))...)
	headers, _ := followed["headers"].(map[string]string)
	pageHeaders, _ := reply["headers"].(map[string]string)
	if headers != nil {
		if hide, ok := page.flag("hide_url"); ok && hide {
			headers["hide-url"] = "true"
		}
		switch strings.ToLower(strings.TrimSpace(pageHeaders["hide-url"])) {
		case "1", "true", "yes":
			headers["hide-url"] = pageHeaders["hide-url"]
		}
		// The page answered the subscription's own link: its move hints are about that link.
		for _, key := range migrationKeys {
			if value, ok := pageHeaders[key]; ok {
				headers[key] = value
			}
		}
	}
	return followed, nil
}

// AccountInfo is 3x-ui's account page for the details view; nothing of it is stored but the links.
type AccountInfo struct {
	Enabled     bool              `json:"enabled"`
	Online      *bool             `json:"online,omitempty"`
	LastOnline  *int64            `json:"lastOnline,omitempty"` // Unix seconds
	Usage       ProviderUsage     `json:"usage"`
	FormatLinks map[string]string `json:"formatLinks"`
	// HideURL: the page asks not to show the subscription's URL; the app keeps a known restriction.
	HideURL bool `json:"hideURL,omitempty"`
}

// accountInfoURL asks the subscription's link for its account page: "format=info" replaces any
// format the link asks for; the other parameters stay as written.
func accountInfoURL(text string) (string, error) {
	link, ok := ProviderURL(text, true)
	if !ok {
		return "", errors.New("invalid_target")
	}
	u, _ := url.Parse(link)
	parts := []string{}
	if u.RawQuery != "" {
		for _, part := range strings.Split(u.RawQuery, "&") {
			key, _, _ := strings.Cut(part, "=")
			if name, err := url.QueryUnescape(key); err == nil && name == "format" || key == "format" {
				continue
			}
			parts = append(parts, part)
		}
	}
	u.RawQuery = strings.Join(append(parts, "format=info"), "&")
	return u.String(), nil
}

// SubscriptionAccountInfo asks a 3x-ui subscription for its account page, live (Elarni). The reply
// is an AccountInfo, or the fetch's approval warning.
func SubscriptionAccountInfo(ctx context.Context, request SubscriptionFetchRequest) (any, error) {
	return subscriptionAccountInfo(request, func(request SubscriptionFetchRequest) (any, error) {
		return FetchResource(ctx, request, 1024*1024, 30*time.Second, false)
	})
}

func subscriptionAccountInfo(request SubscriptionFetchRequest, fetch func(SubscriptionFetchRequest) (any, error)) (any, error) {
	original := request.URL
	target, err := accountInfoURL(request.URL)
	if err != nil {
		return nil, err
	}
	origins := subscriptionOrigins(request)
	request.URL = target
	request.approvedOriginURL = original
	request.FallbackHosts, request.FallbackURL, request.ETag, request.LastModified = nil, "", "", ""
	result, err := fetch(request)
	reply, ok := result.(map[string]any)
	if err != nil || !ok {
		return result, err
	}
	if _, warning := reply["warning"]; warning {
		return reply, nil
	}
	body, _ := reply["body"].(string)
	page, ok := readAccountPage(body)
	if !ok {
		return nil, errors.New("invalid_feed")
	}
	final, _ := reply["url"].(string)
	info := AccountInfo{FormatLinks: page.formatLinks(append(origins, origin(final))...)}
	info.Enabled, _ = page.flag("enabled")
	info.HideURL, _ = page.flag("hide_url")
	if online, ok := page.flag("isOnline"); ok {
		info.Online = &online
	}
	// 3x-ui counts the last time online in milliseconds; 0 is never.
	if last, ok := page.number("lastOnline"); ok && last > 0 {
		seconds := last / 1000
		info.LastOnline = &seconds
	}
	for key, field := range map[string]**int64{"uploadByte": &info.Usage.Upload, "downloadByte": &info.Usage.Download, "totalByte": &info.Usage.Total, "expire": &info.Usage.Expire} {
		// 0 is no limit for total and expire; a negative expire starts at first use.
		if value, ok := page.number(key); ok && (value > 0 || key == "uploadByte" || key == "downloadByte") {
			*field = &value
		}
	}
	return info, nil
}
