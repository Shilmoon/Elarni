package update

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// MaxAssets bounds how many release files a feed parser keeps and Download accepts.
	MaxAssets = 200
	// MaxFeedBytes bounds an update feed body in memory.
	MaxFeedBytes = 1 << 20
)

// Release is what an update feed reports against the running build and an optional held version.
type Release struct {
	Version       string  `json:"version"`
	URL           string  `json:"url"`
	Newer         bool    `json:"newer"`
	NewerThanHeld bool    `json:"newerThanHeld"`
	Assets        []Asset `json:"assets,omitempty"`
}

var errFeed = errors.New("update_feed_invalid")

var permanentErrors = []error{
	errUnsigned,
	errSignature,
	errInvalid,
	errMissing,
	errNotNewer,
	errChecksum,
}

// Permanent reports whether err is a permanent refusal of a release rather than a passing
// transport failure, so asking for the same release again gets the same answer.
func Permanent(err error) bool {
	if err == nil {
		return false
	}
	code := err.Error()
	for _, target := range permanentErrors {
		if errors.Is(err, target) || code == target.Error() {
			return true
		}
	}
	return false
}

// ParseVersion parses "[vV]?X.Y.Z(+build)?" where each part is 1 to 9 ASCII digits.
func ParseVersion(text string) ([3]int, bool) {
	var result [3]int
	if len(text) > 0 && (text[0] == 'v' || text[0] == 'V') {
		text = text[1:]
	}
	if core, build, hasBuild := strings.Cut(text, "+"); hasBuild {
		if build == "" || strings.IndexFunc(build, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
			return result, false
		}
		text = core
	}
	parts := strings.Split(text, ".")
	if len(parts) != 3 {
		return result, false
	}
	for index, part := range parts {
		if len(part) == 0 || len(part) > 9 {
			return result, false
		}
		value := 0
		for i := 0; i < len(part); i++ {
			if part[i] < '0' || part[i] > '9' {
				return result, false
			}
			value = value*10 + int(part[i]-'0')
		}
		result[index] = value
	}
	return result, true
}

func formatVersion(version [3]int) string {
	return fmt.Sprintf("%d.%d.%d", version[0], version[1], version[2])
}

func newer(a, b [3]int) bool {
	for index := range a {
		if a[index] != b[index] {
			return a[index] > b[index]
		}
	}
	return false
}

// isHTTPSURL admits an https address of at most 2048 bytes with a host, no userinfo, and no quotes.
func isHTTPSURL(raw string) bool {
	if len(raw) == 0 || len(raw) > 2048 {
		return false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] <= 0x20 || raw[i] == 0x7f || raw[i] == '"' || raw[i] == '\'' {
			return false
		}
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil {
		return false
	}
	if port := parsed.Port(); port != "" {
		number, err := strconv.Atoi(port)
		if err != nil || number < 1 || number > 65535 {
			return false
		}
	}
	return true
}

func decodeJSONString(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '"' {
		return "", false
	}
	var value string
	if err := json.Unmarshal(trimmed, &value); err != nil {
		return "", false
	}
	return value, true
}

// ParseFeed reads Elarni's own feed, {"version", "url", "assets"?}, or a GitHub releases/latest
// reply, and compares it against current and an optional held version.
func ParseFeed(body []byte, current, held string) (Release, error) {
	running, ok := ParseVersion(current)
	if !ok {
		return Release{}, errInvalid
	}
	if len(body) > MaxFeedBytes || !utf8.Valid(body) {
		return Release{}, errFeed
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(body, &object); err != nil || object == nil {
		return Release{}, errFeed
	}
	// A GitHub reply's own url is its API address; html_url is the page and browser_download_url is each file.
	versionKey, urlKey, assetURLKey := "version", "url", "url"
	if _, github := object["tag_name"]; github {
		versionKey, urlKey, assetURLKey = "tag_name", "html_url", "browser_download_url"
	}
	rawVersion, ok := decodeJSONString(object[versionKey])
	if !ok {
		return Release{}, errFeed
	}
	parsedVersion, ok := ParseVersion(rawVersion)
	if !ok {
		return Release{}, errFeed
	}
	pageURL, ok := decodeJSONString(object[urlKey])
	if !ok || !isHTTPSURL(pageURL) {
		return Release{}, errFeed
	}
	release := Release{
		Version: formatVersion(parsedVersion),
		URL:     pageURL,
		Newer:   newer(parsedVersion, running),
	}
	if heldVersion, ok := ParseVersion(held); ok {
		release.NewerThanHeld = newer(parsedVersion, heldVersion)
	}
	if !release.Newer {
		return release, nil
	}
	rawAssets, present := object["assets"]
	if !present {
		return release, nil
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(rawAssets, &entries); err != nil {
		return release, nil
	}
	for _, entry := range entries {
		if len(release.Assets) == MaxAssets {
			break
		}
		var item map[string]json.RawMessage
		if err := json.Unmarshal(entry, &item); err != nil || item == nil {
			continue
		}
		name, ok := decodeJSONString(item["name"])
		if !ok || len(name) == 0 || len(name) > 255 {
			continue
		}
		assetURL, ok := decodeJSONString(item[assetURLKey])
		if !ok || !isHTTPSURL(assetURL) {
			continue
		}
		release.Assets = append(release.Assets, Asset{Name: name, URL: assetURL})
	}
	return release, nil
}

// Check reads the https feed at address with fetch and parses it against current and held.
func Check(ctx context.Context, address, current, held string, fetch Fetch) (Release, error) {
	if fetch == nil || !isHTTPSURL(address) {
		return Release{}, errInvalid
	}
	if _, ok := ParseVersion(current); !ok {
		return Release{}, errInvalid
	}
	body, err := fetch(ctx, address, MaxFeedBytes, "")
	if err != nil {
		return Release{}, err
	}
	return ParseFeed(body, current, held)
}
