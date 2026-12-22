package share

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// xdnsPanelTemplate is a provider response of testdata/xdns_panels.json: its headers and its body,
// a JSON array (workflow "json") or the lines of a URI feed (workflow "uri").
type xdnsPanelTemplate struct {
	Name     string            `json:"name"`
	Source   string            `json:"source"`
	Workflow string            `json:"workflow"`
	Headers  map[string]string `json:"headers"`
	Body     json.RawMessage   `json:"body"`
	Expect   struct {
		Profiles     []string `json:"profiles"`
		Notices      []string `json:"notices"`
		Routing      []string `json:"routing"`
		ReplyNotices []string `json:"replyNotices"`
		XDNS         []struct {
			Name    string `json:"name"`
			Refusal string `json:"refusal"`
			Link    bool   `json:"link"`
			Paired  bool   `json:"paired"`
		} `json:"xdns"`
	} `json:"expect"`
}

// xdnsPanelMember is an XDNS member of a template body: the profile it says, or why its link does
// not convert to one.
type xdnsPanelMember struct {
	name, line string
	raw        []byte
	linkErr    error
}

func xdnsPanelTemplates(t *testing.T) []xdnsPanelTemplate {
	t.Helper()
	data, err := os.ReadFile("testdata/xdns_panels.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		About     string              `json:"about"`
		Version   int                 `json:"version"`
		Templates []xdnsPanelTemplate `json:"templates"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&file); err != nil || file.Version != 1 || len(file.Templates) == 0 {
		t.Fatalf("version %d with %d templates: %v", file.Version, len(file.Templates), err)
	}
	return file.Templates
}

// text is the body as the feed sends it, and members are its XDNS members in body order.
func (tpl xdnsPanelTemplate) feed(t *testing.T) (text string, members []xdnsPanelMember) {
	t.Helper()
	if tpl.Workflow == "json" {
		var profiles []json.RawMessage
		if err := json.Unmarshal(tpl.Body, &profiles); err != nil {
			t.Fatal(err)
		}
		for _, raw := range profiles {
			var value any
			if err := json.Unmarshal(raw, &value); err != nil {
				t.Fatal(err)
			}
			if xdnsMaskWithin(value) {
				name, _ := value.(map[string]any)["remarks"].(string)
				members = append(members, xdnsPanelMember{name: name, raw: raw})
			}
		}
		return string(tpl.Body), members
	}
	var lines []string
	if err := json.Unmarshal(tpl.Body, &lines); err != nil || tpl.Workflow != "uri" {
		t.Fatalf("workflow %q: %v", tpl.Workflow, err)
	}
	for _, line := range lines {
		if u, err := parseClientLink(line); err == nil && linkAsksXDNS(u) {
			member := xdnsPanelMember{name: u.Fragment, line: line}
			raw, name, err := xdnsLinkProfile(u)
			if member.linkErr = err; err == nil {
				member.raw = xdnsNamed(t, raw, name)
			}
			members = append(members, member)
		}
	}
	return strings.Join(lines, "\n"), members
}

// Each template imports as a public provider feed: the conventional nodes, notices and routing as
// the app reads them today, every XDNS member skipped by name, and no XDNS member read as plain mKCP.
func TestXDNSPanelTemplatesImport(t *testing.T) {
	for _, tpl := range xdnsPanelTemplates(t) {
		t.Run(tpl.Name, func(t *testing.T) {
			if tpl.Source != "synthetic" && tpl.Source != "captured" {
				t.Fatalf("source %q is neither synthetic nor captured", tpl.Source)
			}
			text, members := tpl.feed(t)
			// Skipped, never a provider's message: at a documentation address an admitted XDNS member
			// would read as one (noticeOutbounds).
			kind := map[string]string{"json": "xray", "uri": "vless"}[tpl.Workflow]
			var skipped []SkippedProfile
			for _, member := range members {
				skipped = append(skipped, SkippedProfile{Name: member.name, Kind: kind})
			}
			bodies := map[string]string{"as sent": text}
			if tpl.Workflow == "uri" {
				bodies["in Base64"] = base64.StdEncoding.EncodeToString([]byte(text))
			}
			for form, body := range bodies {
				imported, err := ImportFeedProfiles(body, "https://provider.example.com/sub")
				if err != nil {
					t.Fatalf("%s: %v", form, err)
				}
				var names []string
				for _, profile := range imported.Profiles {
					names = append(names, profile.Name)
					// Ordinary mKCP siblings are legal. Exact profile and skipped lists below
					// catch an XDNS member imported after stripping its mask.
					if xdnsMaskWithin(xdnsLiteral(t, profile.Config)) {
						t.Errorf("%s: %q imported with an XDNS mask", form, profile.Name)
					}
				}
				reply := ReadProviderReply(tpl.Headers, imported)
				if !slices.Equal(names, tpl.Expect.Profiles) || !slices.Equal(imported.Notices, tpl.Expect.Notices) ||
					!reflect.DeepEqual(imported.Skipped, skipped) || imported.SkippedCount != len(skipped) {
					t.Errorf("%s: profiles %q, notices %q, skipped %v (%d); want %q, %q, %v",
						form, names, imported.Notices, imported.Skipped, imported.SkippedCount, tpl.Expect.Profiles, tpl.Expect.Notices, skipped)
				}
				if !slices.Equal(reply.Routing, tpl.Expect.Routing) || !slices.Equal(reply.Notices, tpl.Expect.ReplyNotices) {
					t.Errorf("%s: routing %q, reply notices %q; want %q, %q", form, reply.Routing, reply.Notices, tpl.Expect.Routing, tpl.Expect.ReplyNotices)
				}
			}
		})
	}
}

// What each XDNS member would be once admitted, through the internal grammar and link converter
// only: the effective profile, the refusal category, and which members have a lossless link.
// Admission stays closed for every one of them.
func TestXDNSPanelTemplateMembers(t *testing.T) {
	templates := xdnsPanelTemplates(t)
	sent := map[string]bool{}
	for _, tpl := range templates {
		if _, members := tpl.feed(t); tpl.Workflow == "uri" && tpl.Source == "synthetic" {
			for _, member := range members {
				sent[member.line] = true
			}
		}
	}
	for _, tpl := range templates {
		_, members := tpl.feed(t)
		if len(members) != len(tpl.Expect.XDNS) {
			t.Fatalf("%s: %d XDNS members, %d expected", tpl.Name, len(members), len(tpl.Expect.XDNS))
		}
		for i, want := range tpl.Expect.XDNS {
			member := members[i]
			label := tpl.Name + ": " + member.name
			if member.name != want.Name {
				t.Fatalf("%s: XDNS member %d is %q, want %q", tpl.Name, i, member.name, want.Name)
			}
			if want.Refusal != "" && want.Link {
				t.Fatalf("%s: a refused member has no link form to expect", label)
			}
			if want.Refusal == "link" {
				if member.linkErr == nil {
					t.Errorf("%s: the link converts", label)
				}
				continue
			}
			if member.linkErr != nil {
				t.Fatalf("%s: %v", label, member.linkErr)
			}
			if ValidateClientFileAccess(member.raw) == nil {
				t.Errorf("%s: the runtime gate accepts it", label)
			}
			err := xdnsCandidate(xdnsCase{Raw: string(member.raw), DocumentationAddressesArePublic: true})
			var refusal *xdnsRefusal
			if want.Refusal != "" {
				if !errors.As(err, &refusal) || refusal.Category != want.Refusal {
					t.Errorf("%s: %v, want a %s refusal", label, err, want.Refusal)
				}
				continue
			}
			if production := validateXDNSCandidate(member.raw); err != nil || !errors.As(production, &refusal) || refusal.Category != xdnsCategoryAddress {
				t.Errorf("%s: %v; under the production address policy %v, want an address refusal", label, err, production)
			}
			// Only the explicitly paired example has a byte-identical link in another feed.
			// An independent capture must round-trip on its own, in either direction.
			link, ok := xdnsShareLink(member.raw)
			if ok != want.Link || want.Paired && (!ok || !sent[link]) {
				t.Errorf("%s: link form %v %q, want %v", label, ok, link, want.Link)
			}
			if ok {
				parsed, err := parseClientLink(link)
				if err != nil {
					t.Fatal(err)
				}
				converted, name, err := xdnsLinkProfile(parsed)
				if err != nil || !reflect.DeepEqual(xdnsLiteral(t, xdnsNamed(t, converted, name)), xdnsLiteral(t, member.raw)) {
					t.Errorf("%s: exported link changed the profile on conversion (%v)", label, err)
				}
			}
		}
	}
}
