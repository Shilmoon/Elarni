package share

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// testdata/xdns_cases.json pins validateXDNSCandidate's answers. elarni-domain's copy of the
// grammar reads the same file, so a case holds the input text itself and the stable category.
type xdnsCase struct {
	Name     string `json:"name"`
	Raw      string `json:"raw"`
	Accept   bool   `json:"accept"`
	Category string `json:"category"`
	// The case runs with a predicate that also takes the documentation ranges as public.
	DocumentationAddressesArePublic bool `json:"documentationAddressesArePublic"`
}

var xdnsCategories = []string{xdnsCategoryJSON, xdnsCategoryGraph, xdnsCategoryProtocol, xdnsCategoryTransport,
	xdnsCategoryTLS, xdnsCategoryDomain, xdnsCategoryMask, xdnsCategoryCapacity, xdnsCategoryResolver,
	xdnsCategoryAddress, xdnsCategoryPolicy}

func xdnsCases(t testing.TB) []xdnsCase {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "xdns_cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Version int        `json:"version"`
		Cases   []xdnsCase `json:"cases"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&file); err != nil {
		t.Fatal(err)
	}
	if file.Version != 1 || len(file.Cases) < 70 {
		t.Fatalf("version %d with %d cases", file.Version, len(file.Cases))
	}
	for i, c := range file.Cases {
		if i > 0 && file.Cases[i-1].Name >= c.Name {
			t.Fatalf("case %q is not sorted after %q", c.Name, file.Cases[i-1].Name)
		}
		if c.Accept != (c.Category == "") || (!c.Accept && !slices.Contains(xdnsCategories, c.Category)) {
			t.Fatalf("case %q: accept %v with category %q", c.Name, c.Accept, c.Category)
		}
	}
	return file.Cases
}

var xdnsDocumentationRanges = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8::/32")}

// xdnsCandidate answers a case under its address predicate: the production one, or one that
// differs from it only in the four documentation ranges.
func xdnsCandidate(c xdnsCase) error {
	if c.DocumentationAddressesArePublic {
		production := xdnsPublicAddress
		defer func() { xdnsPublicAddress = production }()
		xdnsPublicAddress = func(addr netip.Addr) bool {
			for _, prefix := range xdnsDocumentationRanges {
				if prefix.Contains(addr) {
					return true
				}
			}
			return production(addr)
		}
	}
	return validateXDNSCandidate([]byte(c.Raw))
}

func TestXDNSCandidateCorpus(t *testing.T) {
	seen := map[string]int{}
	for _, c := range xdnsCases(t) {
		err := xdnsCandidate(c)
		seen[c.Category]++
		if c.Accept {
			if err != nil {
				t.Errorf("%s: refused: %v", c.Name, err)
			}
			continue
		}
		var refusal *xdnsRefusal
		if !errors.As(err, &refusal) {
			t.Errorf("%s: got %v, want a %s refusal", c.Name, err, c.Category)
		} else if refusal.Category != c.Category || refusal.Detail == "" {
			t.Errorf("%s: refused as %s (%q), want %s", c.Name, refusal.Category, refusal.Detail, c.Category)
		}
	}
	for _, category := range append([]string{""}, xdnsCategories...) {
		if seen[category] == 0 {
			t.Errorf("no case for category %q", category)
		}
	}
}

// Go's decoder reads an invalid byte as U+FFFD, so a JSON corpus cannot hold this case.
func TestXDNSCandidateRefusesInvalidUTF8(t *testing.T) {
	for _, c := range xdnsCases(t) {
		if c.Name != "accept: example A" {
			continue
		}
		broken := strings.Replace(c.Raw, `"tag": "proxy"`, "\"tag\": \"\xffroxy\"", 1)
		if broken == c.Raw {
			t.Fatal("example A has no proxy tag to break")
		}
		c.Raw = broken
		var refusal *xdnsRefusal
		if err := xdnsCandidate(c); !errors.As(err, &refusal) || refusal.Category != xdnsCategoryJSON {
			t.Errorf("a tag with an invalid UTF-8 byte: got %v, want a json refusal", err)
		}
		return
	}
	t.Fatal("example A is not in the corpus")
}

// xdnsCaseProfile is the case as a full profile: a bare outbound is wrapped as import wraps it.
func xdnsCaseProfile(raw string) []byte {
	var root map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &root); err == nil {
		if _, bare := root["protocol"]; bare {
			return []byte(`{"outbounds":[` + raw + `]}`)
		}
	}
	return []byte(raw)
}

// The grammar is not wired in: what it accepts is refused wherever a profile enters the app.
func TestXDNSCorpusStaysRefusedByPublicEntryPoints(t *testing.T) {
	for _, c := range xdnsCases(t) {
		if imported, err := ImportClientProfiles(c.Raw); err == nil && len(imported.Profiles) > 0 {
			t.Errorf("%s: imported %d profiles", c.Name, len(imported.Profiles))
		}
		profile := xdnsCaseProfile(c.Raw)
		if err := ValidateClientFileAccess(profile); err == nil {
			t.Errorf("%s: ValidateClientFileAccess accepted it", c.Name)
		}
		if _, err := WindowsTunnelConfig(profile, "Elarni"); err == nil {
			t.Errorf("%s: WindowsTunnelConfig accepted it", c.Name)
		}
	}
}

var (
	xdnsQuoted    = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"`)
	xdnsSecretKey = map[string]bool{"names": true, "addrs": true, "address": true, "id": true, "servername": true}
)

// xdnsCaseSecrets lists the names, addresses, IDs and server names in a case's text: the strings
// under those keys where the text decodes, and every quoted string with a dot or a colon.
func xdnsCaseSecrets(raw string) []string {
	var secrets []string
	for _, match := range xdnsQuoted.FindAllStringSubmatch(raw, -1) {
		if strings.ContainsAny(match[1], ".:") {
			secrets = append(secrets, match[1])
		}
	}
	var walk func(value any, secret bool)
	walk = func(value any, secret bool) {
		switch item := value.(type) {
		case map[string]any:
			for key, child := range item {
				walk(child, xdnsSecretKey[jsonKey(key)])
			}
		case []any:
			for _, child := range item {
				walk(child, secret)
			}
		case string:
			if secret && item != "" {
				secrets = append(secrets, item)
			}
		}
	}
	var value any
	if json.Unmarshal([]byte(raw), &value) == nil {
		walk(value, false)
	}
	return secrets
}

func TestXDNSRefusalDetailHasNoInputText(t *testing.T) {
	refusals := 0
	for _, c := range xdnsCases(t) {
		err := xdnsCandidate(c)
		if err == nil {
			continue
		}
		refusals++
		secrets := xdnsCaseSecrets(c.Raw)
		if len(secrets) < 5 {
			t.Errorf("%s: found only %d names and addresses in the case", c.Name, len(secrets))
		}
		for _, secret := range secrets {
			if strings.Contains(strings.ToLower(err.Error()), strings.ToLower(secret)) {
				t.Errorf("%s: refusal %q holds input text %q", c.Name, err, secret)
			}
		}
	}
	if refusals == 0 {
		t.Fatal("no case was refused")
	}
}

// No corpus case reaches the question budget: with the mtu at most 1350 and the capacity at
// least 64 a segment takes at most 28 questions. The arithmetic is pinned here instead.
func TestXDNSQuestionBudget(t *testing.T) {
	for _, c := range []struct{ mtu, capacity, want int }{
		{135, 147, 1}, {136, 147, 2}, {1350, 147, 11}, {1350, 64, 28}, {1350, 57, 33}, {512, 31, 32}, {513, 31, 33}, {4, 16, 1},
	} {
		if got, ok := xdnsQuestions(c.mtu, c.capacity); !ok || got != c.want {
			t.Errorf("mtu %d at capacity %d: %d questions (%v), want %d", c.mtu, c.capacity, got, ok, c.want)
		}
	}
	for _, capacity := range []int{15, 0, -1} {
		if _, ok := xdnsQuestions(1350, capacity); ok {
			t.Errorf("capacity %d leaves no room for a fragment but was counted", capacity)
		}
	}
}

func FuzzXDNSCandidate(f *testing.F) {
	for _, c := range xdnsCases(f) {
		f.Add([]byte(c.Raw))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		err := validateXDNSCandidate(raw)
		if err == nil {
			// An accepted candidate carries the XDNS mask, which the runtime gate refuses.
			if ValidateClientFileAccess(raw) == nil {
				t.Fatalf("the candidate and the runtime gate both accept %q", raw)
			}
			return
		}
		var refusal *xdnsRefusal
		if !errors.As(err, &refusal) || !slices.Contains(xdnsCategories, refusal.Category) || refusal.Detail == "" {
			t.Fatalf("refusal %v has no stable category", err)
		}
	})
}
