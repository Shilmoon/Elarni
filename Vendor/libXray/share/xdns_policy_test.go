package share

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/xtls/xray-core/transport/internet/finalmask/xdns"
)

// testdata/xdns_cases.json pins validateXDNSCandidate's answers. elarni-domain's copy of the
// grammar (native/elarni-domain/src/xdns_policy.rs) reads the same file, so a case holds the input
// text itself, the stable category and the detail this grammar gives.
// ELARNI_WRITE_XDNS_CASES=1 rewrites the details, and testdata/xdns_capacity_cases.json, from this code.
type xdnsCase struct {
	Name     string `json:"name"`
	Raw      string `json:"raw"`
	Accept   bool   `json:"accept"`
	Category string `json:"category"`
	Detail   string `json:"detail"`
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
		if c.Accept != (c.Category == "") || (!c.Accept && !slices.Contains(xdnsCategories, c.Category)) || (c.Accept && c.Detail != "") {
			t.Fatalf("case %q: accept %v with category %q and detail %q", c.Name, c.Accept, c.Category, c.Detail)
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
		} else if refusal.Category != c.Category || refusal.Detail == "" || refusal.Detail != c.Detail {
			t.Errorf("%s: refused as %s (%q), want %s (%q)", c.Name, refusal.Category, refusal.Detail, c.Category, c.Detail)
		}
	}
	for _, category := range append([]string{""}, xdnsCategories...) {
		if seen[category] == 0 {
			t.Errorf("no case for category %q", category)
		}
	}
}

// A number is what strconv reads as a float64, and strconv keeps only the first digits of a long
// exponent: a literal it reads out of range is not strict JSON, and one it reads as zero is still
// a value to the policy. elarni-domain's reads_numbers_as_go_does holds the Rust copy to these.
func TestXDNSCandidateNumbersAreWhatStrconvReads(t *testing.T) {
	raws := map[string]string{}
	for _, c := range xdnsCases(t) {
		raws[c.Name] = c.Raw
	}
	remarks, files := `"Example DNS"`, `{"certificateFile":"/tmp/client.crt","keyFile":"/tmp/client.key"}`
	zeros := func(n int) string { return strings.Repeat("0", n) }
	for _, c := range []struct{ base, old, text, category, detail string }{
		{"accept: A-label name", remarks, "0." + zeros(9999) + "1e100000", "", ""},
		{"accept: A-label name", remarks, "0." + zeros(9691) + "1e100000", "", ""},
		{"accept: A-label name", remarks, "0." + zeros(9690) + "1e100000", xdnsCategoryJSON, "not strict JSON"},
		{"accept: A-label name", remarks, "1" + zeros(10308) + "e-100000", "", ""},
		{"accept: A-label name", remarks, "1" + zeros(10309) + "e-100000", xdnsCategoryJSON, "not strict JSON"},
		{"accept: A-label name", remarks, "1" + zeros(10400) + "e-100000", xdnsCategoryJSON, "not strict JSON"},
		// The first 19 digits do not settle the rounding, so strconv places the point within the
		// first 800 and reads about 1.8e288, where the literal says more than a float64 holds.
		{"accept: A-label name", remarks, "17976931348623158079" + strings.Repeat("9", 800) + "e-511", "", ""},
		{"policy: certificate file in a supporting outbound", files, `{"certificateFile":null}`, "", ""},
		{"policy: certificate file in a supporting outbound", files, `{"certificateFile":0.` + zeros(99999) + "1e1000000}",
			xdnsCategoryPolicy, "the rest of the profile fails the client policy"},
	} {
		if strings.Count(raws[c.base], c.old) != 1 {
			t.Fatalf("case %q does not hold %s once", c.base, c.old)
		}
		err := xdnsCandidate(xdnsCase{Raw: strings.Replace(raws[c.base], c.old, c.text, 1), DocumentationAddressesArePublic: true})
		got := &xdnsRefusal{}
		if err != nil && !errors.As(err, &got) {
			t.Fatalf("%.32s (%d bytes): %v is no refusal", c.text, len(c.text), err)
		}
		if got.Category != c.category || got.Detail != c.detail {
			t.Errorf("%.32s (%d bytes): got %q (%q), want %q (%q)", c.text, len(c.text), got.Category, got.Detail, c.category, c.detail)
		}
	}
}

// xdnsCapacityCase is one answer of the engine's xdns.NewDomain for a TXT question: the bytes a
// question carries, or nil where the engine refuses the domain. elarni-domain's copy of that
// arithmetic reads testdata/xdns_capacity_cases.json.
type xdnsCapacityCase struct {
	Name       string `json:"name"`
	LenLimit   int    `json:"lenLimit"`
	LabelLimit int    `json:"labelLimit"`
	EDNS0      int    `json:"edns0"`
	Capacity   *int   `json:"capacity"`
}

func xdnsCapacityCases() []xdnsCapacityCase {
	var cases []xdnsCapacityCase
	add := func(name string, lenLimit, labelLimit, edns0 int) {
		c := xdnsCapacityCase{Name: name, LenLimit: lenLimit, LabelLimit: labelLimit, EDNS0: edns0}
		if built, err := xdns.NewDomain(name, lenLimit, labelLimit, []uint16{xdns.TypeTXT}, uint16(edns0), ""); err == nil {
			capacity := built.Capacity()
			c.Capacity = &capacity
		}
		cases = append(cases, c)
	}
	for _, lenLimit := range []int{16, 45, 46, 47, 119, 120, 200, 255} {
		for _, labelLimit := range []int{1, 2, 7, 31, 62, 63} {
			add("t.example.com", lenLimit, labelLimit, 1232)
		}
	}
	for _, limits := range [][2]int{{-1, 63}, {0, 63}, {256, 63}, {255, -1}, {255, 0}, {255, 64}} {
		add("t.example.com", limits[0], limits[1], 1232)
	}
	long := strings.Repeat("a", 63)
	for _, name := range []string{"a.bc", "xn--e1afmkfd.example.com", long + ".example.com", long + "a.example.com",
		strings.Join([]string{long, long, long, long[:61]}, "."), "t..example.com", ""} {
		add(name, 255, 63, 0)
	}
	for _, edns0 := range []int{0, 511, 512, 4096, 4097, 16384, 16385} {
		add("t.example.com", 255, 63, edns0)
	}
	return cases
}

// xdnsFileLines is a case file: one case on a line and no byte outside ASCII.
func xdnsFileLines[T any](t *testing.T, open string, cases []T) []byte {
	t.Helper()
	var out bytes.Buffer
	out.WriteString(open)
	for i, c := range cases {
		var line bytes.Buffer
		encoder := json.NewEncoder(&line)
		encoder.SetEscapeHTML(false)
		if err := encoder.Encode(c); err != nil {
			t.Fatal(err)
		}
		// ASCII only, so a confusable letter in a case shows as its code point.
		for _, r := range strings.TrimSuffix(line.String(), "\n") {
			if r < utf8.RuneSelf {
				out.WriteRune(r)
				continue
			}
			for _, unit := range utf16.Encode([]rune{r}) {
				fmt.Fprintf(&out, "\\u%04x", unit)
			}
		}
		if i < len(cases)-1 {
			out.WriteByte(',')
		}
		out.WriteByte('\n')
	}
	out.WriteString("]}\n")
	return out.Bytes()
}

// The case files are what this code answers now: a detail or a capacity that drifts fails here
// until the files are rewritten, and elarni-domain's tests then hold the Rust copy to them.
func TestXDNSCaseFilesAreCurrent(t *testing.T) {
	cases := xdnsCases(t)
	for i := range cases {
		cases[i].Detail = ""
		var refusal *xdnsRefusal
		if errors.As(xdnsCandidate(cases[i]), &refusal) {
			cases[i].Detail = refusal.Detail
		}
	}
	for name, want := range map[string][]byte{
		"xdns_cases.json":          xdnsFileLines(t, "{\"version\":1,\"cases\":[\n", cases),
		"xdns_capacity_cases.json": xdnsFileLines(t, "{\"version\":1,\"cases\":[\n", xdnsCapacityCases()),
	} {
		path := filepath.Join("testdata", name)
		if os.Getenv("ELARNI_WRITE_XDNS_CASES") == "1" {
			if err := os.WriteFile(path, want, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s lags this code (%v); rewrite it with ELARNI_WRITE_XDNS_CASES=1", name, err)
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
		if _, err := WindowsTunnelConfig(profile, "Elarni", nil); err == nil {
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

// The running core asks which of its outbounds carry XDNS, by the grammar's own test: keys and
// the type in any case, as Xray reads them, and an outbound without a tag under "".
func TestXDNSCarrierTagsNamesTheCarriers(t *testing.T) {
	const mask = `{"udp":[{"type":"XDNS","settings":{}}]}`
	tags, err := XDNSCarrierTags([]byte(`{"OutBounds":[{"tag":"plain","protocol":"vless","streamSettings":{"finalmask":{"udp":[{"type":"salamander"}]}}},
		{"TAG":"tunnel","protocol":"vless","StreamSettings":{"FinalMask":` + mask + `}},{"protocol":"vless","streamSettings":{"finalmask":` + mask + `}},
		{"protocol":"freedom"}]}`))
	if err != nil || len(tags) != 3 || tags["plain"] || !tags["tunnel"] || !tags[""] {
		t.Fatalf("carriers %v, %v", tags, err)
	}
	if tags, err := XDNSCarrierTags([]byte(`{"outbounds":[{"tag":"direct","protocol":"freedom"}]}`)); err != nil || len(tags) != 1 || tags["direct"] {
		t.Fatalf("a configuration without XDNS: %v, %v", tags, err)
	}
	if _, err := XDNSCarrierTags([]byte(`{"outbounds":[{"tag":"a","tag":"b"}]}`)); err == nil {
		t.Fatal("a configuration that is not strict JSON was read")
	}
}
