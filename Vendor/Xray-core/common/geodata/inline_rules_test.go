package geodata

import (
	"bytes"
	"fmt"
	"io"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/xtls/xray-core/common/geodata/strmatcher"
	"github.com/xtls/xray-core/common/platform/filesystem"
	"github.com/xtls/xray-core/common/utils"
	"google.golang.org/protobuf/proto"
)

func inlineRule(t Domain_Type, value string) *DomainRule {
	return &DomainRule{Value: &DomainRule_Custom{Custom: &Domain{Type: t, Value: value}}}
}

func geositeRule(code string) *DomainRule {
	return &DomainRule{Value: &DomainRule_Geosite{Geosite: &GeoSiteRule{File: "geosite.dat", Code: code}}}
}

// factories are those of iPhone and Android, and of the desktops.
func factories() map[string]func() DomainMatcherFactory {
	return map[string]func() DomainMatcherFactory{
		"compact": func() DomainMatcherFactory {
			return &CompactMphDomainMatcherFactory{shared: utils.NewWeakCacheMap[string, strmatcher.MphValueMatcher]()}
		},
		"desktop": func() DomainMatcherFactory {
			return &MphDomainMatcherFactory{shared: utils.NewWeakCacheMap[string, strmatcher.MphValueMatcher]()}
		},
	}
}

func registry(factory func() DomainMatcherFactory) *DomainRegistry {
	r := newDomainRegistry()
	r.newFactory = factory
	r.factory = factory()
	return r
}

func serveGeosite(t *testing.T, serve func() *GeoSiteList) {
	previous := filesystem.NewAssetReader
	filesystem.NewAssetReader = func(string) (io.ReadCloser, error) {
		data, err := proto.Marshal(serve())
		return filesystem.MemoryAsset{Reader: bytes.NewReader(data)}, err
	}
	filesystem.AssetGeneration.Add(1)
	t.Cleanup(func() { filesystem.NewAssetReader = previous; filesystem.AssetGeneration.Add(1) })
}

// The static hosts answer in the order of the matches, so it is part of the behavior: full before domain,
// domain before keyword, keyword before regexp; the longer domain first; equal ones as listed.
func TestInlineRulesMatchInOrder(t *testing.T) {
	rules := []*DomainRule{
		0:  inlineRule(Domain_Regex, `^www\.`),
		1:  inlineRule(Domain_Substr, "example"),
		2:  inlineRule(Domain_Domain, "com"),
		3:  inlineRule(Domain_Domain, "example.com"),
		4:  inlineRule(Domain_Full, "www.example.com"),
		5:  inlineRule(Domain_Domain, "WWW.Example.com"),
		6:  inlineRule(Domain_Domain, "example.com"),
		7:  inlineRule(Domain_Substr, "www"),
		8:  inlineRule(Domain_Full, "www.example.com"),
		9:  inlineRule(Domain_Domain, ".example.org"), // the leading dot has never excluded the name itself on iPhone and Android
		10: inlineRule(Domain_Full, ".example.org"),
		11: inlineRule(Domain_Substr, "_ü"),
		12: inlineRule(Domain_Domain, ""),
		13: inlineRule(Domain_Domain, "a..b"),
		14: inlineRule(Domain_Domain, "net."),
		15: inlineRule(Domain_Domain, "."),
	}
	m, err := registry(factories()["compact"]).BuildDomainMatcher(rules)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string][]uint32{
		"www.example.com":   {4, 8, 5, 3, 6, 2, 7, 1, 0},
		"a.www.example.com": {5, 3, 6, 2, 7, 1},
		"example.com":       {3, 6, 2, 1},
		"notexample.com":    {2, 1},
		"example.org":       {9, 1},
		"a.example.org":     {9, 1},
		"x_ü.test":          {11},
		"a_b.test":          nil,
		"x.a..b":            {13},
		"b":                 nil,
		"x.net.":            {14, 15},
		"x.net":             nil,
		"org":               nil,
		"":                  nil,
	} {
		if got := m.Match(name); !slices.Equal(got, want) {
			t.Errorf("%q matches the rules %v, want %v", name, got, want)
		}
		if got := m.MatchAny(name); got != (len(want) > 0) {
			t.Errorf("%q matches any: %v, want %v", name, got, len(want) > 0)
		}
	}
}

// Names that differ only by NUL bytes at their end had one hash, and the core did not start with them.
func TestInlineRulesThatEndInNUL(t *testing.T) {
	m, err := registry(factories()["compact"]).BuildDomainMatcher([]*DomainRule{inlineRule(Domain_Full, "a.test"), inlineRule(Domain_Full, "a.test\x00")})
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string][]uint32{"a.test": {0}, "a.test\x00": {1}, "a.test\x00\x00": nil} {
		if got := m.Match(name); !slices.Equal(got, want) {
			t.Errorf("%q matches the rules %v, want %v", name, got, want)
		}
	}
}

// A reload of the geofiles must keep the rules that name none.
func TestGeofileReloadKeepsInlineRules(t *testing.T) {
	for name, factory := range factories() {
		t.Run(name, func(t *testing.T) {
			site := "old.test"
			fail := false
			serveGeosite(t, func() *GeoSiteList {
				if fail {
					return &GeoSiteList{}
				}
				return &GeoSiteList{Entry: []*GeoSite{{Code: "SITE", Domain: []*Domain{{Type: Domain_Domain, Value: site}}}}}
			})
			r := registry(factory)
			mixed, err := r.BuildDomainMatcher([]*DomainRule{inlineRule(Domain_Domain, "one.test"), geositeRule("SITE"), inlineRule(Domain_Full, "two.test")})
			if err != nil {
				t.Fatal(err)
			}
			inline, err := r.BuildDomainMatcher([]*DomainRule{inlineRule(Domain_Domain, "one.test")})
			if err != nil {
				t.Fatal(err)
			}
			check := func(when, inFile, gone string) {
				t.Helper()
				for name, want := range map[string][]uint32{"a.one.test": {0}, inFile: {1}, "two.test": {2}, gone: nil} {
					if got := mixed.Match(name); !slices.Equal(got, want) {
						t.Errorf("%s: %q matches %v, want %v", when, name, got, want)
					}
				}
				if got := inline.Match("one.test"); !slices.Equal(got, []uint32{0}) {
					t.Errorf("%s: the inline rules match %v", when, got)
				}
			}
			check("at first", "old.test", "new.test")
			for i, change := range [][2]string{{"new.test", "old.test"}, {"third.test", "new.test"}} {
				site = change[0]
				filesystem.AssetGeneration.Add(1)
				if err := r.Reload(); err != nil {
					t.Fatal(err)
				}
				check(fmt.Sprint("reload ", i), change[0], change[1])
			}
			fail = true
			filesystem.AssetGeneration.Add(1)
			if r.Reload() == nil {
				t.Error("a geofile without the site was accepted")
			}
			check("after a failed reload", "third.test", "new.test")
		})
	}
}

// iOS ends the extension at 52 MB, and a user may import a list of many thousands of names.
func TestInlineRulesMemory(t *testing.T) {
	const count = 20_000
	serveGeosite(t, func() *GeoSiteList {
		return &GeoSiteList{Entry: []*GeoSite{{Code: "SITE", Domain: []*Domain{{Type: Domain_Domain, Value: "site.test"}}}}}
	})
	live := func() int64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.GC()
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	for name, limit := range map[string]int64{"compact": 60, "compact with a geosite": 60, "desktop": 60} {
		t.Run(name, func(t *testing.T) {
			kind, _, mixed := strings.Cut(name, " ")
			r := registry(factories()[kind])
			build := func() DomainMatcher {
				var rules []*DomainRule
				if mixed {
					rules = append(rules, geositeRule("SITE"))
				}
				for i := range count {
					rules = append(rules, inlineRule(Domain_Domain, fmt.Sprintf("host%d.example.org", i)))
				}
				m, err := r.BuildDomainMatcher(rules)
				if err != nil {
					t.Fatal(err)
				}
				return m
			}
			before := live()
			m := build()
			if held := (live() - before) / count; held > limit {
				t.Errorf("a rule holds %d bytes, more than %d", held, limit)
			}
			if !m.MatchAny("a.host19999.example.org") || m.MatchAny("host20000.example.org") {
				t.Error("wrong matches")
			}
		})
	}
}
