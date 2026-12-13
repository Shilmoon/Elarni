package conf_test

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/xtls/xray-core/infra/conf"
)

// Elarni: System DNS names (app/dns/system.go) in the JSON of the DNS section.
func TestSystemLookupNamesBuild(t *testing.T) {
	var config conf.DNSConfig
	if err := json.Unmarshal([]byte(`{"servers":["1.1.1.1"],"systemLookup":{"domains":["NAS.home.arpa.","*.internal.lan"],"timeoutMs":250}}`), &config); err != nil {
		t.Fatal(err)
	}
	built, err := config.Build()
	if err != nil {
		t.Fatal(err)
	}
	if got := built.GetSystemLookup(); got == nil || !slices.Equal(got.Domains, []string{"nas.home.arpa", "*.internal.lan"}) || got.TimeoutMs != 250 {
		t.Fatalf("built %v", got)
	}

	config = conf.DNSConfig{}
	if err := json.Unmarshal([]byte(`{"servers":["1.1.1.1"]}`), &config); err != nil {
		t.Fatal(err)
	}
	if built, err := config.Build(); err != nil || built.GetSystemLookup() != nil {
		t.Fatalf("a DNS section without systemLookup built %v, %v", built.GetSystemLookup(), err)
	}
}

func TestInvalidSystemLookupNamesFailTheBuild(t *testing.T) {
	for _, section := range []string{
		`{"servers":["1.1.1.1"],"systemLookup":{"domains":[]}}`,
		`{"servers":["1.1.1.1"],"systemLookup":{}}`,
		`{"servers":["1.1.1.1"],"systemLookup":{"domains":["*"]}}`,
		`{"servers":["1.1.1.1"],"systemLookup":{"domains":["a.*.lan"]}}`,
		`{"servers":["1.1.1.1"],"systemLookup":{"domains":["domain:lan"]}}`,
		`{"servers":["1.1.1.1"],"systemLookup":{"domains":["192.168.0.1"]}}`,
		`{"servers":["1.1.1.1"],"systemLookup":{"domains":[".lan"]}}`,
		`{"servers":["1.1.1.1"],"script":"return nil","systemLookup":{"domains":["nas.lan"]}}`,
	} {
		var config conf.DNSConfig
		if err := json.Unmarshal([]byte(section), &config); err != nil {
			continue
		}
		if _, err := config.Build(); err == nil {
			t.Errorf("built %s", section)
		}
	}
}
