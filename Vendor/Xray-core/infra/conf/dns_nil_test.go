package conf_test

import (
	"encoding/json"
	"testing"

	"github.com/xtls/xray-core/infra/conf"
	"google.golang.org/protobuf/proto"
)

// Subscription profiles are untrusted: a null DNS entry must fail the build, not crash the core.
func TestNullDNSEntriesFailTheBuild(t *testing.T) {
	for name, section := range map[string]string{
		"server without address": `"dns":{"servers":[{"tag":"x"}]}`,
		"null server":            `"dns":{"servers":[null]}`,
		"null host":              `"dns":{"servers":["1.1.1.1"],"hosts":{"a.example":null}}`,
		"null host address":      `"dns":{"servers":["1.1.1.1"],"hosts":{"a.example":["1.1.1.1",null]}}`,
		"null fakedns pool":      `"dns":{"servers":["fakedns"]},"fakeDns":[null]`,
	} {
		t.Run(name, func(t *testing.T) {
			var config conf.Config
			if err := json.Unmarshal([]byte(`{`+section+`,"outbounds":[{"protocol":"freedom"}]}`), &config); err != nil {
				t.Fatal(err)
			}
			if _, err := config.Build(); err == nil {
				t.Fatal("built a config with a null DNS entry")
			}
		})
	}
}

// A subscription's rule may name every query type in a few bytes.
func TestDNSOutboundKeepsQueryTypeRanges(t *testing.T) {
	var outbound conf.DNSOutboundConfig
	if err := json.Unmarshal([]byte(`{"rules":[{"action":"drop","qType":"1,64-65535"}]}`), &outbound); err != nil {
		t.Fatal(err)
	}
	built, err := outbound.Build()
	if err != nil {
		t.Fatal(err)
	}
	if size := proto.Size(built); size > 64 {
		t.Errorf("one type and one range take %d bytes", size)
	}
}
