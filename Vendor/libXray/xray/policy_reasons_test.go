package xray

import (
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Every reason a policy snapshot gives is in the list the apps filter and translate by.
func TestPolicyReasonsAreInTheSharedList(t *testing.T) {
	data, err := os.ReadFile("../../../design/diagnostics_allowlists.json")
	if err != nil {
		t.Fatal(err)
	}
	var shared struct{ PolicyReasonCodes []string }
	if err := json.Unmarshal(data, &shared); err != nil {
		t.Fatal(err)
	}
	given := regexp.MustCompile(`(?:reason:? *:?=? *|Reason: *|return )"([a-z_]+)"(?:, view|\n|\}|,)`)
	found := 0
	for _, file := range []string{"policy.go", "policy_fallback.go", "policy_latency.go"} {
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range given.FindAllStringSubmatch(strings.ReplaceAll(string(source), "\r\n", "\n"), -1) {
			t.Logf("%s: %s", file, match[1])
			found++
			if !slices.Contains(shared.PolicyReasonCodes, match[1]) {
				t.Errorf("%s gives %q", file, match[1])
			}
		}
	}
	if found < 12 {
		t.Fatalf("found only %d reasons", found)
	}
}
