package router

import "testing"

func TestRoutingRuleInvalidAttributeRegexReturnsErrorInsteadOfPanicking(t *testing.T) {
	rr := &RoutingRule{
		Attributes: map[string]string{
			"host": "[invalid-regex",
		},
	}
	if _, err := rr.BuildCondition(); err == nil {
		t.Fatal("expected invalid attribute regex to return an error")
	}

	rrValid := &RoutingRule{
		Attributes: map[string]string{
			"host": `^example\.com$`,
		},
	}
	if cond, err := rrValid.BuildCondition(); err != nil || cond == nil {
		t.Fatalf("valid attribute regex failed: cond=%v err=%v", cond, err)
	}
}
