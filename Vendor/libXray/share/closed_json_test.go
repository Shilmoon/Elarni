package share

import (
	"encoding/json"
	"testing"
)

func TestClosedJSON(t *testing.T) {
	type item struct {
		Slot int   `json:"slot"`
		Pick *int  `json:"pick,omitempty"`
		On   *bool `json:"on,omitempty"`
	}
	type request struct {
		Name     string          `json:"name"`
		Revision uint64          `json:"revision"`
		Items    []item          `json:"items"`
		Sets     []string        `json:"sets,omitempty"`
		Raw      json.RawMessage `json:"raw,omitempty"`
	}
	const full = `{"items":[{"slot":0},{"pick":1,"slot":1,"on":false}],"name":"a\ud83c\udf0d/<","revision":18446744073709551615}`
	for text, want := range map[string]struct{ closed, exact bool }{
		full:                                    {true, true},
		` {"name":"","revision":0,"items":[]} `: {true, true},
		`{"name":"a","revision":1,"items":[],"raw":{"b":1.50,"a":[]}}`: {true, true},
		`{"name":"a","items":[]}`:                                      {true, false},
		`{}`:                                                           {true, false},
		`{"name":"a","revision":1,"items":[{}]}`:                       {true, false},
		`{"name":"a","revision":1,"items":[],"sets":[]}`:               {true, false},
		`{"name":"a","revision":1,"items":null}`:                       {},
		`{"name":"a","revision":1,"items":[{"slot":0,"pick":null}]}`:   {},
		`{"name":"a","revision":1,"items":[],"raw":null}`:              {true, false},
		`{"name":null,"revision":1,"items":[]}`:                        {},
		`{"name":"a","revision":1,"items":[],"extra":1}`:               {},
		`{"name":"a","revision":1,"items":[{"slot":0,"extra":1}]}`:     {},
		`{"name":"a","revision":1,"items":[{"slot":0,"slot":0}]}`:      {},
		`{"name":"a","revision":1,"items":[],"Name":"b"}`:              {},
		`{"name":"a","revi\u017fion":1,"items":[]}`:                    {},
		`{"name":"a","revision":1.0,"items":[]}`:                       {},
		`{"name":"a","revision":1e2,"items":[]}`:                       {},
		`{"name":"a","revision":-0,"items":[]}`:                        {},
		`{"name":"a","revision":"1","items":[]}`:                       {},
		`{"name":1,"revision":1,"items":[]}`:                           {},
		`{"name":"a","revision":1,"items":[{"slot":0,"on":0}]}`:        {},
		`{"name":"a","revision":18446744073709551616,"items":[]}`:      {},
		`{"name":"a","revision":01,"items":[]}`:                        {},
		`{"name":"a","revision":1,"items":[]} {}`:                      {},
		`[]`: {}, `null`: {}, ``: {}, `1`: {}, `{"name":"a"`: {},
	} {
		var closed, exact request
		if err := DecodeClosedJSON([]byte(text), &closed); (err == nil) != want.closed {
			t.Errorf("closed %s: %v", text, err)
		}
		if err := DecodeExactJSON([]byte(text), &exact); (err == nil) != want.exact {
			t.Errorf("exact %s: %v", text, err)
		}
	}
	// What a string holds is the app's text: a lone surrogate does not refuse it.
	var broken request
	if err := DecodeClosedJSON([]byte("{\"name\":\"a\\ud83c\xff\"}"), &broken); err != nil || broken.Name != "a\ufffd\ufffd" {
		t.Errorf("invalid UTF-8: %q, %v", broken.Name, err)
	}
}
