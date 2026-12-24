package share

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// testdata/import_question_cases.json lists links and files with the question every app asks before it
// adds one: elarni-domain's importQuestion writes the question (import_question_tests.rs), and these
// tests hold its two sources to the core. `profiles` and `directives` are what the importer reads from the
// input, which the apps pass on, and `resolves` is the name a download of the subscription looks up, so the question names
// the host that is contacted. ELARNI_WRITE_IMPORT_QUESTION_CASES=1 rewrites the importer's.
type importQuestionCase struct {
	Name       string          `json:"name"`
	Input      string          `json:"input"`
	Resolves   string          `json:"resolves,omitempty"`
	Profiles   json.RawMessage `json:"profiles,omitempty"`
	Directives []string        `json:"directives,omitempty"`
	Want       json.RawMessage `json:"want"`
}

func importQuestionCases(t *testing.T) []importQuestionCase {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "import_question_cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []importQuestionCase
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) < 100 {
		t.Fatalf("%d import question cases: some went missing", len(cases))
	}
	return cases
}

// importedProfiles is what the apps pass to importQuestion: null when the input is no list of servers.
func importedProfiles(t *testing.T, input string) (json.RawMessage, []string) {
	t.Helper()
	normalized, err := NormalizeClientInput(input)
	if err != nil || normalized.Kind != ClientInputLink {
		return nil, nil
	}
	imported, err := ImportFeedProfiles(input, "")
	if err != nil {
		return nil, nil
	}
	var data bytes.Buffer
	encoder := json.NewEncoder(&data)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(imported.Profiles); err != nil {
		t.Fatal(err)
	}
	return bytes.TrimSpace(data.Bytes()), imported.Directives
}

func TestImportQuestionProfiles(t *testing.T) {
	cases := importQuestionCases(t)
	if os.Getenv("ELARNI_WRITE_IMPORT_QUESTION_CASES") == "1" {
		lines := make([]string, len(cases))
		for i := range cases {
			cases[i].Profiles, cases[i].Directives = importedProfiles(t, cases[i].Input)
			var line bytes.Buffer
			encoder := json.NewEncoder(&line)
			encoder.SetEscapeHTML(false)
			if err := encoder.Encode(cases[i]); err != nil {
				t.Fatal(err)
			}
			lines[i] = strings.TrimSpace(line.String())
		}
		text := "[\n" + strings.Join(lines, ",\n") + "\n]\n"
		if err := os.WriteFile(filepath.Join("testdata", "import_question_cases.json"), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range cases {
		var got, want any
		profiles, directives := importedProfiles(t, c.Input)
		if !slices.Equal(directives, c.Directives) {
			t.Errorf("%s: the importer gave the directives %q, the case has %q", c.Name, directives, c.Directives)
		}
		if (profiles == nil) != (c.Profiles == nil) {
			t.Errorf("%s: the importer gave %s, the case has %s", c.Name, profiles, c.Profiles)
			continue
		}
		if profiles == nil {
			continue
		}
		if json.Unmarshal(profiles, &got) != nil || json.Unmarshal(c.Profiles, &want) != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: the importer gave %s, the case has %s", c.Name, profiles, c.Profiles)
		}
	}
}

func TestImportQuestionNamesTheHostADownloadContacts(t *testing.T) {
	errStop := errors.New("stop")
	for _, c := range importQuestionCases(t) {
		normalized, err := NormalizeClientInput(c.Input)
		if err != nil || normalized.Kind != ClientInputSubscription {
			if c.Resolves != "" {
				t.Errorf("%s: is no subscription, but resolves %q", c.Name, c.Resolves)
			}
			continue
		}
		asked := ""
		resolve := func(_ context.Context, _, host string) ([]netip.Addr, error) {
			asked = host
			return nil, errStop
		}
		_, _ = fetchFeedUsing(SubscriptionFetchRequest{URL: normalized.Text}, resolve, func() *http.Transport { return &http.Transport{} })
		// A host the question refuses is not looked up as another one either.
		if c.Resolves != "" && asked != c.Resolves {
			t.Errorf("%s: %q looked up %q, want %q", c.Name, normalized.Text, asked, c.Resolves)
		}
	}
}
