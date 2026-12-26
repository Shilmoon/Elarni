package share

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	incylink "github.com/INCY-DEV/incy-link-encoder/go"
)

// testdata/client_input_cases.json pins NormalizeClientInput's answers. The Mac GUI, which no longer
// links the core, normalizes with native/elarni-domain/src/client_input.rs, and client_input_tests.rs
// holds it to the same file. ELARNI_WRITE_CLIENT_INPUT_CASES=1 rewrites the file from these cases;
// crypt1 links are encrypted again with fresh IVs.
type clientInputCase struct {
	Name  string       `json:"name"`
	Input string       `json:"input"`
	Want  *ClientInput `json:"want"`
}

type clientInputSpec struct {
	name, input string
	// A crypt1 link to this URL and name stands in for input.
	crypt1URL, crypt1Name string
}

// The cross-platform reference link of incy-link-encoder v1.3.0 (https://sub.example.com/test-vector).
const pinnedCrypt1 = "incy://crypt1/AAECAwQFBgcICQoLNyIQL3rDwRZqnyoD8pGKSLXP6o8NdSXQVSSALNbbUyIr__tWGFUexdIfKvvmDnuDGbmBvuppfNef6aKNZUwOm4c-Sg"

func clientInputSpecs() []clientInputSpec {
	labelled := "https://sub.example.com:2096/sub/encoded%2Ftoken?key=a%2Bb%23c#VPN%20%D0%A2%D0%B5%D1%81%D1%82"
	return []clientInputSpec{
		{name: "fragment name", input: "https://example.test/a#Plan"},
		{name: "fragment with a space", input: "https://example.test/feed#My Plan"},
		{name: "escaped ASCII byte in host", input: "https://%65xample.test/feed#Plan"},
		{name: "escaped slash in path", input: "https://test.invalid/f%2Fb#test"},
		{name: "tab in fragment", input: "https://example.test/feed#A\tB"},
		{name: "newline in fragment", input: "https://example.test/feed#A\nB"},
		{name: "DEL in fragment", input: "https://example.test/feed#A\x7fB"},
		{name: "escaped newline in fragment", input: "https://example.test/feed#A%0AB"},
		{name: "control byte before fragment", input: "https://example.test/fe\x01ed#Plan"},
		{name: "brackets in path", input: "https://example.test/a[b]#A"},
		{name: "IPv6 literal with port", input: "https://[::1]:8080/feed#T"},
		{name: "Cyrillic path", input: "https://example.test/путь#Тариф"},
		{name: "query and Cyrillic name", input: "https://example.test/feed?e=1#Тариф"},
		{name: "escaped non-ASCII host", input: "https://h%C3%A9.test/feed#Plan"},
		{name: "escaped percent in host", input: "https://a%25b.test/feed#Plan"},
		{name: "space in host", input: "https://exa mple.test/feed#Plan"},
		{name: "closing bracket in host", input: "https://a]b.test/feed#Plan"},
		{name: "IPv4 literal in brackets", input: "https://[192.0.2.1]/feed#Plan"},
		{name: "IPv4-mapped IPv6 literal", input: "https://[::ffff:192.0.2.1]/feed#Plan"},
		{name: "IPv4 tail with a leading zero", input: "https://[::ffff:192.0.02.1]/feed#Plan"},
		{name: "IPv6 zone", input: "https://[fe80::1%25en0]:443/feed#Plan"},
		{name: "empty IPv6 zone", input: "https://[fe80::1%25]/feed#Plan"},
		{name: "bracket after host start", input: "https://a[::1]/feed#Plan"},
		{name: "two colons in host", input: "https://a.test:1:2/feed#Plan"},
		{name: "empty port", input: "https://sub.example.com:/feed#Plan"},
		{name: "invalid UTF-8 escape in fragment", input: "https://example.test/feed#A%FFB"},
		{name: "truncated UTF-8 escape in fragment", input: "https://example.test/feed#%E2%82"},
		{name: "invalid UTF-8 path through a wrapper", input: "incy://add/https%3A%2F%2Fexample.test%2F%FF%23Plan"},
		{name: "user information", input: "https://user@example.test/feed#Plan"},
		{name: "Telegram proxy", input: "https://t.me/proxy?server=192.0.2.1&port=443&secret=fixture#Telegram"},
		{name: "HTTP proxy at a root path", input: "http://203.0.113.5:8080/#Office"},
		{name: "panel root named over https", input: "https://sub.example.com/#VPN%20Name"},
		{name: "panel root without a name", input: "https://sub.example.com/"},
		{name: "empty query kept", input: "https://sub.example.com/feed?#EmptyQ"},
		{name: "upper-case scheme", input: "HTTPS://sub.example.com/feed#Upper"},
		{name: "space in path", input: "https://sub.example.com/a b#Spaced"},
		{name: "space in path without a name", input: "https://sub.example.com/a b"},
		{name: "fragment of 129 characters", input: "https://sub.example.com/feed#" + strings.Repeat("n", 129)},
		{name: "labelled feed", input: labelled},
		{name: "labelled feed in base64", input: base64.StdEncoding.EncodeToString([]byte(labelled))},
		{name: "labelled feed in unpadded URL base64", input: base64.RawURLEncoding.EncodeToString([]byte(labelled))},
		{name: "labelled feed with BOM and CRLF", input: "\ufeff  " + labelled + "\r\n"},
		{name: "incy add wrapper", input: "incy://add/" + labelled},
		{name: "happ add of an escaped URL", input: "happ://add/https%3A%2F%2Fsub.example.com%2Ffeed%2Ftoken%3Fkey%3Da%252Bb"},
		{name: "incy import data query", input: "incy://import/?data=vless%3A%2F%2F00000000-0000-4000-8000-000000000001%40192.0.2.1%3A443%3Fencryption%3Dnone%23Fixture"},
		{name: "data query with another key", input: "incy://import/?data=a&extra=b"},
		{name: "data query with a semicolon", input: "incy://import/?data=a;b=c"},
		{name: "data query over the parameter limit", input: "incy://import/?data=a" + strings.Repeat("&", 10000)},
		{name: "bad escape in a wrapper", input: "incy://add/%ZZ"},
		{name: "JSON in a wrapper", input: "incy://import/{\"outbounds\":[\n]}"},
		{name: "mixed feed after a directive", input: "incy://crypt1/unsupported-provider-directive\nvless://00000000-0000-4000-8000-000000000001@192.0.2.1:443#Fixture"},
		{name: "five wrappers", input: strings.Repeat("incy://add/", 5) + "https://sub.example.com/feed"},
		{name: "pinned crypt1 vector", input: pinnedCrypt1},
		{name: "pinned crypt1 vector with a slash", input: pinnedCrypt1 + "/"},
		{name: "crypt1 with a name", crypt1URL: "https://sub.example.com/", crypt1Name: "Root"},
		{name: "crypt1 of a host without a path", crypt1URL: "https://sub.example.com"},
		{name: "crypt1 of an http URL", crypt1URL: "http://192.0.2.1:2096/"},
		{name: "crypt1 with a fragment name", crypt1URL: "https://sub.example.com/feed#Frag%20Name"},
		{name: "crypt1 name over a fragment", crypt1URL: "https://sub.example.com/feed#Ignored", crypt1Name: "Crypt Name"},
		{name: "crypt1 name with a control character", crypt1URL: "https://sub.example.com/feed#Fragment", crypt1Name: "A\u0085B"},
		{name: "crypt1 of another scheme", crypt1URL: "vless://127.0.0.1:443"},
		{name: "crypt1 with user information", crypt1URL: "https://user:pass@sub.example.com/feed"},
		{name: "crypt1 with a control character", crypt1URL: "https://sub.example.com/feed\n"},
		{name: "crypt1 of an escaped ASCII host", crypt1URL: "https://%65xample.test/feed"},
		{name: "crypt1 with uppercase URL and N fields", input: "incy://crypt1/K9MWROlY0BcoEy76Cb8LwqTBM8X81Fqb5GQvYFMuJGAOkqDxGkZ7IqTiSn3oN2W0iKMR4fs-jdf7sZiN4nkYMNnzmPn28nOPKV57Q3U"},
		{name: "crypt1 too short", input: "incy://crypt1/invalid"},
		{name: "crypt1 tampered", input: pinnedCrypt1[:len(pinnedCrypt1)-8] + "AAAAAAAA"},
	}
}

func TestClientInputCases(t *testing.T) {
	path := filepath.Join("testdata", "client_input_cases.json")
	specs := clientInputSpecs()
	if os.Getenv("ELARNI_WRITE_CLIENT_INPUT_CASES") == "1" {
		cases := make([]clientInputCase, 0, len(specs))
		for _, spec := range specs {
			input := spec.input
			if spec.crypt1URL != "" {
				link, err := incylink.EncryptLink(spec.crypt1URL, spec.crypt1Name)
				if err != nil {
					t.Fatal(err)
				}
				input = link
			}
			written := clientInputCase{Name: spec.name, Input: input}
			if result, err := NormalizeClientInput(input); err == nil {
				written.Want = &result
			}
			cases = append(cases, written)
		}
		var data bytes.Buffer
		encoder := json.NewEncoder(&data)
		encoder.SetEscapeHTML(false)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(cases); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cases []clientInputCase
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	names := func(spec clientInputSpec) string { return spec.name }
	written := func(c clientInputCase) string { return c.Name }
	if !slices.Equal(mapSlice(specs, names), mapSlice(cases, written)) {
		t.Fatal("client_input_cases.json lags clientInputSpecs; rewrite it with ELARNI_WRITE_CLIENT_INPUT_CASES=1")
	}
	for _, c := range cases {
		result, err := NormalizeClientInput(c.Input)
		if c.Want == nil {
			if err == nil {
				t.Errorf("%s: accepted %q as %+v", c.Name, c.Input, result)
			}
			continue
		}
		got, _ := json.Marshal(result)
		want, _ := json.Marshal(c.Want)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: %q gave %s (%v), want %s", c.Name, c.Input, got, err, want)
		}
	}
}

func mapSlice[T any](values []T, name func(T) string) []string {
	out := make([]string, len(values))
	for i, value := range values {
		out[i] = name(value)
	}
	return out
}
