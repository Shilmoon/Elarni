package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type feedCase struct {
	Name    string   `json:"name"`
	Body    string   `json:"body"`
	Current string   `json:"current"`
	Held    string   `json:"held"`
	Expect  *Release `json:"expect"`
	Error   string   `json:"error"`
}

func loadFeedCases(t testing.TB) []feedCase {
	t.Helper()
	data, err := os.ReadFile("testdata/feed_cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Cases []feedCase `json:"cases"`
	}
	if err := json.Unmarshal(data, &fixture); err != nil || len(fixture.Cases) == 0 {
		t.Fatal("feed cases fixture:", err)
	}
	return fixture.Cases
}

func TestParseFeedCases(t *testing.T) {
	for _, item := range loadFeedCases(t) {
		t.Run(item.Name, func(t *testing.T) {
			got, err := ParseFeed([]byte(item.Body), item.Current, item.Held)
			if item.Error != "" {
				if errorText(err) != item.Error {
					t.Fatalf("got err %q (%+v), want %q", errorText(err), got, item.Error)
				}
				return
			}
			if err != nil || item.Expect == nil {
				t.Fatalf("unexpected err %v (expect %+v)", err, item.Expect)
			}
			if !reflect.DeepEqual(got, *item.Expect) {
				t.Fatalf("got %+v, want %+v", got, *item.Expect)
			}
			encoded, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			var wire map[string]any
			if err := json.Unmarshal(encoded, &wire); err != nil {
				t.Fatal(err)
			}
			_, hasAssets := wire["assets"]
			if hasAssets != (len(got.Assets) > 0) {
				t.Fatalf("wire assets presence %v for %d assets: %s", hasAssets, len(got.Assets), encoded)
			}
		})
	}
}

func TestParseFeedLimitsAndInvalidUTF8(t *testing.T) {
	// A 201-asset list stops at MaxAssets (200), keeping file0..file199.
	makeAssets := func(count int) []byte {
		list := make([]map[string]any, 0, count)
		for i := range count {
			list = append(list, map[string]any{
				"name": fmt.Sprintf("file%d", i),
				"url":  fmt.Sprintf("https://mirror.example/%d", i),
			})
		}
		raw, err := json.Marshal(map[string]any{
			"version": "0.7.0",
			"url":     "https://mirror.example/elarni/",
			"assets":  list,
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for _, count := range []int{201, 300} {
		got, err := ParseFeed(makeAssets(count), "0.6.0", "")
		if err != nil {
			t.Fatalf("%d assets: %v", count, err)
		}
		if len(got.Assets) != MaxAssets || got.Assets[MaxAssets-1] != (Asset{Name: "file199", URL: "https://mirror.example/199"}) {
			t.Fatalf("%d assets: got len=%d last=%+v", count, len(got.Assets), got.Assets[len(got.Assets)-1])
		}
	}

	// Malformed entries do not count against the 200 valid asset cap.
	mixed := make([]any, 0, MaxAssets+2)
	mixed = append(mixed, nil, map[string]any{"name": "bad", "url": "http://mirror.example/x"})
	for i := range MaxAssets {
		mixed = append(mixed, map[string]any{"name": fmt.Sprintf("ok%d", i), "url": fmt.Sprintf("https://mirror.example/%d", i)})
	}
	rawMixed, _ := json.Marshal(map[string]any{"version": "0.7.0", "url": "https://mirror.example/", "assets": mixed})
	gotMixed, err := ParseFeed(rawMixed, "0.6.0", "")
	if err != nil || len(gotMixed.Assets) != MaxAssets || gotMixed.Assets[MaxAssets-1].Name != "ok199" {
		t.Fatalf("mixed assets: len=%d err=%v", len(gotMixed.Assets), err)
	}

	// Asset name bounds: 1..255 bytes kept, 256 bytes skipped.
	name255 := strings.Repeat("a", 255)
	name256 := strings.Repeat("b", 256)
	rawNames, _ := json.Marshal(map[string]any{
		"version": "0.7.0",
		"url":     "https://mirror.example/",
		"assets": []map[string]any{
			{"name": name255, "url": "https://mirror.example/255"},
			{"name": name256, "url": "https://mirror.example/256"},
		},
	})
	gotNames, err := ParseFeed(rawNames, "0.6.0", "")
	if err != nil || len(gotNames.Assets) != 1 || gotNames.Assets[0].Name != name255 {
		t.Fatalf("name bounds: got %+v, err=%v", gotNames.Assets, err)
	}

	// URL length bounds: 2048 bytes accepted, 2049 bytes rejected.
	prefix := "https://mirror.example/"
	url2048 := prefix + strings.Repeat("x", 2048-len(prefix))
	url2049 := url2048 + "y"
	rawOK, _ := json.Marshal(map[string]any{"version": "0.7.0", "url": url2048})
	if got, err := ParseFeed(rawOK, "0.6.0", ""); err != nil || got.URL != url2048 {
		t.Fatalf("2048-byte url: %+v, %v", got, err)
	}
	rawLong, _ := json.Marshal(map[string]any{"version": "0.7.0", "url": url2049})
	if _, err := ParseFeed(rawLong, "0.6.0", ""); errorText(err) != "update_feed_invalid" {
		t.Fatalf("2049-byte url: got %v", err)
	}

	// Invalid UTF-8 bytes are refused rather than silently replaced by encoding/json.
	invalidUTF8 := []byte("{\"version\":\"0.7.0\",\"url\":\"https://mirror.example/\xff\"}")
	if _, err := ParseFeed(invalidUTF8, "0.6.0", ""); errorText(err) != "update_feed_invalid" {
		t.Fatalf("invalid UTF-8: got %v", err)
	}

	// Oversized feed body is refused even if passed directly to ParseFeed.
	oversized := []byte(`{"version":"0.7.0","url":"https://mirror.example/","pad":"` + strings.Repeat("a", MaxFeedBytes) + `"}`)
	if _, err := ParseFeed(oversized, "0.6.0", ""); errorText(err) != "update_feed_invalid" {
		t.Fatalf("oversized body: got %v", err)
	}
}

func TestCheckValidatesAddressAndCallsFetch(t *testing.T) {
	calls := 0
	var gotAddress, gotDestination string
	var gotLimit int64
	fetch := func(_ context.Context, address string, limit int64, destination string) ([]byte, error) {
		calls++
		gotAddress, gotLimit, gotDestination = address, limit, destination
		return []byte(`{"tag_name":"v0.8.0+2","html_url":"https://github.com/o/elarni/releases/tag/v0.8.0","assets":[{"name":"SHA256SUMS","browser_download_url":"https://github.com/o/elarni/releases/download/v0.8.0/SHA256SUMS"}]}`), nil
	}

	// Non-https, userinfo and bad current are refused before fetch runs.
	for _, bad := range []struct{ address, current string }{
		{"http://mirror.example/feed.json", "0.6.6"},
		{"https://user@mirror.example/feed.json", "0.6.6"},
		{"", "0.6.6"},
		{"https://mirror.example/feed.json", "1.0"},
	} {
		if _, err := Check(context.Background(), bad.address, bad.current, "", fetch); errorText(err) != "update_invalid" {
			t.Errorf("%+v: got %v, want update_invalid", bad, err)
		}
	}
	if calls != 0 {
		t.Fatalf("fetch was called %d times for invalid inputs", calls)
	}

	release, err := Check(context.Background(), "https://mirror.example/feed.json", "0.6.6", "0.7.0", fetch)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 || gotAddress != "https://mirror.example/feed.json" || gotLimit != MaxFeedBytes || gotDestination != "" {
		t.Fatalf("fetch args: calls=%d address=%q limit=%d dest=%q", calls, gotAddress, gotLimit, gotDestination)
	}
	if release.Version != "0.8.0" || !release.Newer || !release.NewerThanHeld || len(release.Assets) != 1 {
		t.Fatalf("unexpected release: %+v", release)
	}

	// Transport failures propagate untouched.
	boom := errors.New("subscription_unavailable")
	if _, err := Check(context.Background(), "https://mirror.example/feed.json", "0.6.6", "", func(context.Context, string, int64, string) ([]byte, error) {
		return nil, boom
	}); !errors.Is(err, boom) {
		t.Fatalf("transport error: got %v, want %v", err, boom)
	}
}

func TestSelectAndFeedAgreeOnNewer(t *testing.T) {
	private := testKey(t)
	digest := sha256.Sum256([]byte("pkg"))
	digestHex := hex.EncodeToString(digest[:])

	for _, tc := range []struct {
		offered, current string
		wantNewer        bool
	}{
		{"0.6.1", "0.6.0", true},
		{"0.10.0", "0.6.1", true},
		{"1.0.0", "0.99.99", true},
		{"0.3.10", "0.3.9", true},
		{"0.6.1", "0.5.9+40", true},
		{"0.6.1", "v0.6.0", true},
		{"0.07.0", "0.6.9", true},
		{"0.0.999999999", "0.0.999999998", true},
		{"0.6.1", "0.6.1", false},
		{"0.6.1", "0.6.1+15", false},
		{"0.6.1", "v0.6.1", false},
		{"0.07.0", "0.7.0", false},
		{"0.6.0", "0.6.1", false},
		{"0.6.1", "0.10.0", false},
	} {
		t.Run(tc.offered+"_vs_"+tc.current, func(t *testing.T) {
			name := "elarni_" + tc.offered + "-20_amd64.deb"
			sums := []byte(digestHex + "  " + name + "\n")
			pkg, selectErr := Select(sums, Sign(private, sums), Deb, tc.current)
			body := []byte(fmt.Sprintf(`{"version":%q,"url":"https://mirror.example/"}`, tc.offered))
			rel, feedErr := ParseFeed(body, tc.current, "")
			if feedErr != nil {
				t.Fatalf("ParseFeed failed: %v", feedErr)
			}
			selectNewer := selectErr == nil
			if !selectNewer && errorText(selectErr) != "update_not_newer" {
				t.Fatalf("Select unexpected error: %v", selectErr)
			}
			if selectNewer != tc.wantNewer || rel.Newer != tc.wantNewer {
				t.Fatalf("disagreement: Select=%v (%v) ParseFeed=%v want=%v", selectNewer, selectErr, rel.Newer, tc.wantNewer)
			}
			if tc.wantNewer && pkg.Version != rel.Version {
				t.Fatalf("version mismatch: Select=%q ParseFeed=%q", pkg.Version, rel.Version)
			}
		})
	}

	// Both reject invalid running versions with update_invalid.
	sums := []byte(digestHex + "  elarni_0.7.0-20_amd64.deb\n")
	sig := Sign(private, sums)
	feed := []byte(`{"version":"0.7.0","url":"https://mirror.example/"}`)
	for _, invalid := range []string{"", "1.0", "1.2.3.4", "0.6.0-rc", "1000000000.0.0", "0.-1.0", "0.+1.0", "0.6.0+"} {
		if _, err := Select(sums, sig, Deb, invalid); errorText(err) != "update_invalid" {
			t.Errorf("Select(%q): got %v, want update_invalid", invalid, err)
		}
		if _, err := ParseFeed(feed, invalid, ""); errorText(err) != "update_invalid" {
			t.Errorf("ParseFeed(%q): got %v, want update_invalid", invalid, err)
		}
	}
}

func TestPermanent(t *testing.T) {
	permanent := []error{
		errUnsigned,
		errSignature,
		errInvalid,
		errMissing,
		errNotNewer,
		errChecksum,
	}
	for _, err := range permanent {
		if !Permanent(err) {
			t.Errorf("Permanent(%v) = false, want true", err)
		}
		if !Permanent(fmt.Errorf("wrapped: %w", err)) {
			t.Errorf("Permanent(wrapped %v) = false, want true", err)
		}
		if !Permanent(errors.New(err.Error())) {
			t.Errorf("Permanent(new %q) = false, want true", err.Error())
		}
	}
	for _, err := range []error{
		nil,
		errFeed,
		errors.New("approval_required"),
		errors.New("subscription_unavailable"),
		errors.New("fetch_failed"),
		errors.New("input_too_large"),
		errors.New("update_failed"),
		errors.New("elevation_denied"),
		errors.New("update_unsupported"),
		errors.New("update_signature_invalid extra"),
	} {
		if Permanent(err) {
			t.Errorf("Permanent(%v) = true, want false", err)
		}
	}
}

func FuzzParseFeed(f *testing.F) {
	for _, item := range loadFeedCases(f) {
		f.Add([]byte(item.Body), item.Current, item.Held)
	}
	f.Add([]byte("{\"version\":\"0.7.0\",\"url\":\"https://mirror.example/\xff\"}"), "0.6.0", "")
	f.Add([]byte(`{"tag_name":"v0.07.0+build","html_url":"https://mirror.example/","assets":[{"name":"a","browser_download_url":"https://mirror.example/a"}]}`), "0.6.6", "0.7.0")
	f.Fuzz(func(t *testing.T, body []byte, current, held string) {
		rel, err := ParseFeed(body, current, held)
		if err != nil {
			if !errors.Is(err, errFeed) && !errors.Is(err, errInvalid) {
				t.Fatalf("unexpected error: %v", err)
			}
			return
		}
		parsed, ok := ParseVersion(rel.Version)
		if !ok || formatVersion(parsed) != rel.Version {
			t.Fatalf("non-canonical version %q", rel.Version)
		}
		if !isHTTPSURL(rel.URL) {
			t.Fatalf("non-https url %q", rel.URL)
		}
		if len(rel.Assets) > MaxAssets {
			t.Fatalf("too many assets: %d", len(rel.Assets))
		}
		if !rel.Newer && len(rel.Assets) != 0 {
			t.Fatalf("non-newer release kept %d assets", len(rel.Assets))
		}
		for _, asset := range rel.Assets {
			if len(asset.Name) == 0 || len(asset.Name) > 255 || !isHTTPSURL(asset.URL) {
				t.Fatalf("invalid asset %+v", asset)
			}
		}
	})
}

func TestUpdateAndURLChecksFixture(t *testing.T) {
	fixturePath := filepath.Join("..", "..", "..", "native", "elarni-domain", "tests", "fixtures", "update_and_url_checks.json")
	data, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Policy struct {
			MaxUpdateAssets int `json:"maxUpdateAssets"`
		} `json:"policy"`
		URLCases []struct {
			Name    string `json:"name"`
			URL     string `json:"url"`
			URLSpec *struct {
				Prefix string `json:"prefix"`
				Repeat string `json:"repeat"`
				Count  int    `json:"count"`
			} `json:"urlSpec"`
			UpdateFeed     bool `json:"updateFeed"`
			UpdateDownload bool `json:"updateDownload"`
		} `json:"urlCases"`
	}
	if err := json.Unmarshal(data, &fixture); err != nil || len(fixture.URLCases) == 0 {
		t.Fatalf("failed to load shared url fixture: %v", err)
	}
	if fixture.Policy.MaxUpdateAssets != MaxAssets {
		t.Fatalf("policy.maxUpdateAssets=%d, want %d", fixture.Policy.MaxUpdateAssets, MaxAssets)
	}

	for _, tc := range fixture.URLCases {
		rawURL := tc.URL
		if tc.URLSpec != nil {
			rawURL = tc.URLSpec.Prefix + strings.Repeat(tc.URLSpec.Repeat, tc.URLSpec.Count)
		}
		t.Run(tc.Name, func(t *testing.T) {
			// 1. updateFeed via Check() address validator.
			fetched := false
			_, checkErr := Check(context.Background(), rawURL, "0.6.0", "", func(context.Context, string, int64, string) ([]byte, error) {
				fetched = true
				return []byte(`{"version":"0.7.0","url":"https://mirror.example/elarni/"}`), nil
			})
			if (checkErr == nil) != tc.UpdateFeed {
				t.Fatalf("Check(%q): err=%v, want allowed=%v", rawURL, checkErr, tc.UpdateFeed)
			}
			if fetched != tc.UpdateFeed {
				t.Fatalf("Check(%q): fetched=%v, want %v", rawURL, fetched, tc.UpdateFeed)
			}

			// 2. updateFeed via ParseFeed() page URL validator.
			pageBody, err := json.Marshal(map[string]any{"version": "0.7.0", "url": rawURL})
			if err != nil {
				t.Fatal(err)
			}
			_, pageErr := ParseFeed(pageBody, "0.6.0", "")
			if (pageErr == nil) != tc.UpdateFeed {
				t.Fatalf("ParseFeed pageURL(%q): err=%v, want allowed=%v", rawURL, pageErr, tc.UpdateFeed)
			}

			// 3. updateDownload via ParseFeed() asset URL validator and Download() asset address check.
			assetBody, err := json.Marshal(map[string]any{
				"version": "0.7.0",
				"url":     "https://mirror.example/elarni/",
				"assets":  []map[string]any{{"name": "Elarni-0.7.0.pkg", "url": rawURL}},
			})
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := ParseFeed(assetBody, "0.6.0", "")
			if err != nil {
				t.Fatalf("ParseFeed asset wrapper failed: %v", err)
			}
			if got := len(parsed.Assets) == 1; got != tc.UpdateDownload {
				t.Fatalf("ParseFeed assetURL(%q): kept=%v, want %v", rawURL, got, tc.UpdateDownload)
			}

			downloadFetched := false
			_, dlErr := Download(context.Background(), Request{
				Assets: []Asset{
					{Name: SumsName, URL: rawURL},
					{Name: SignatureName, URL: "https://mirror.example/SHA256SUMS.sig"},
				},
				Kind:      Deb,
				Directory: t.TempDir(),
			}, "0.6.0", func(context.Context, string, int64, string) ([]byte, error) {
				downloadFetched = true
				return nil, errors.New("sentinel_fetch_reached")
			})
			if tc.UpdateDownload {
				if !downloadFetched || errorText(dlErr) != "sentinel_fetch_reached" {
					t.Fatalf("Download(%q): fetched=%v err=%v, want fetch reached", rawURL, downloadFetched, dlErr)
				}
			} else if downloadFetched || !errors.Is(dlErr, errUnsigned) {
				t.Fatalf("Download(%q): fetched=%v err=%v, want refused before fetch (%v)", rawURL, downloadFetched, dlErr, errUnsigned)
			}
		})
	}
}
