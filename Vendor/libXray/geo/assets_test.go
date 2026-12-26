package geo

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func testSite(entries ...*geodata.GeoSite) []byte {
	data, _ := proto.Marshal(&geodata.GeoSiteList{Entry: entries})
	return data
}

func testSiteEntry(code, domain string) *geodata.GeoSite {
	return &geodata.GeoSite{Code: code, Domain: []*geodata.Domain{{Value: domain, Type: geodata.Domain_Full}}}
}

func testIP(code string, ip []byte, prefix uint32) []byte {
	data, _ := proto.Marshal(&geodata.GeoIPList{Entry: []*geodata.GeoIP{{Code: code, Cidr: []*geodata.CIDR{{Ip: ip, Prefix: prefix}}}}})
	return data
}

// bodies adapts a fetch that ignores validators, as a server without them would.
func bodies(fetch func(string) ([]byte, error)) Fetch {
	return func(_ context.Context, _, url string, _ Validators, destination string) (bool, Validators, error) {
		body, err := fetch(url)
		if err != nil {
			return false, Validators{}, err
		}
		return true, Validators{}, os.WriteFile(destination, body, 0o600)
	}
}

func TestAssetPublicationKeepsLastGoodRevision(t *testing.T) {
	root := t.TempDir()
	original := testSite(testSiteEntry("TEST", "example.com"))
	request := PrepareRequest{Files: map[string]string{"geosite": "https://example.invalid/geosite.dat"}, Selectors: []string{"geosite:test"}, Reduce: true}
	value, err := Prepare(context.Background(), root, request, bodies(func(string) ([]byte, error) { return original, nil }))
	if err != nil {
		t.Fatal(err)
	}
	revision := value.AssetRevision
	wantDigest := sha256.Sum256(original)
	if len(value.Geofiles) != 1 || value.Geofiles[0].OriginalSha256 != hex.EncodeToString(wantDigest[:]) || !value.Geofiles[0].Downloaded {
		t.Fatalf("expected originalSha256 %x and downloaded=true, got %+v", wantDigest, value.Geofiles)
	}
	path := filepath.Join(root, revision, "geosite.dat")
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	request.Previous, request.Refresh = revision, true
	if _, err := Prepare(context.Background(), root, request, bodies(func(string) ([]byte, error) { return nil, errors.New("fetch_failed") })); err == nil {
		t.Fatal("failed download published")
	}
	if _, err := Prepare(context.Background(), root, request, bodies(func(string) ([]byte, error) { return []byte("invalid"), nil })); err == nil {
		t.Fatal("invalid data published")
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, good) {
		t.Fatal("previous revision changed")
	}
	if entries, _ := os.ReadDir(root); len(entries) != 1 {
		t.Fatal("failed staging was not removed")
	}
	changed := testSite(testSiteEntry("TEST", "changed.example"))
	newValue, err := Prepare(context.Background(), root, request, bodies(func(string) ([]byte, error) { return changed, nil }))
	if err != nil {
		t.Fatal(err)
	}
	newDigest := sha256.Sum256(changed)
	if len(newValue.Geofiles) != 1 || newValue.Geofiles[0].OriginalSha256 != hex.EncodeToString(newDigest[:]) {
		t.Fatalf("expected updated originalSha256 %x, got %+v", newDigest, newValue.Geofiles)
	}
	newRevision := newValue.AssetRevision
	unrelated := filepath.Join(root, "unrelated")
	if err := os.Mkdir(unrelated, 0o700); err != nil {
		t.Fatal(err)
	}
	if Retire(root, []string{revision, newRevision}, false) != nil {
		t.Fatal("pending and committed revisions must both survive")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("rollback revision retired before commit")
	}
	if Retire(root, []string{newRevision}, false) != nil {
		t.Fatal("retirement failed")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unreferenced revision retained")
	}
	// A retired previous revision is downloaded again from its links.
	request.Refresh = false
	if _, err := Prepare(context.Background(), root, request, bodies(func(string) ([]byte, error) { return changed, nil })); err != nil {
		t.Fatal(err)
	}
	for _, retained := range []string{unrelated, filepath.Join(root, newRevision, "geosite.dat")} {
		if _, err := os.Stat(retained); err != nil {
			t.Fatal("retirement removed retained data")
		}
	}
}

func TestPreparedAssetsSkipOptionalAndAggregateMissingCodes(t *testing.T) {
	root := t.TempDir()
	downloads := map[string][]byte{
		"https://example.invalid/geoip.dat":   testIP("PRIVATE", []byte{10, 0, 0, 0}, 8),
		"https://example.invalid/geosite.dat": testSite(testSiteEntry("TEST", "example.com")),
	}
	fetch := bodies(func(url string) ([]byte, error) { return downloads[url], nil })
	request := PrepareRequest{
		Files:     map[string]string{"geoip": "https://example.invalid/geoip.dat", "geosite": "https://example.invalid/geosite.dat"},
		Selectors: []string{"geosite:test"},
		Optional:  []string{"geoip:ru", "geoip:private", "geosite:missing"},
	}
	for _, reduce := range []bool{true, false} {
		request.Reduce = reduce
		result, err := Prepare(context.Background(), root, request, fetch)
		if err != nil {
			t.Fatalf("reduce=%v: %v", reduce, err)
		}
		wantStatus := ReductionDisabled
		if reduce {
			wantStatus = ReductionReady
		}
		if result.ReductionStatus != wantStatus || !slices.Equal(result.SkippedGeodata, []string{"geoip:ru", "geosite:missing"}) {
			t.Fatalf("reduce=%v: status=%q skipped=%v", reduce, result.ReductionStatus, result.SkippedGeodata)
		}
	}
	// Missing required codes aggregate sorted across both files and leave no stage directory.
	before, _ := os.ReadDir(root)
	request.Selectors = []string{"geosite:proxied", "geosite:test", "geoip:ru", "geoip:aa"}
	var missing MissingError
	if _, err := Prepare(context.Background(), root, request, fetch); !errors.As(err, &missing) ||
		!slices.Equal(missing, MissingError{"geoip:aa", "geoip:ru", "geosite:proxied"}) {
		t.Fatalf("missing=%v err=%v", missing, err)
	}
	if after, _ := os.ReadDir(root); len(after) != len(before) {
		t.Fatal("missing-code failure left a stage directory")
	}
	// fullFileFallback on either file wins.
	request.Reduce = true
	request.Selectors = []string{"ext:geosite.dat:test", "geoip:private"}
	fallback, err := Prepare(context.Background(), root, request, fetch)
	if err != nil || fallback.ReductionStatus != ReductionFullFileFallback {
		t.Fatalf("fallback: %+v %v", fallback, err)
	}
}

func TestIdenticalAssetRefreshRetainsRevision(t *testing.T) {
	root := t.TempDir()
	original := testSite(testSiteEntry("TEST", "example.com"), testSiteEntry("OTHER", "other.example"))
	request := PrepareRequest{Files: map[string]string{"geosite": "https://example.invalid/geosite.dat"}, Selectors: []string{"geosite:test"}, Reduce: true}
	fetches := 0
	fetch := bodies(func(string) ([]byte, error) { fetches++; return original, nil })
	first, err := Prepare(context.Background(), root, request, fetch)
	if err != nil {
		t.Fatal(err)
	}
	revision := first.AssetRevision
	request.Previous = revision
	for _, refresh := range []bool{false, true} {
		request.Refresh = refresh
		value, err := Prepare(context.Background(), root, request, fetch)
		if err != nil {
			t.Fatal(err)
		}
		if value.AssetRevision != revision || value.Geofiles[0].Downloaded != refresh {
			t.Fatalf("refresh=%v: rev=%s downloaded=%v", refresh, value.AssetRevision, value.Geofiles[0].Downloaded)
		}
		file := value.Geofiles[0]
		if body, err := os.ReadFile(file.Original); err != nil || !bytes.Equal(body, original) ||
			file.Original != filepath.Join(root, revision, "geosite.original.dat") {
			t.Fatalf("original %v: %v", file.Original, err)
		}
	}
	if fetches != 2 {
		t.Fatalf("got %d downloads, want initial and forced refresh only", fetches)
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 1 {
		t.Fatal("redundant staging revision retained", err)
	}
	request.Refresh, request.Selectors = false, []string{"geosite:other"}
	changed, err := Prepare(context.Background(), root, request, fetch)
	if err != nil || changed.AssetRevision == revision || fetches != 2 || changed.Geofiles[0].Downloaded {
		t.Fatalf("changed selectors: %+v fetches=%d err=%v", changed, fetches, err)
	}
}

// A refresh sends the stored original's validators and keeps that original when the server reports it unchanged.
func TestAssetRefreshDownloadsOnlyChangedGeofiles(t *testing.T) {
	root := t.TempDir()
	site := func(domain string) []byte { return testSite(testSiteEntry("TEST", domain)) }
	var sent []Validators
	reply := func(body []byte, validators Validators) Fetch {
		return func(_ context.Context, _, _ string, stored Validators, destination string) (bool, Validators, error) {
			sent = append(sent, stored)
			if body == nil {
				return false, validators, nil
			}
			return true, validators, os.WriteFile(destination, body, 0o600)
		}
	}
	request := PrepareRequest{Files: map[string]string{"geosite": "https://example.invalid/geosite.dat"}, Selectors: []string{"geosite:test"}, Reduce: true}
	prepare := func(fetch Fetch, wantDownloaded bool) string {
		t.Helper()
		value, err := Prepare(context.Background(), root, request, fetch)
		if err != nil || value.Geofiles[0].Downloaded != wantDownloaded {
			t.Fatalf("err=%v downloaded=%v want=%v", err, value != nil && value.Geofiles[0].Downloaded, wantDownloaded)
		}
		request.Previous, request.Refresh = value.AssetRevision, true
		return request.Previous
	}
	tagged := Validators{ETag: `"v1"`, LastModified: "Wed, 28 Oct 2026 10:00:00 GMT"}
	first := prepare(reply(site("example.com"), tagged), true)
	if prepare(reply(nil, Validators{}), false) != first {
		t.Fatal("an unchanged geofile prepared a new revision")
	}
	// The same bytes under a new tag keep the revision and send the new tag next time.
	if prepare(reply(site("example.com"), Validators{ETag: `"v2"`}), true) != first {
		t.Fatal("identical bytes prepared a new revision")
	}
	changed := prepare(reply(site("changed.example"), Validators{ETag: `"v3"`}), true)
	if changed == first {
		t.Fatal("a changed geofile kept the old revision")
	}
	if prepare(reply(nil, Validators{}), false) != changed {
		t.Fatal("an unchanged geofile prepared a new revision")
	}
	// Another link's server must not judge this copy.
	request.Files["geosite"] = "https://other.invalid/geosite.dat"
	prepare(reply(site("other.example"), Validators{}), true)
	want := []Validators{{}, tagged, tagged, {ETag: `"v2"`}, {ETag: `"v3"`}, {}}
	if !slices.Equal(sent, want) {
		t.Fatalf("sent validators %v, want %v", sent, want)
	}
	if entries, _ := os.ReadDir(root); len(entries) != 3 {
		t.Fatalf("got %d revisions, want the first, the changed and the other link's", len(entries))
	}
}

// A runetfreedom geosite.dat is 85 MB, most of it categories few profiles name (Elarni).
func TestPreparedAssetsTrimAGeofileOverTheCoreLimit(t *testing.T) {
	root := t.TempDir()
	small := testSite(testSiteEntry("TEST", "example.com"))
	const filler = 66 << 20
	head := protowire.AppendBytes(protowire.AppendTag(nil, 1, protowire.BytesType), []byte("BIG"))
	head = protowire.AppendVarint(protowire.AppendTag(head, 15, protowire.BytesType), filler)
	framing := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.BytesType), uint64(len(head)+filler))
	original := slices.Concat(small, framing, head)
	fetch := func(_ context.Context, _, _ string, _ Validators, destination string) (bool, Validators, error) {
		file, err := os.Create(destination)
		if err != nil {
			return false, Validators{}, err
		}
		_, err = file.Write(original)
		return true, Validators{}, errors.Join(err, file.Truncate(int64(len(original)+filler)), file.Close())
	}
	request := PrepareRequest{Files: map[string]string{"geosite": "https://example.invalid/geosite.dat"}, Selectors: []string{"geosite:test"}, Reduce: true}
	value, err := Prepare(context.Background(), root, request, fetch)
	if err != nil {
		t.Fatal(err)
	}
	file := value.Geofiles[0]
	if file.Bytes != int64(len(small)) || file.OriginalBytes != int64(len(original)+filler) {
		t.Fatalf("sizes %+v", file)
	}
	// The stored original is trimmed again without a download.
	request.Previous = value.AssetRevision
	if _, err := Prepare(context.Background(), root, request, bodies(func(string) ([]byte, error) { return nil, errors.New("fetch_failed") })); err != nil {
		t.Fatalf("stored original: %v", err)
	}
	request.Previous = ""
	// The core would load the complete file whole.
	request.Reduce = false
	if _, err := Prepare(context.Background(), root, request, fetch); err == nil || err.Error() != "input_too_large" {
		t.Fatalf("complete file: %v, want input_too_large", err)
	}
}

// A stored geofile that became unreadable is downloaded again in full without stale validators.
func TestDamagedStoredGeofileIsDownloadedAgain(t *testing.T) {
	root := t.TempDir()
	original := testSite(testSiteEntry("TEST", "example.com"))
	tagged := Validators{ETag: `"v1"`}
	downloads := 0
	fetch := func(_ context.Context, _, _ string, stored Validators, destination string) (bool, Validators, error) {
		if stored == tagged {
			return false, stored, nil
		}
		downloads++
		return true, tagged, os.WriteFile(destination, original, 0o600)
	}
	request := PrepareRequest{Files: map[string]string{"geosite": "https://example.invalid/geosite.dat"}, Selectors: []string{"geosite:test"}, Reduce: true}
	first, err := Prepare(context.Background(), root, request, fetch)
	if err != nil {
		t.Fatal(err)
	}
	request.Previous = first.AssetRevision
	if err := os.WriteFile(filepath.Join(root, request.Previous, "geosite.original.dat"), original[:len(original)/2], 0o600); err != nil {
		t.Fatal(err)
	}
	for _, refresh := range []bool{false, true} {
		request.Refresh = refresh
		repaired, err := Prepare(context.Background(), root, request, fetch)
		if err != nil || !repaired.Geofiles[0].Downloaded {
			t.Fatalf("refresh %v: %+v %v", refresh, repaired, err)
		}
	}
	if downloads != 3 {
		t.Fatalf("downloads = %d, want 3", downloads)
	}
}

func TestPrepareAndRetireRootContainment(t *testing.T) {
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	fileLeaf := filepath.Join(base, "file")
	if err := os.WriteFile(fileLeaf, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	badRoots := []string{"", "relative/assets", base + string(os.PathSeparator) + "a" + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "real", realDir + string(os.PathSeparator), realDir + string(os.PathSeparator) + string(os.PathSeparator) + "sub", fileLeaf}
	if runtime.GOOS != "windows" {
		linkLeaf := filepath.Join(base, "link")
		if err := os.Symlink(realDir, linkLeaf); err != nil {
			t.Fatal(err)
		}
		badRoots = append(badRoots, linkLeaf)
		// Symlink in a parent component (like /var -> /private/var on iOS) is allowed.
		childUnderLink := filepath.Join(linkLeaf, "assets")
		if _, err := Prepare(context.Background(), childUnderLink, PrepareRequest{}, nil); err != nil {
			t.Fatalf("parent symlink rejected: %v", err)
		}
	}
	for _, bad := range badRoots {
		if _, err := Prepare(context.Background(), bad, PrepareRequest{}, nil); err == nil || err.Error() != "invalid_assets" {
			t.Errorf("Prepare(%q): got %v, want invalid_assets", bad, err)
		}
		if err := Retire(bad, nil, false); err == nil || err.Error() != "invalid_assets" {
			t.Errorf("Retire(%q): got %v, want invalid_assets", bad, err)
		}
	}
}

func TestPrepareRejectsSymlinkedPreviousAndStoredOriginal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks require privileges on Windows")
	}
	root := t.TempDir()
	outside := t.TempDir()
	secret := testSite(testSiteEntry("TEST", "secret.example"))
	if err := os.WriteFile(filepath.Join(outside, "geosite.original.dat"), secret, 0o600); err != nil {
		t.Fatal(err)
	}
	rev1 := strings.Repeat("a", 64)
	if err := os.Symlink(outside, filepath.Join(root, rev1)); err != nil {
		t.Fatal(err)
	}
	req := PrepareRequest{Previous: rev1, Files: map[string]string{"geosite": "https://example.invalid/geosite.dat"}, Selectors: []string{"geosite:test"}, Reduce: true}
	if _, err := Prepare(context.Background(), root, req, bodies(func(string) ([]byte, error) { return nil, errors.New("should_not_fetch") })); err == nil || err.Error() != "invalid_assets" {
		t.Fatalf("symlinked previous: got %v, want invalid_assets", err)
	}
	rev2 := strings.Repeat("b", 64)
	if err := os.Mkdir(filepath.Join(root, rev2), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "geosite.original.dat"), filepath.Join(root, rev2, "geosite.original.dat")); err != nil {
		t.Fatal(err)
	}
	req.Previous = rev2
	if _, err := Prepare(context.Background(), root, req, bodies(func(string) ([]byte, error) { return nil, errors.New("should_not_fetch") })); err == nil || err.Error() != "invalid_assets" {
		t.Fatalf("symlinked original: got %v, want invalid_assets", err)
	}
	if entries, _ := os.ReadDir(root); len(entries) != 2 {
		t.Fatalf("failed symlink prepare left stage behind: %d entries", len(entries))
	}
}

func TestPrepareCallerRevisionAndCollision(t *testing.T) {
	root := t.TempDir()
	chosen := strings.Repeat("1", 64)
	original := testSite(testSiteEntry("TEST", "example.com"))
	fetch := bodies(func(string) ([]byte, error) { return original, nil })
	req := PrepareRequest{Revision: chosen, Files: map[string]string{"geosite": "https://example.invalid/geosite.dat"}, Selectors: []string{"geosite:test"}, Reduce: true}
	prepared, err := Prepare(context.Background(), root, req, fetch)
	if err != nil || prepared.AssetRevision != chosen {
		t.Fatalf("caller revision: %+v %v", prepared, err)
	}
	marker := filepath.Join(root, chosen, "geosite.dat")
	before, _ := os.ReadFile(marker)
	if _, err := Prepare(context.Background(), root, req, fetch); err == nil || err.Error() != "assets_unavailable" {
		t.Fatalf("collision: got %v, want assets_unavailable", err)
	}
	if after, err := os.ReadFile(marker); err != nil || !bytes.Equal(before, after) {
		t.Fatal("collision damaged existing revision")
	}
	for _, bad := range []string{"00000000-0000-4000-8000-000000000001", "../escape", strings.Repeat("A", 64)} {
		req.Revision = bad
		if _, err := Prepare(context.Background(), root, req, fetch); err == nil || err.Error() != "invalid_assets" {
			t.Errorf("bad revision %q: got %v, want invalid_assets", bad, err)
		}
	}
}

func TestPrepareCancellationRemovesStage(t *testing.T) {
	root := t.TempDir()
	original := testSite(testSiteEntry("TEST", "example.com"))
	req := PrepareRequest{Files: map[string]string{"geosite": "https://example.invalid/geosite.dat"}, Selectors: []string{"geosite:test"}, Reduce: true}
	// Cancel mid-fetch.
	ctx, cancel := context.WithCancel(context.Background())
	_, err := Prepare(ctx, root, req, func(ctx context.Context, _, _ string, _ Validators, _ string) (bool, Validators, error) {
		cancel()
		return false, Validators{}, ctx.Err()
	})
	if err == nil || err.Error() != "canceled" {
		t.Fatalf("mid-fetch cancel: got %v, want canceled", err)
	}
	// Cancel right after fetch (before reduce).
	ctx2, cancel2 := context.WithCancel(context.Background())
	_, err = Prepare(ctx2, root, req, func(_ context.Context, _, _ string, _ Validators, dst string) (bool, Validators, error) {
		err := os.WriteFile(dst, original, 0o600)
		cancel2()
		return true, Validators{}, err
	})
	if err == nil || err.Error() != "canceled" {
		t.Fatalf("post-fetch cancel: got %v, want canceled", err)
	}
	if entries, _ := os.ReadDir(root); len(entries) != 0 {
		t.Fatalf("canceled prepare left %d stage entries", len(entries))
	}
}

func TestRetireLegacyUUID(t *testing.T) {
	root := t.TempDir()
	hexKeep, hexDrop := strings.Repeat("a", 64), strings.Repeat("b", 64)
	uuidKeep, uuidDrop := "11111111-2222-4333-8444-555555555555", "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	for _, name := range []string{hexKeep, hexDrop, uuidKeep, uuidDrop, "other"} {
		if err := os.Mkdir(filepath.Join(root, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	var uuidLink string
	if runtime.GOOS != "windows" {
		uuidLink = "99999999-2222-4333-8444-555555555555"
		if err := os.Symlink(t.TempDir(), filepath.Join(root, uuidLink)); err != nil {
			t.Fatal(err)
		}
	}
	if err := Retire(root, []string{uuidKeep}, false); err == nil || err.Error() != "invalid_assets" {
		t.Fatalf("UUID keep with legacyUUID=false: %v", err)
	}
	if err := Retire(root, []string{hexKeep}, false); err != nil {
		t.Fatal(err)
	}
	// Without legacyUUID, UUID directories are untouched while unkept hex is removed.
	if _, err := os.Stat(filepath.Join(root, hexDrop)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("hexDrop survived")
	}
	if _, err := os.Stat(filepath.Join(root, uuidDrop)); err != nil {
		t.Fatal("uuidDrop removed without legacyUUID")
	}
	if err := Retire(root, []string{strings.ToUpper(uuidDrop)}, true); err == nil || err.Error() != "invalid_assets" {
		t.Fatalf("uppercase UUID accepted: %v", err)
	}
	if err := Retire(root, []string{hexKeep, uuidKeep}, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, uuidDrop)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("uuidDrop survived legacyUUID retire")
	}
	for _, kept := range []string{hexKeep, uuidKeep, "other"} {
		if _, err := os.Stat(filepath.Join(root, kept)); err != nil {
			t.Fatalf("%s was removed", kept)
		}
	}
	if uuidLink != "" {
		if _, err := os.Lstat(filepath.Join(root, uuidLink)); err != nil {
			t.Fatal("symlinked UUID directory was removed")
		}
	}
}

func TestPrepareExplicitRevisionIsNotDiscardedOnIdenticalRefresh(t *testing.T) {
	root := t.TempDir()
	original := testSite(testSiteEntry("TEST", "example.com"))
	fetch := bodies(func(string) ([]byte, error) { return original, nil })
	req := PrepareRequest{Files: map[string]string{"geosite": "https://example.invalid/geosite.dat"}, Selectors: []string{"geosite:test"}, Reduce: true}
	first, err := Prepare(context.Background(), root, req, fetch)
	if err != nil {
		t.Fatal(err)
	}
	revB := strings.Repeat("2", 64)
	req.Previous, req.Revision, req.Refresh = first.AssetRevision, revB, true
	second, err := Prepare(context.Background(), root, req, fetch)
	if err != nil || second.AssetRevision != revB {
		t.Fatalf("explicit revision discarded: %+v err=%v", second, err)
	}
	if second.Geofiles[0].Original != filepath.Join(root, revB, "geosite.original.dat") {
		t.Fatalf("unexpected original path: %s", second.Geofiles[0].Original)
	}
	// A concurrent Retire keeping only the reserved revision B must leave B intact.
	if err := Retire(root, []string{revB}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, first.AssetRevision)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("previous revision A was not retired")
	}
	for _, path := range []string{filepath.Join(root, revB, "geosite.dat"), second.Geofiles[0].Original} {
		if data, err := os.ReadFile(path); err != nil || len(data) == 0 {
			t.Fatalf("reserved revision file %s unreadable: %v", path, err)
		}
	}
	revC := strings.Repeat("3", 64)
	req.Previous, req.Revision, req.AllowReuse, req.Refresh = revB, revC, true, true
	reused, err := Prepare(context.Background(), root, req, fetch)
	if err != nil || reused.AssetRevision != revB || reused.Geofiles[0].Original != filepath.Join(root, revB, "geosite.original.dat") {
		t.Fatalf("allowReuse did not keep previous revision: %+v err=%v", reused, err)
	}
	if _, err := os.Stat(filepath.Join(root, revC)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unused explicit stage revision was left behind on reuse")
	}
}

func TestPrepareReuseRejectsOversizedStoredOriginalWithoutCopying(t *testing.T) {
	root := t.TempDir()
	original := testSite(testSiteEntry("TEST", "example.com"))
	req := PrepareRequest{Files: map[string]string{"geosite": "https://example.invalid/geosite.dat"}, Selectors: []string{"geosite:test"}, Reduce: true}
	first, err := Prepare(context.Background(), root, req, bodies(func(string) ([]byte, error) { return original, nil }))
	if err != nil {
		t.Fatal(err)
	}
	stored := filepath.Join(root, first.AssetRevision, "geosite.original.dat")
	if err := os.Truncate(stored, MaxSourceBytes+1); err != nil {
		t.Fatal(err)
	}
	req.Previous, req.Refresh = first.AssetRevision, false
	_, err = Prepare(context.Background(), root, req, bodies(func(string) ([]byte, error) { return nil, errors.New("should_not_fetch") }))
	if err == nil || err.Error() != "input_too_large" {
		t.Fatalf("oversized stored original: got %v, want input_too_large", err)
	}
	if entries, _ := os.ReadDir(root); len(entries) != 1 {
		t.Fatalf("oversized reuse left stage behind: %d entries", len(entries))
	}
}

func TestPrepareCancellationDuringSameAssetFilesDoesNotPublish(t *testing.T) {
	root := t.TempDir()
	original := testSite(testSiteEntry("TEST", "example.com"))
	url := "https://example.invalid/geosite.dat"
	req := PrepareRequest{Files: map[string]string{"geosite": url}, Selectors: []string{"geosite:test"}, Reduce: true}
	first, err := Prepare(context.Background(), root, req, func(_ context.Context, _, _ string, _ Validators, dst string) (bool, Validators, error) {
		return true, Validators{ETag: `"v1"`}, os.WriteFile(dst, original, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	prevHook := sameFileChunkHook
	sameFileChunkHook = func() { cancel() }
	t.Cleanup(func() { sameFileChunkHook = prevHook })

	req.Previous, req.Refresh = first.AssetRevision, true
	_, err = Prepare(ctx, root, req, func(_ context.Context, _, _ string, _ Validators, dst string) (bool, Validators, error) {
		return true, Validators{ETag: `"v2"`}, os.WriteFile(dst, original, 0o600)
	})
	if err == nil || err.Error() != "canceled" {
		t.Fatalf("cancel during sameAssetFiles: got %v, want canceled", err)
	}
	if entries, _ := os.ReadDir(root); len(entries) != 1 {
		t.Fatalf("canceled comparison left stage behind: %d entries", len(entries))
	}
	if v, _ := readAssetSourceFile(filepath.Join(root, first.AssetRevision, "geosite.source.json")); v.ETag != `"v1"` {
		t.Fatalf("previous validators changed after cancel: %+v", v)
	}
}

func TestPrepareSyncFailureOnCountJSONRemovesStage(t *testing.T) {
	root := t.TempDir()
	original := testSite(testSiteEntry("TEST", "example.com"))
	syncedJSON := false
	prevHook := syncFileHook
	syncFileHook = func(file *os.File) error {
		if strings.HasSuffix(file.Name(), "geosite.json") {
			syncedJSON = true
			return errors.New("injected_sync_error")
		}
		return file.Sync()
	}
	t.Cleanup(func() { syncFileHook = prevHook })

	req := PrepareRequest{Files: map[string]string{"geosite": "https://example.invalid/geosite.dat"}, Selectors: []string{"geosite:test"}, Reduce: true}
	if _, err := Prepare(context.Background(), root, req, bodies(func(string) ([]byte, error) { return original, nil })); err == nil || err.Error() != "assets_unavailable" {
		t.Fatalf("count json sync failure: got %v, want assets_unavailable", err)
	}
	if !syncedJSON {
		t.Fatal("geosite.json was not synced")
	}
	if entries, _ := os.ReadDir(root); len(entries) != 0 {
		t.Fatalf("sync failure left stage behind: %d entries", len(entries))
	}
}

// The index repeats a category's code for each of its attributes. The first file, of under 1 MB, asks for an
// index of 1.8 GB and must be refused before it takes that memory.
func TestPrepareBoundsTheCountJSON(t *testing.T) {
	for name, tc := range map[string]struct {
		code  string
		count int
		key   func(int) string
		want  error
	}{
		"distinct attributes": {strings.Repeat("A", 60000), 30000, func(i int) string { return fmt.Sprintf("k%d", i) }, errInvalid},
		"short names":         {"A", 3 << 20, func(i int) string { return fmt.Sprintf("k%d", i) }, errInvalid},
		"repeated attribute":  {strings.Repeat("A", 60000), 30000, func(int) string { return "k" }, nil},
		"escaped code":        {strings.Repeat("\x01", MaxFileBytes/6), 1, func(int) string { return "k" }, errInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			site := testSiteEntry(tc.code, "example.com")
			for i := range tc.count {
				site.Domain[0].Attribute = append(site.Domain[0].Attribute, &geodata.Domain_Attribute{Key: tc.key(i)})
			}
			original := testSite(site)
			req := PrepareRequest{Files: map[string]string{"geosite": "https://example.invalid/geosite.dat"}}
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			_, err := Prepare(context.Background(), root, req, bodies(func(string) ([]byte, error) { return original, nil }))
			runtime.ReadMemStats(&after)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if took := (after.TotalAlloc - before.TotalAlloc) >> 20; took > 256 {
				t.Fatalf("the index took %d MB", took)
			}
			if entries, _ := os.ReadDir(root); err != nil && len(entries) != 0 {
				t.Fatalf("a refused index left its stage behind: %d entries", len(entries))
			}
		})
	}
}

func TestPrepareRebuildsWhenPreviousCountJSONIsMissingOrTruncated(t *testing.T) {
	root := t.TempDir()
	original := testSite(testSiteEntry("TEST", "example.com"))
	fetch := bodies(func(string) ([]byte, error) { return original, nil })
	req := PrepareRequest{Files: map[string]string{"geosite": "https://example.invalid/geosite.dat"}, Selectors: []string{"geosite:test"}, Reduce: true}
	first, err := Prepare(context.Background(), root, req, fetch)
	if err != nil {
		t.Fatal(err)
	}
	wantJSON, err := os.ReadFile(filepath.Join(root, first.AssetRevision, "geosite.json"))
	if err != nil || !json.Valid(wantJSON) {
		t.Fatalf("initial geosite.json invalid: %v", err)
	}

	// Missing geosite.json in previous revision must not be reused.
	if err := os.Remove(filepath.Join(root, first.AssetRevision, "geosite.json")); err != nil {
		t.Fatal(err)
	}
	req.Previous, req.Refresh = first.AssetRevision, false
	second, err := Prepare(context.Background(), root, req, fetch)
	if err != nil || second.AssetRevision == first.AssetRevision {
		t.Fatalf("missing count index reused broken revision: %+v err=%v", second, err)
	}
	if got, err := os.ReadFile(filepath.Join(root, second.AssetRevision, "geosite.json")); err != nil || !bytes.Equal(got, wantJSON) {
		t.Fatalf("rebuilt geosite.json after missing: %q err=%v", got, err)
	}

	// Truncated geosite.json in previous revision must not be reused.
	if err := os.WriteFile(filepath.Join(root, second.AssetRevision, "geosite.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	req.Previous = second.AssetRevision
	third, err := Prepare(context.Background(), root, req, fetch)
	if err != nil || third.AssetRevision == second.AssetRevision {
		t.Fatalf("truncated count index reused broken revision: %+v err=%v", third, err)
	}
	if got, err := os.ReadFile(filepath.Join(root, third.AssetRevision, "geosite.json")); err != nil || !bytes.Equal(got, wantJSON) {
		t.Fatalf("rebuilt geosite.json after truncation: %q err=%v", got, err)
	}
}

// reusedOriginal is a geofile prepared twice, the second time for other selectors.
type reusedOriginal struct {
	root                  string
	request               PrepareRequest
	original              []byte
	first, second         *Prepared
	firstPath, secondPath string
	sameInode             bool
}

func prepareReusedOriginal(t *testing.T) reusedOriginal {
	t.Helper()
	r := reusedOriginal{
		root:     t.TempDir(),
		original: testSite(testSiteEntry("TEST", "example.com"), testSiteEntry("OTHER", "other.example")),
		request:  PrepareRequest{Files: map[string]string{"geosite": "https://example.invalid/geosite.dat"}, Selectors: []string{"geosite:test"}, Reduce: true},
	}
	var err error
	if r.first, err = Prepare(context.Background(), r.root, r.request, bodies(func(string) ([]byte, error) { return r.original, nil })); err != nil {
		t.Fatal(err)
	}
	r.request.Previous, r.request.Selectors = r.first.AssetRevision, []string{"geosite:other"}
	if r.second, err = Prepare(context.Background(), r.root, r.request, bodies(func(string) ([]byte, error) { return nil, errors.New("should_not_fetch") })); err != nil {
		t.Fatal(err)
	}
	if r.second.AssetRevision == r.first.AssetRevision || r.second.Geofiles[0].Downloaded {
		t.Fatalf("expected new revision reusing original, got %+v", r.second)
	}
	r.firstPath = filepath.Join(r.root, r.first.AssetRevision, "geosite.original.dat")
	r.secondPath = filepath.Join(r.root, r.second.AssetRevision, "geosite.original.dat")
	firstInfo, err := os.Stat(r.firstPath)
	if err != nil {
		t.Fatal(err)
	}
	secondInfo, err := os.Stat(r.secondPath)
	if err != nil {
		t.Fatal(err)
	}
	r.sameInode = os.SameFile(firstInfo, secondInfo)
	return r
}

func TestReusedOriginalSharesInode(t *testing.T) {
	// Editing selectors produces a new revision whose original hard-links the previous one.
	r := prepareReusedOriginal(t)
	if !r.sameInode {
		t.Fatal("reused original does not share an inode with previous original")
	}

	// sameFile must short-circuit via os.SameFile without reading a single chunk.
	chunksRead := 0
	prevChunkHook := sameFileChunkHook
	sameFileChunkHook = func() { chunksRead++ }
	t.Cleanup(func() { sameFileChunkHook = prevChunkHook })
	same, err := sameFile(context.Background(), r.firstPath, r.secondPath)
	if err != nil || !same {
		t.Fatalf("sameFile for hard-linked originals: same=%v err=%v", same, err)
	}
	if chunksRead != 0 {
		t.Fatalf("sameFile read %d chunks for hard-linked originals, want 0", chunksRead)
	}
	sameFileChunkHook = prevChunkHook

	// Re-preparing with identical selectors hits sameFile's SameFile shortcut and keeps the revision.
	r.request.Previous = r.second.AssetRevision
	retained, err := Prepare(context.Background(), r.root, r.request, bodies(func(string) ([]byte, error) {
		return nil, errors.New("should_not_fetch")
	}))
	if err != nil || retained.AssetRevision != r.second.AssetRevision {
		t.Fatalf("retained prepare: %+v %v", retained, err)
	}

	// Retiring the previous revision unlinks its entry while leaving the new revision's original intact.
	if err := Retire(r.root, []string{r.second.AssetRevision}, false); err != nil {
		t.Fatal(err)
	}
	if body, err := os.ReadFile(r.secondPath); err != nil || !bytes.Equal(body, r.original) {
		t.Fatalf("new revision original damaged after retiring previous: err=%v", err)
	}
}

func TestReusedOriginalFallsBackToCopyWhenLinkFails(t *testing.T) {
	prevLink := linkAssetFile
	linkCalls := 0
	linkAssetFile = func(string, string) error {
		linkCalls++
		return errors.New("cross-device link")
	}
	t.Cleanup(func() { linkAssetFile = prevLink })

	r := prepareReusedOriginal(t)
	if linkCalls != 1 {
		t.Fatalf("linkCalls = %d, want 1", linkCalls)
	}
	if r.sameInode {
		t.Fatal("fallback copy unexpectedly shares an inode")
	}
	if body, err := os.ReadFile(r.secondPath); err != nil || !bytes.Equal(body, r.original) {
		t.Fatalf("fallback copy content mismatch: err=%v", err)
	}
	if r.second.Geofiles[0].OriginalSha256 != r.first.Geofiles[0].OriginalSha256 {
		t.Fatalf("sha256 mismatch: %s vs %s", r.second.Geofiles[0].OriginalSha256, r.first.Geofiles[0].OriginalSha256)
	}
	same, err := sameFile(context.Background(), r.firstPath, r.secondPath)
	if err != nil || !same {
		t.Fatalf("sameFile for identical copied originals: same=%v err=%v", same, err)
	}
}

func TestPreviousOriginalSurvivesFailedStageRemoval(t *testing.T) {
	root := t.TempDir()
	ipBytes := testIP("PRIVATE", []byte{10, 0, 0, 0}, 8)
	first, err := Prepare(context.Background(), root, PrepareRequest{
		Files:     map[string]string{"geoip": "https://example.invalid/geoip.dat"},
		Selectors: []string{"geoip:private"},
		Reduce:    true,
	}, bodies(func(string) ([]byte, error) { return ipBytes, nil }))
	if err != nil {
		t.Fatal(err)
	}
	prevOrig := filepath.Join(root, first.AssetRevision, "geoip.original.dat")
	prevDat := filepath.Join(root, first.AssetRevision, "geoip.dat")
	beforeInfo, err := os.Stat(prevOrig)
	if err != nil {
		t.Fatal(err)
	}
	beforeDat, err := os.ReadFile(prevDat)
	if err != nil {
		t.Fatal(err)
	}

	// Stage links geoip.original.dat, then fails while fetching geosite, triggering os.RemoveAll(stage).
	var stageDir string
	linkedInStage := false
	_, err = Prepare(context.Background(), root, PrepareRequest{
		Previous: first.AssetRevision,
		Files: map[string]string{
			"geoip":   "https://example.invalid/geoip.dat",
			"geosite": "https://example.invalid/geosite.dat",
		},
		Selectors: []string{"geoip:private", "geosite:test"},
		Reduce:    true,
	}, func(_ context.Context, name, _ string, _ Validators, destination string) (bool, Validators, error) {
		if name != "geosite" {
			t.Fatalf("unexpected fetch for %s", name)
		}
		stageDir = filepath.Dir(destination)
		stageOrigInfo, statErr := os.Stat(filepath.Join(stageDir, "geoip.original.dat"))
		if statErr != nil {
			t.Fatalf("expected linked original in stage: %v", statErr)
		}
		linkedInStage = os.SameFile(beforeInfo, stageOrigInfo)
		return false, Validators{}, errors.New("fetch_failed")
	})
	if err == nil || err.Error() != "fetch_failed" {
		t.Fatalf("got %v, want fetch_failed", err)
	}
	if !linkedInStage {
		t.Fatal("stage original was not hard-linked to previous original before failure")
	}
	if _, err := os.Stat(stageDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed stage %s was not removed: %v", stageDir, err)
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 1 {
		t.Fatalf("expected only previous revision in root, got %d entries (err=%v)", len(entries), err)
	}
	afterInfo, err := os.Stat(prevOrig)
	if err != nil || !os.SameFile(beforeInfo, afterInfo) {
		t.Fatalf("previous original inode changed or missing after stage removal: err=%v", err)
	}
	if body, err := os.ReadFile(prevOrig); err != nil || !bytes.Equal(body, ipBytes) {
		t.Fatalf("previous original contents damaged after stage removal: err=%v", err)
	}
	if body, err := os.ReadFile(prevDat); err != nil || !bytes.Equal(body, beforeDat) {
		t.Fatalf("previous reduced file damaged after stage removal: err=%v", err)
	}
}

func TestCopyAssetFileRejectsLinkTargetMismatch(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "source.dat")
	other := filepath.Join(dir, "other.dat")
	if err := os.WriteFile(source, []byte("source"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(other, []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}

	prevLink := linkAssetFile
	t.Cleanup(func() { linkAssetFile = prevLink })

	// Simulate a TOCTOU swap where link resolves to a different file.
	linkAssetFile = func(_, dst string) error { return os.Link(other, dst) }
	target := filepath.Join(dir, "target-other.dat")
	if err := copyAssetFile(context.Background(), source, target); err == nil || err.Error() != "invalid_assets" {
		t.Fatalf("mismatched link target: got %v, want invalid_assets", err)
	}
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("mismatched link target was not cleaned up: %v", err)
	}

	if runtime.GOOS != "windows" {
		// Simulate Linux link(2) duplicating a swapped symlink into target.
		linkAssetFile = func(_, dst string) error { return os.Symlink(other, dst) }
		symTarget := filepath.Join(dir, "target-symlink.dat")
		if err := copyAssetFile(context.Background(), source, symTarget); err == nil || err.Error() != "invalid_assets" {
			t.Fatalf("symlink link target: got %v, want invalid_assets", err)
		}
		if _, err := os.Lstat(symTarget); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("symlink link target was not cleaned up: %v", err)
		}
	}
}

func TestPrepareRefetchesChangedURLWithoutValidatorsOnRuleEditOrOtherFileRefresh(t *testing.T) {
	root := t.TempDir()
	ipA := testIP("US", []byte{198, 0, 2, 0}, 24)
	ipB := testIP("US", []byte{203, 0, 113, 0}, 24)
	ipC := testIP("US", []byte{192, 0, 2, 0}, 24)
	siteA := testSite(testSiteEntry("TEST", "example.com"), testSiteEntry("OTHER", "other.example"))
	payloads := map[string][]byte{
		"https://a.invalid/geoip.dat":   ipA,
		"https://b.invalid/geoip.dat":   ipB,
		"https://c.invalid/geoip.dat":   ipC,
		"https://a.invalid/geosite.dat": siteA,
	}
	var fetched []string
	fetch := bodies(func(url string) ([]byte, error) {
		fetched = append(fetched, url)
		return payloads[url], nil
	})
	req := PrepareRequest{
		Files:     map[string]string{"geoip": "https://a.invalid/geoip.dat", "geosite": "https://a.invalid/geosite.dat"},
		Selectors: []string{"geoip:us", "geosite:test"},
		Reduce:    true,
	}
	first, err := Prepare(context.Background(), root, req, fetch)
	if err != nil {
		t.Fatal(err)
	}
	for name, wantURL := range req.Files {
		src, ok := readAssetSourceFile(filepath.Join(root, first.AssetRevision, name+".source.json"))
		if !ok || src.URL != wantURL {
			t.Fatalf("%s.source.json = %+v (ok=%v), want url=%q", name, src, ok, wantURL)
		}
	}

	// Rule edit (Refresh: false) with a changed geoip URL must fetch the new URL instead of copying ipA.
	fetched = nil
	req.Previous, req.Refresh, req.Selectors = first.AssetRevision, false, []string{"geoip:us", "geosite:other"}
	req.Files["geoip"] = "https://b.invalid/geoip.dat"
	second, err := Prepare(context.Background(), root, req, fetch)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(fetched, []string{"https://b.invalid/geoip.dat"}) {
		t.Fatalf("rule edit fetched %v, want only new geoip URL", fetched)
	}
	if body, err := os.ReadFile(filepath.Join(root, second.AssetRevision, "geoip.original.dat")); err != nil || !bytes.Equal(body, ipB) {
		t.Fatalf("rule edit copied stale geoip original (err=%v)", err)
	}

	// Single-file refresh of geosite with a changed geoip URL must also fetch the new geoip URL.
	fetched = nil
	req.Previous, req.Refresh, req.File = second.AssetRevision, true, "geosite"
	req.Files["geoip"] = "https://c.invalid/geoip.dat"
	third, err := Prepare(context.Background(), root, req, fetch)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(fetched, []string{"https://c.invalid/geoip.dat", "https://a.invalid/geosite.dat"}) {
		t.Fatalf("other-file refresh fetched %v, want new geoip and refreshed geosite", fetched)
	}
	if body, err := os.ReadFile(filepath.Join(root, third.AssetRevision, "geoip.original.dat")); err != nil || !bytes.Equal(body, ipC) {
		t.Fatalf("other-file refresh copied stale geoip original (err=%v)", err)
	}
}
