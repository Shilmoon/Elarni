package update

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// site serves a signed release of version and counts the fetches of each address.
type site struct {
	files   map[string][]byte
	fetched map[string]int
}

func newSite(private ed25519.PrivateKey, version string, body []byte) (*site, []Asset) {
	name := "elarni_" + version + "-20_amd64.deb"
	sum := sha256.Sum256(body)
	sums := []byte(hex.EncodeToString(sum[:]) + "  " + name + "\n")
	server := &site{fetched: map[string]int{}, files: map[string][]byte{
		"https://releases.test/" + name:          body,
		"https://releases.test/" + SumsName:      sums,
		"https://releases.test/" + SignatureName: Sign(private, sums),
	}}
	return server, []Asset{
		{Name: "notes.txt", URL: "https://releases.test/notes.txt"},
		{Name: name, URL: "https://releases.test/" + name},
		{Name: SumsName, URL: "https://releases.test/" + SumsName},
		{Name: SignatureName, URL: "https://releases.test/" + SignatureName},
	}
}

func (s *site) fetch(_ context.Context, address string, limit int64, destination string) ([]byte, error) {
	s.fetched[address]++
	body, found := s.files[address]
	if !found {
		return nil, errors.New("subscription_unavailable")
	}
	if int64(len(body)) > limit {
		return nil, errors.New("input_too_large")
	}
	if destination == "" {
		return body, nil
	}
	return nil, os.WriteFile(destination, body, 0o600)
}

func entries(t *testing.T, directory string) []string {
	t.Helper()
	list, err := os.ReadDir(directory)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range list {
		names = append(names, entry.Name())
	}
	return names
}

func TestDownloadStagesAVerifiedReleaseOnce(t *testing.T) {
	private := testKey(t)
	server, assets := newSite(private, "0.7.0", []byte("package"))
	directory := filepath.Join(t.TempDir(), "update")
	request := Request{Assets: assets, Kind: Deb, Directory: directory}
	for range 2 {
		got, err := Download(context.Background(), request, "0.6.1", server.fetch)
		if err != nil || got.Version != "0.7.0" || got.Name != "elarni_0.7.0-20_amd64.deb" {
			t.Fatalf("%+v, %v", got, err)
		}
		if staged, err := Staged(directory, Deb, "0.6.1"); err != nil || staged != got {
			t.Fatalf("%+v, %v", staged, err)
		}
	}
	// The second run reads the small files again and keeps the package it has.
	if count := server.fetched["https://releases.test/elarni_0.7.0-20_amd64.deb"]; count != 1 {
		t.Fatalf("the package was fetched %d times", count)
	}
	if got := entries(t, directory); len(got) != 3 {
		t.Fatalf("staged %v", got)
	}
}

func TestDownloadReplacesAnOlderDownload(t *testing.T) {
	private := testKey(t)
	directory := filepath.Join(t.TempDir(), "update")
	for _, version := range []string{"0.7.0", "0.7.1"} {
		server, assets := newSite(private, version, []byte("package "+version))
		got, err := Download(context.Background(), Request{Assets: assets, Kind: Deb, Directory: directory}, "0.6.1", server.fetch)
		if err != nil || got.Version != version {
			t.Fatalf("%+v, %v", got, err)
		}
	}
	if got := entries(t, directory); len(got) != 3 {
		t.Fatalf("staged %v", got)
	}
}

func TestDownloadRefusesAnUnsignedOrChangedRelease(t *testing.T) {
	private := testKey(t)
	without := func(assets []Asset, name string) []Asset {
		var kept []Asset
		for _, asset := range assets {
			if asset.Name != name {
				kept = append(kept, asset)
			}
		}
		return kept
	}
	for name, test := range map[string]struct {
		change func(*site, []Asset) []Asset
		want   string
	}{
		"no signature": {func(_ *site, assets []Asset) []Asset { return without(assets, SignatureName) }, "update_unsigned"},
		"no sums":      {func(_ *site, assets []Asset) []Asset { return without(assets, SumsName) }, "update_unsigned"},
		"cleartext signature": {func(_ *site, assets []Asset) []Asset {
			return append(without(assets, SignatureName), Asset{Name: SignatureName, URL: "http://releases.test/" + SignatureName})
		}, "update_unsigned"},
		"no package": {func(_ *site, assets []Asset) []Asset { return without(assets, "elarni_0.7.0-20_amd64.deb") }, "update_package_missing"},
		"changed package": {func(server *site, assets []Asset) []Asset {
			server.files["https://releases.test/elarni_0.7.0-20_amd64.deb"] = []byte("another")
			return assets
		}, "update_checksum_mismatch"},
		"changed sums": {func(server *site, assets []Asset) []Asset {
			server.files["https://releases.test/"+SumsName] = []byte("0000000000000000000000000000000000000000000000000000000000000000  elarni_0.7.0-20_amd64.deb\n")
			return assets
		}, "update_signature_invalid"},
		"unreachable package": {func(server *site, assets []Asset) []Asset {
			delete(server.files, "https://releases.test/elarni_0.7.0-20_amd64.deb")
			return assets
		}, "subscription_unavailable"},
		"relative directory": {func(_ *site, assets []Asset) []Asset { return assets }, "update_invalid"},
	} {
		server, assets := newSite(private, "0.7.0", []byte("package"))
		directory := filepath.Join(t.TempDir(), "update")
		if name == "relative directory" {
			directory = "update"
		}
		_, err := Download(context.Background(), Request{Assets: test.change(server, assets), Kind: Deb, Directory: directory}, "0.6.1", server.fetch)
		if errorText(err) != test.want {
			t.Errorf("%s: got %q, want %q", name, errorText(err), test.want)
		}
		if got := entries(t, directory); len(got) != 0 {
			t.Errorf("%s: left %v", name, got)
		}
	}
}

func TestDownloadKeepsNothingOfAnOlderReleaseItCannotReplace(t *testing.T) {
	private := testKey(t)
	directory := filepath.Join(t.TempDir(), "update")
	server, assets := newSite(private, "0.7.0", []byte("package"))
	if _, err := Download(context.Background(), Request{Assets: assets, Kind: Deb, Directory: directory}, "0.6.1", server.fetch); err != nil {
		t.Fatal(err)
	}
	// The running build caught up: the feed's release is no longer newer.
	if _, err := Download(context.Background(), Request{Assets: assets, Kind: Deb, Directory: directory}, "0.7.0", server.fetch); errorText(err) != "update_not_newer" {
		t.Fatal(err)
	}
	if got := entries(t, directory); len(got) != 0 {
		t.Fatalf("left %v", got)
	}
}

func TestDownloadPreservesStagedReleaseOnTransientFetchError(t *testing.T) {
	private := testKey(t)
	directory := filepath.Join(t.TempDir(), "update")
	server, assets := newSite(private, "0.7.0", []byte("package 0.7.0"))
	want, err := Download(context.Background(), Request{Assets: assets, Kind: Deb, Directory: directory}, "0.6.1", server.fetch)
	if err != nil {
		t.Fatal(err)
	}

	// Transient SHA256SUMS fetch failure preserves the verified 0.7.0 stage.
	transient := errors.New("subscription_unavailable")
	if _, err := Download(context.Background(), Request{Assets: assets, Kind: Deb, Directory: directory}, "0.6.1",
		func(_ context.Context, _ string, _ int64, _ string) ([]byte, error) { return nil, transient }); !errors.Is(err, transient) {
		t.Fatalf("sums error: got %v", err)
	}
	if staged, err := Staged(directory, Deb, "0.6.1"); err != nil || staged != want {
		t.Fatalf("staged lost after sums fetch error: %+v, %v", staged, err)
	}

	// Transient SHA256SUMS.sig fetch failure preserves the verified 0.7.0 stage.
	if _, err := Download(context.Background(), Request{Assets: assets, Kind: Deb, Directory: directory}, "0.6.1",
		func(ctx context.Context, address string, limit int64, destination string) ([]byte, error) {
			if address == "https://releases.test/"+SignatureName {
				return nil, transient
			}
			return server.fetch(ctx, address, limit, destination)
		}); !errors.Is(err, transient) {
		t.Fatalf("sig error: got %v", err)
	}
	if staged, err := Staged(directory, Deb, "0.6.1"); err != nil || staged != want {
		t.Fatalf("staged lost after signature fetch error: %+v, %v", staged, err)
	}

	// Transient package fetch failure for a newer release preserves the already-verified 0.7.0 stage.
	newerServer, newerAssets := newSite(private, "0.7.1", []byte("package 0.7.1"))
	delete(newerServer.files, "https://releases.test/elarni_0.7.1-20_amd64.deb")
	if _, err := Download(context.Background(), Request{Assets: newerAssets, Kind: Deb, Directory: directory}, "0.6.1", newerServer.fetch); errorText(err) != "subscription_unavailable" {
		t.Fatalf("newer package fetch error: got %v", err)
	}
	if staged, err := Staged(directory, Deb, "0.6.1"); err != nil || staged != want {
		t.Fatalf("staged lost after newer package fetch error: %+v, %v", staged, err)
	}
	if got := entries(t, directory); len(got) != 3 {
		t.Fatalf("unexpected leftovers after failed replacement: %v", got)
	}
}

func TestDownloadEnforcesMaxAssets(t *testing.T) {
	private := testKey(t)
	server, base := newSite(private, "0.7.0", []byte("package"))
	pad := func(total int) []Asset {
		list := append([]Asset{}, base...)
		for len(list) < total {
			list = append(list, Asset{Name: "extra", URL: "https://releases.test/extra"})
		}
		return list
	}
	directory := filepath.Join(t.TempDir(), "update")
	if _, err := Download(context.Background(), Request{Assets: pad(MaxAssets + 1), Kind: Deb, Directory: directory}, "0.6.1", server.fetch); errorText(err) != "update_invalid" {
		t.Fatalf("MaxAssets+1: got %v, want update_invalid", err)
	}
	if _, err := Download(context.Background(), Request{Assets: pad(MaxAssets), Kind: Deb, Directory: directory}, "0.6.1", server.fetch); err != nil {
		t.Fatalf("MaxAssets: got %v", err)
	}
}

func TestDownloadStorageFailureIsRetryable(t *testing.T) {
	private := testKey(t)
	server, assets := newSite(private, "0.7.0", []byte("package"))

	// 1. Failing to create the staging directory returns retryable assets_unavailable, not update_invalid.
	parent := t.TempDir()
	blocker := filepath.Join(parent, "blocked")
	if err := os.WriteFile(blocker, []byte("not a dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	blockedDir := filepath.Join(blocker, "update")
	_, err := Download(context.Background(), Request{Assets: assets, Kind: Deb, Directory: blockedDir}, "0.6.1", server.fetch)
	if errorText(err) != "assets_unavailable" || Permanent(err) {
		t.Fatalf("mkdir failure: err=%v permanent=%v, want retryable assets_unavailable", err, Permanent(err))
	}
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	got, err := Download(context.Background(), Request{Assets: assets, Kind: Deb, Directory: blockedDir}, "0.6.1", server.fetch)
	if err != nil || got.Version != "0.7.0" {
		t.Fatalf("retry after removing mkdir blocker: got=%+v err=%v", got, err)
	}

	// 2. Failing to write staged metadata (SHA256SUMS) after the signed package passes its checksum
	// returns retryable assets_unavailable and allows the same release to succeed on retry.
	directory := filepath.Join(t.TempDir(), "update")
	request := Request{Assets: assets, Kind: Deb, Directory: directory}
	savedWrite := writeUpdateFile
	t.Cleanup(func() { writeUpdateFile = savedWrite })
	failOnce := true
	writeUpdateFile = func(name string, data []byte, perm os.FileMode) error {
		if failOnce && filepath.Base(name) == SumsName {
			failOnce = false
			return errors.New("simulated disk full")
		}
		return savedWrite(name, data, perm)
	}
	_, err = Download(context.Background(), request, "0.6.1", server.fetch)
	if errorText(err) != "assets_unavailable" || Permanent(err) {
		t.Fatalf("metadata write failure: err=%v permanent=%v, want retryable assets_unavailable", err, Permanent(err))
	}
	if left := entries(t, directory); len(left) != 0 {
		t.Fatalf("failed staging left %v", left)
	}
	got, err = Download(context.Background(), request, "0.6.1", server.fetch)
	if err != nil || got.Version != "0.7.0" {
		t.Fatalf("retry after metadata write failure: got=%+v err=%v", got, err)
	}
	if staged, err := Staged(directory, Deb, "0.6.1"); err != nil || staged != got {
		t.Fatalf("staged after retry: %+v, %v", staged, err)
	}

	// 3. Failing to open or read the downloaded package during digest verification (e.g. cache eviction
	// or local read I/O error) returns retryable assets_unavailable rather than update_checksum_mismatch.
	for name, sabotage := range map[string]func(string) error{
		"missing package file": func(path string) error { return os.Remove(path) },
		"unreadable directory": func(path string) error {
			if err := os.Remove(path); err != nil {
				return err
			}
			return os.Mkdir(path, 0o700)
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "update")
			req := Request{Assets: assets, Kind: Deb, Directory: dir}
			once := true
			sabotagedFetch := func(ctx context.Context, address string, limit int64, destination string) ([]byte, error) {
				body, err := server.fetch(ctx, address, limit, destination)
				if err == nil && destination != "" && once {
					once = false
					if err := sabotage(destination); err != nil {
						return nil, err
					}
				}
				return body, err
			}
			_, err := Download(context.Background(), req, "0.6.1", sabotagedFetch)
			if errorText(err) != "assets_unavailable" || Permanent(err) {
				t.Fatalf("%s: err=%v permanent=%v, want retryable assets_unavailable", name, err, Permanent(err))
			}
			if left := entries(t, dir); len(left) != 0 {
				t.Fatalf("%s: failed staging left %v", name, left)
			}
			got, err := Download(context.Background(), req, "0.6.1", server.fetch)
			if err != nil || got.Version != "0.7.0" {
				t.Fatalf("%s retry: got=%+v err=%v", name, got, err)
			}
			if staged, err := Staged(dir, Deb, "0.6.1"); err != nil || staged != got {
				t.Fatalf("%s staged after retry: %+v, %v", name, staged, err)
			}
		})
	}
}

func TestDiscardReturnsDirectoryReadAndRemovalErrors(t *testing.T) {
	// Absent directory succeeds cleanly.
	if err := Discard(filepath.Join(t.TempDir(), "absent")); err != nil {
		t.Fatalf("absent directory: %v", err)
	}

	// Non-directory path returns the directory-read error.
	notADir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notADir, []byte("blocker"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Discard(notADir); err == nil {
		t.Fatalf("expected error reading non-directory %q", notADir)
	}

	// Removal failure returns an error while still clearing other entries.
	dir := t.TempDir()
	for _, name := range []string{SumsName, SignatureName, "package.deb"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("data"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	savedRemove := removeUpdatePath
	t.Cleanup(func() { removeUpdatePath = savedRemove })
	removeErr := errors.New("simulated remove failure")
	removeUpdatePath = func(path string) error {
		if filepath.Base(path) == "package.deb" {
			return removeErr
		}
		return savedRemove(path)
	}
	if err := Discard(dir); !errors.Is(err, removeErr) {
		t.Fatalf("Discard removal failure: got %v, want %v", err, removeErr)
	}
	if left := entries(t, dir); len(left) != 1 || left[0] != "package.deb" {
		t.Fatalf("expected only undeletable file left, got %v", left)
	}
}
