package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/xtls/libxray/update"
)

func TestUpdateArgumentAdmitsOnlyAPlainAbsoluteDirectory(t *testing.T) {
	absolute := filepath.Join(t.TempDir(), "update")
	for directory, want := range map[string]bool{
		absolute:                             true,
		"update":                             false,
		"":                                   false,
		absolute + `" /qn TRANSFORMS="x`:     false,
		absolute + "\n":                      false,
		absolute + strings.Repeat("a", 1024): false,
	} {
		if got := updateArgument(directory); got != want {
			t.Errorf("%q: %v", directory, got)
		}
	}
}

func TestInstallStagedUpdateInstallsTheVerifiedCopyAndRemovesIt(t *testing.T) {
	root, source := t.TempDir(), t.TempDir()
	var installed, staged string
	stage := func(from, target string) (string, error) {
		if from != source {
			t.Errorf("staged from %q", from)
		}
		if err := os.Mkdir(target, 0o700); err != nil {
			return "", err
		}
		staged = filepath.Join(target, "package")
		return staged, os.WriteFile(staged, []byte("verified"), 0o600)
	}
	err := installStagedUpdateWith(root, source, stage, func(path string) error {
		installed = path
		if filepath.Dir(filepath.Dir(path)) != root {
			t.Errorf("installed %q, outside the protected root", path)
		}
		if data, err := os.ReadFile(path); err != nil || string(data) != "verified" {
			t.Errorf("installed %q, %v", data, err)
		}
		if runtime.GOOS != "windows" {
			// apt-get's sandbox user reads the package.
			if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o644 {
				t.Errorf("package mode %v, %v", info.Mode(), err)
			}
		}
		return nil
	})
	if err != nil || installed == "" || installed != staged {
		t.Fatalf("installed %q, staged %q: %v", installed, staged, err)
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
		t.Fatalf("left %v, %v", entries, err)
	}
}

func TestInstallStagedUpdateRunsNothingItCouldNotVerify(t *testing.T) {
	root := t.TempDir()
	refused := errors.New("update_signature_invalid")
	ran := false
	install := func(string) error { ran = true; return nil }
	err := installStagedUpdateWith(root, t.TempDir(), func(string, string) (string, error) { return "", refused }, install)
	if !errors.Is(err, refused) || ran {
		t.Fatalf("%v, installer ran: %v", err, ran)
	}
	if err := installStagedUpdateWith(root, "relative", func(string, string) (string, error) { return "", nil }, install); err == nil || ran {
		t.Fatalf("%v, installer ran: %v", err, ran)
	}
	// A failed installer still leaves no copy.
	failed := errors.New("installer failed")
	err = installStagedUpdateWith(root, t.TempDir(), func(_, target string) (string, error) {
		if err := os.Mkdir(target, 0o700); err != nil {
			return "", err
		}
		return filepath.Join(target, "package"), os.WriteFile(filepath.Join(target, "package"), nil, 0o600)
	}, func(string) error { return failed })
	if !errors.Is(err, failed) {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
		t.Fatalf("left %v, %v", entries, err)
	}
}

func TestMarkFailedUpdateKeepsOnlyTheVersion(t *testing.T) {
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, "package"), []byte("release"), 0o600); err != nil {
		t.Fatal(err)
	}
	markFailedUpdate(directory, "0.7.0")
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 1 || entries[0].Name() != failedUpdate {
		t.Fatalf("%v, %v", entries, err)
	}
	if data, _ := os.ReadFile(filepath.Join(directory, failedUpdate)); strings.TrimSpace(string(data)) != "0.7.0" {
		t.Fatalf("%q", data)
	}
}

func TestResolveUpdateDirectoryResolvesSymlinkedCacheAncestors(t *testing.T) {
	base := t.TempDir()
	realCache := filepath.Join(base, "real-cache")
	if err := os.MkdirAll(realCache, 0o700); err != nil {
		t.Fatal(err)
	}
	userCache := filepath.Join(base, "user-cache")
	if err := os.Symlink(realCache, userCache); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	evalReal, err := filepath.EvalSymlinks(realCache)
	if err != nil {
		t.Fatal(err)
	}

	// Before Elarni/update exists, the symlinked cache ancestor is still resolved.
	symlinked := filepath.Join(userCache, "Elarni", "update")
	want := filepath.Join(evalReal, "Elarni", "update")
	if got := resolveUpdateDirectory(symlinked); got != want {
		t.Fatalf("resolveUpdateDirectory(nonexistent leaf) = %q, want %q", got, want)
	}
	if !updateArgument(want) {
		t.Fatalf("resolved path %q was rejected by updateArgument", want)
	}

	// After creating the download directory through the symlink, the unresolved
	// symlink is refused by Stage's strict walk (update_invalid), whereas the
	// unprivileged resolved path reaches signature verification cleanly.
	if err := os.MkdirAll(symlinked, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(symlinked, update.SumsName), []byte("deadbeef"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(symlinked, update.SignatureName), []byte("bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := resolveUpdateDirectory(symlinked); got != want {
		t.Fatalf("resolveUpdateDirectory(existing leaf) = %q, want %q", got, want)
	}
	if !update.ValidLocalDirectory(want) {
		t.Fatalf("resolved path %q failed ValidLocalDirectory", want)
	}
	if _, _, err := update.Stage(want, filepath.Join(t.TempDir(), "staged"), update.Deb, "0.6.1"); err == nil || err.Error() != "update_signature_invalid" {
		t.Fatalf("Stage on resolved symlinked cache returned %v, want update_signature_invalid", err)
	}
}

func TestCheckUpdateAnswersWithoutSelfReplacingInstall(t *testing.T) {
	// The test binary is not an installed package, so updateStatus reports kind == "".
	status, err, handled := updateRequest("updateStatus", nil)
	if !handled || err != nil || status.(map[string]any)["kind"] != "" {
		t.Fatalf("expected kind == \"\" in test binary, got %v %v %v", status, err, handled)
	}

	// checkUpdate still runs before the kind == "" gate rather than returning update_unsupported.
	if _, err, handled := updateRequest("checkUpdate", json.RawMessage(`not-json`)); !handled || err == nil || err.Error() != "update_invalid" {
		t.Fatalf("bad json: err=%v handled=%v", err, handled)
	}
	if _, err, handled := updateRequest("checkUpdate", json.RawMessage(`{"url":"http://mirror.example/feed.json"}`)); !handled || err == nil || err.Error() != "update_invalid" {
		t.Fatalf("http feed: err=%v handled=%v", err, handled)
	}
	if _, err, handled := updateRequest("checkUpdate", json.RawMessage(`{"url":"https://127.0.0.1:9/feed.json"}`)); !handled || err == nil || err.Error() != "approval_required" {
		t.Fatalf("loopback feed: err=%v handled=%v", err, handled)
	}

	// Full dispatch forwards url, held and proxy and serializes the release reply.
	saved := checkUpdate
	t.Cleanup(func() { checkUpdate = saved })
	var gotURL, gotHeld, gotProxy string
	checkUpdate = func(_ context.Context, address, held, proxy string) (any, error) {
		gotURL, gotHeld, gotProxy = address, held, proxy
		return update.Release{
			Version:       "0.8.0",
			URL:           "https://mirror.example/0.8.0",
			Newer:         true,
			NewerThanHeld: true,
			Assets:        []update.Asset{{Name: "SHA256SUMS", URL: "https://mirror.example/SHA256SUMS"}},
		}, nil
	}
	reply := dispatch(`{"apiVersion":1,"method":"checkUpdate","payload":{"url":"https://mirror.example/latest.json","held":"0.7.0","proxy":"socks5://127.0.0.1:1080"}}`)
	var parsed struct {
		Success bool           `json:"success"`
		Error   string         `json:"error"`
		Data    update.Release `json:"data"`
	}
	if err := json.Unmarshal([]byte(reply.text), &parsed); err != nil {
		t.Fatalf("decode %s: %v", reply.text, err)
	}
	if !parsed.Success || parsed.Data.Version != "0.8.0" || !parsed.Data.Newer || !parsed.Data.NewerThanHeld || len(parsed.Data.Assets) != 1 {
		t.Fatalf("unexpected reply: %s", reply.text)
	}
	if gotURL != "https://mirror.example/latest.json" || gotHeld != "0.7.0" || gotProxy != "socks5://127.0.0.1:1080" {
		t.Fatalf("forwarded (%q, %q, %q)", gotURL, gotHeld, gotProxy)
	}
}
