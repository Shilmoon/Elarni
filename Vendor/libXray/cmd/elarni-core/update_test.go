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
	for _, target := range []string{
		"https://127.0.0.1:9/feed.json",
		"https://10.0.0.1/feed.json",
		"https://192.168.1.1/feed.json",
		"https://169.254.169.254/latest/meta-data",
		"https://[::1]:9/feed.json",
	} {
		payload := json.RawMessage(`{"url":"` + target + `"}`)
		if _, err, handled := updateRequest("checkUpdate", payload); !handled || err == nil || err.Error() != "approval_required" {
			t.Fatalf("%s: err=%v handled=%v, want approval_required", target, err, handled)
		}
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

func TestDownloadUpdateTurnsPermanentRefusalsIntoSuccessReply(t *testing.T) {
	savedMode, savedDir, savedDownload := updateMode, updateCacheDir, downloadUpdate
	t.Cleanup(func() {
		updateMode, updateCacheDir, downloadUpdate = savedMode, savedDir, savedDownload
	})
	dir := t.TempDir()
	updateMode = func() (update.Kind, bool) { return update.MSI, true }
	updateCacheDir = func() (string, error) { return dir, nil }

	for _, code := range []string{
		"update_unsigned",
		"update_signature_invalid",
		"update_invalid",
		"update_package_missing",
		"update_not_newer",
		"update_checksum_mismatch",
		"approval_required",
	} {
		downloadUpdate = func(context.Context, update.Request, string) (any, error) {
			return nil, errors.New(code)
		}
		reply := dispatch(`{"apiVersion":1,"method":"downloadUpdate","payload":{"assets":[]}}`)
		var parsed struct {
			Success bool              `json:"success"`
			Error   string            `json:"error"`
			Data    map[string]string `json:"data"`
		}
		if err := json.Unmarshal([]byte(reply.text), &parsed); err != nil {
			t.Fatalf("%s: decode %s: %v", code, reply.text, err)
		}
		if !parsed.Success || parsed.Error != "" || parsed.Data["refused"] != code {
			t.Errorf("%s: got %s, want success with refused=%q", code, reply.text, code)
		}
	}

	for _, code := range []string{"fetch_failed", "dns_failed", "provider_unreachable", "rate_limited"} {
		downloadUpdate = func(context.Context, update.Request, string) (any, error) {
			return nil, errors.New(code)
		}
		reply := dispatch(`{"apiVersion":1,"method":"downloadUpdate","payload":{"assets":[]}}`)
		var parsed struct {
			Success bool   `json:"success"`
			Error   string `json:"error"`
		}
		if err := json.Unmarshal([]byte(reply.text), &parsed); err != nil {
			t.Fatalf("%s: decode %s: %v", code, reply.text, err)
		}
		if parsed.Success || parsed.Error != code {
			t.Errorf("%s: got %s, want error %q", code, reply.text, code)
		}
	}

	downloadUpdate = func(context.Context, update.Request, string) (any, error) {
		return map[string]any{"version": "0.8.0", "name": "Elarni-0.8.0-1-windows-x64.msi"}, nil
	}
	reply := dispatch(`{"apiVersion":1,"method":"downloadUpdate","payload":{"assets":[]}}`)
	var parsed struct {
		Success bool           `json:"success"`
		Data    map[string]any `json:"data"`
	}
	if err := json.Unmarshal([]byte(reply.text), &parsed); err != nil {
		t.Fatalf("success decode %s: %v", reply.text, err)
	}
	if !parsed.Success || parsed.Data["version"] != "0.8.0" || parsed.Data["silent"] != true {
		t.Fatalf("unexpected success reply: %s", reply.text)
	}
}

func TestUpdateStatusFiltersAndDiscardsStaleFailedMarkers(t *testing.T) {
	savedMode, savedDir, savedVersion := updateMode, updateCacheDir, appVersion
	t.Cleanup(func() {
		updateMode, updateCacheDir, appVersion = savedMode, savedDir, savedVersion
	})
	updateMode = func() (update.Kind, bool) { return update.MSI, true }
	appVersion = func() string { return "0.7.0" }

	newerDir := t.TempDir()
	updateCacheDir = func() (string, error) { return newerDir, nil }
	markFailedUpdate(newerDir, "v0.7.1+2")
	status, err, handled := updateRequest("updateStatus", nil)
	if !handled || err != nil {
		t.Fatalf("newer marker: err=%v handled=%v", err, handled)
	}
	if got := status.(map[string]any)["failed"]; got != "0.7.1" {
		t.Fatalf("newer marker: got %v, want 0.7.1", got)
	}
	if _, err := os.Stat(filepath.Join(newerDir, failedUpdate)); err != nil {
		t.Fatalf("newer marker was removed: %v", err)
	}

	for name, content := range map[string]string{
		"equal":     "0.7.0\n",
		"older":     "0.6.9\n",
		"malformed": "next\n",
		"two_part":  "0.8\n",
		"oversized": strings.Repeat("9", 33),
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			updateCacheDir = func() (string, error) { return dir, nil }
			failedPath := filepath.Join(dir, failedUpdate)
			if err := os.WriteFile(failedPath, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			status, err, handled := updateRequest("updateStatus", nil)
			if !handled || err != nil {
				t.Fatalf("err=%v handled=%v", err, handled)
			}
			if _, present := status.(map[string]any)["failed"]; present {
				t.Fatalf("stale marker reported: %v", status)
			}
			if _, err := os.Stat(failedPath); !os.IsNotExist(err) {
				t.Fatalf("stale marker not discarded: %v", err)
			}
		})
	}
}

func TestDiscardUpdateRemovesStagedPackageAndFailedMarker(t *testing.T) {
	savedMode, savedDir := updateMode, updateCacheDir
	t.Cleanup(func() { updateMode, updateCacheDir = savedMode, savedDir })

	// Portable builds (kind == "") refuse discardUpdate.
	if _, err, handled := updateRequest("discardUpdate", nil); !handled || err == nil || err.Error() != "update_unsupported" {
		t.Fatalf("portable discardUpdate: err=%v handled=%v", err, handled)
	}

	updateMode = func() (update.Kind, bool) { return update.MSI, true }
	dir := t.TempDir()
	updateCacheDir = func() (string, error) { return dir, nil }
	for _, name := range []string{update.SumsName, update.SignatureName, "Elarni-0.8.0-1-windows-x64.msi", failedUpdate} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("data"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	reply := dispatch(`{"apiVersion":1,"method":"discardUpdate","payload":{}}`)
	var parsed struct {
		Success bool   `json:"success"`
		Error   string `json:"error"`
	}
	if err := json.Unmarshal([]byte(reply.text), &parsed); err != nil || !parsed.Success {
		t.Fatalf("discardUpdate reply: %s (%v)", reply.text, err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("directory not emptied: entries=%v err=%v", entries, err)
	}

	// Empty and nonexistent directories succeed cleanly.
	if _, err, handled := updateRequest("discardUpdate", nil); !handled || err != nil {
		t.Fatalf("empty dir discardUpdate: err=%v handled=%v", err, handled)
	}
	updateCacheDir = func() (string, error) { return filepath.Join(dir, "absent"), nil }
	if _, err, handled := updateRequest("discardUpdate", nil); !handled || err != nil {
		t.Fatalf("absent dir discardUpdate: err=%v handled=%v", err, handled)
	}

	// Invalid directory path is refused.
	updateCacheDir = func() (string, error) { return "relative/update", nil }
	if _, err, handled := updateRequest("discardUpdate", nil); !handled || err == nil || err.Error() != "update_unsupported" {
		t.Fatalf("invalid dir discardUpdate: err=%v handled=%v", err, handled)
	}
}

func TestDiscardUpdateReportsDeletionFailure(t *testing.T) {
	savedMode, savedDir := updateMode, updateCacheDir
	t.Cleanup(func() { updateMode, updateCacheDir = savedMode, savedDir })
	updateMode = func() (update.Kind, bool) { return update.MSI, true }

	// A cache path that cannot be read as a directory returns a fixed error code.
	notADir := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(notADir, []byte("blocker"), 0o600); err != nil {
		t.Fatal(err)
	}
	updateCacheDir = func() (string, error) { return notADir, nil }
	reply := dispatch(`{"apiVersion":1,"method":"discardUpdate","payload":{}}`)
	var parsed struct {
		Success bool   `json:"success"`
		Error   string `json:"error"`
	}
	if err := json.Unmarshal([]byte(reply.text), &parsed); err != nil || parsed.Success || parsed.Error != "update_failed" {
		t.Fatalf("non-directory discardUpdate: %s (%v)", reply.text, err)
	}

	// An undeletable staged package fails discardUpdate instead of reporting success.
	locked := t.TempDir()
	stagedFile := filepath.Join(locked, "Elarni-0.8.0-1-windows-x64.msi")
	if err := os.WriteFile(stagedFile, []byte("pkg"), 0o600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		handle, err := os.Open(stagedFile)
		if err != nil {
			t.Fatal(err)
		}
		defer handle.Close()
	} else {
		if os.Geteuid() == 0 {
			return
		}
		if err := os.Chmod(locked, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
	}
	updateCacheDir = func() (string, error) { return locked, nil }
	reply = dispatch(`{"apiVersion":1,"method":"discardUpdate","payload":{}}`)
	parsed = struct {
		Success bool   `json:"success"`
		Error   string `json:"error"`
	}{}
	if err := json.Unmarshal([]byte(reply.text), &parsed); err != nil || parsed.Success || parsed.Error != "update_failed" {
		t.Fatalf("locked dir discardUpdate: %s (%v)", reply.text, err)
	}
	if _, err := os.Stat(stagedFile); err != nil {
		t.Fatalf("expected locked file to remain: %v", err)
	}
}
