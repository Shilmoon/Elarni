package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/xtls/libxray/share"
	"github.com/xtls/libxray/update"
)

// The app downloads a release into its user's cache, where that user can change it. An
// install therefore trusts none of it: the installer copies the files to where only it can
// write and verifies the copies (update.Stage) before it runs anything.

// failedUpdate names the version whose install failed, so the app offers its page
// instead of installing it again at every start.
const failedUpdate = "failed"

// errUpdateBusy: another installation held this one back. The download stays for the next try.
var errUpdateBusy = errors.New("update_busy")

// updateBusyExit is how --install-update tells errUpdateBusy to the process that waits for it.
const updateBusyExit = 75

func updateExit(err error) int {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, errUpdateBusy):
		return updateBusyExit
	}
	return 1
}

func updateDirectory() (string, error) {
	root, err := os.UserCacheDir()
	if err != nil {
		return "", errors.New("update_unavailable")
	}
	return resolveUpdateDirectory(filepath.Join(root, "Elarni", "update")), nil
}

// resolveUpdateDirectory resolves the longest existing prefix of directory as
// the calling user before elevation so user-owned cache symlinks or Windows
// junctions (e.g. ~/.cache -> /data/cache or a redirected LocalAppData folder)
// reach the elevated installer as canonical local paths while keeping the
// privileged walk strict against symlinks and reparse points.
func resolveUpdateDirectory(directory string) string {
	clean := filepath.Clean(directory)
	var suffix []string
	current := clean
	for {
		if resolved, err := filepath.EvalSymlinks(current); err == nil {
			parts := make([]string, 0, len(suffix)+1)
			parts = append(parts, resolved)
			for i := len(suffix) - 1; i >= 0; i-- {
				parts = append(parts, suffix[i])
			}
			return filepath.Clean(filepath.Join(parts...))
		}
		parent := filepath.Dir(current)
		if parent == current {
			return clean
		}
		suffix = append(suffix, filepath.Base(current))
		current = parent
	}
}

// updateArgument admits a directory that is safe to pass on a command line.
func updateArgument(directory string) bool {
	return update.ValidLocalDirectory(directory)
}

// Test seams; production uses the platform and share implementations.
var (
	checkUpdate    = share.CheckUpdate
	downloadUpdate = share.DownloadUpdate
	updateMode     = updateInstall
	updateCacheDir = updateDirectory
	appVersion     = share.AppVersion
)

// newerFailedUpdate parses a failed-install marker and returns its canonical X.Y.Z version only
// when it is newer than current.
func newerFailedUpdate(data []byte, current string) (string, bool) {
	if len(data) > 32 {
		return "", false
	}
	failed, ok := update.ParseVersion(strings.TrimSpace(string(data)))
	if !ok {
		return "", false
	}
	running, ok := update.ParseVersion(current)
	if !ok {
		return "", false
	}
	for i := range failed {
		if failed[i] != running[i] {
			if failed[i] > running[i] {
				return fmt.Sprintf("%d.%d.%d", failed[0], failed[1], failed[2]), true
			}
			return "", false
		}
	}
	return "", false
}

func updateRequest(method string, payload json.RawMessage) (any, error, bool) {
	// Portable and diagnostics installs cannot replace themselves, yet still check the feed
	// so the notice can link to the release page.
	if method == "checkUpdate" {
		var request struct {
			URL   string `json:"url"`
			Held  string `json:"held"`
			Proxy string `json:"proxy"`
		}
		if json.Unmarshal(payload, &request) != nil {
			return nil, errors.New("update_invalid"), true
		}
		data, err := checkUpdate(context.Background(), request.URL, request.Held, request.Proxy)
		return data, err, true
	}
	if method != "updateStatus" && method != "downloadUpdate" && method != "installUpdate" && method != "discardUpdate" {
		return nil, nil, false
	}
	// kind is empty for an install that does not replace itself: a portable folder, a
	// diagnostics build.
	kind, silent := updateMode()
	directory, err := updateCacheDir()
	if err == nil {
		directory = resolveUpdateDirectory(directory)
	}
	if kind == "" || diagnosticsBuild || err != nil || !updateArgument(directory) {
		if method == "updateStatus" {
			return map[string]any{"kind": ""}, nil, true
		}
		return nil, errors.New("update_unsupported"), true
	}
	switch method {
	case "discardUpdate":
		discardErr := update.Discard(directory)
		if err := os.Remove(filepath.Join(directory, failedUpdate)); err != nil && !errors.Is(err, os.ErrNotExist) && discardErr == nil {
			discardErr = err
		}
		if discardErr != nil {
			return nil, errors.New("update_failed"), true
		}
		return map[string]any{}, nil, true
	case "updateStatus":
		status := map[string]any{"kind": kind, "silent": silent}
		failedPath := filepath.Join(directory, failedUpdate)
		if failed, err := os.ReadFile(failedPath); err == nil {
			if version, ok := newerFailedUpdate(failed, appVersion()); ok {
				status["failed"] = version
				return status, nil, true
			}
			_ = os.Remove(failedPath)
		}
		if staged, err := update.Staged(directory, kind, appVersion()); err == nil {
			status["ready"] = staged.Version
		} else {
			// The installed build caught up with the download, or the download is damaged.
			_ = update.Discard(directory)
		}
		return status, nil, true
	case "downloadUpdate":
		var request struct {
			Assets []update.Asset `json:"assets"`
			Proxy  string         `json:"proxy"`
		}
		if json.Unmarshal(payload, &request) != nil {
			return nil, errors.New("update_invalid"), true
		}
		data, err := downloadUpdate(context.Background(), update.Request{Assets: request.Assets, Kind: kind, Directory: directory}, request.Proxy)
		if err != nil {
			if update.Permanent(err) || err.Error() == "approval_required" {
				return map[string]any{"refused": err.Error()}, nil, true
			}
			return nil, err, true
		}
		data.(map[string]any)["silent"] = silent
		return data, nil, true
	}
	var request struct {
		Relaunch bool `json:"relaunch"`
	}
	if json.Unmarshal(payload, &request) != nil {
		return nil, errors.New("update_invalid"), true
	}
	if _, err := update.Staged(directory, kind, appVersion()); err != nil {
		_ = update.Discard(directory)
		return nil, err, true
	}
	data, err := installUpdate(kind, directory, request.Relaunch)
	return data, err, true
}

// stageUpdate is how an installer copies and verifies its caller's download (update.Stage).
func stageUpdate(kind update.Kind) func(source, target string) (string, error) {
	return stageUpdateWith(kind, nil)
}

func stageUpdateWith(kind update.Kind, asCaller func(func() error) error) func(source, target string) (string, error) {
	return func(source, target string) (string, error) {
		path, _, err := update.StageWith(source, target, kind, share.AppVersion(), asCaller)
		return path, err
	}
}

// stagedUpdatePrefix names an installer's copy. The dot keeps the Windows helper install,
// which the new MSI runs while its package is read from here, from pruning it.
const stagedUpdatePrefix = ".elarni-update-"

// installStagedUpdateWith installs the verified copy that stage makes in a new directory under
// root, where only an administrator can create or change entries, and leaves no copy behind.
func installStagedUpdateWith(root, directory string, stage func(source, target string) (string, error), install func(path string) error) error {
	if !updateArgument(directory) {
		return errors.New("update_invalid")
	}
	// A killed install leaves its copy.
	if entries, err := os.ReadDir(root); err == nil {
		for _, entry := range entries {
			if info, err := entry.Info(); err == nil && strings.HasPrefix(entry.Name(), stagedUpdatePrefix) && time.Since(info.ModTime()) > time.Hour {
				_ = os.RemoveAll(filepath.Join(root, entry.Name()))
			}
		}
	}
	var random [8]byte
	if _, err := rand.Read(random[:]); err != nil {
		return err
	}
	target := filepath.Join(root, stagedUpdatePrefix+hex.EncodeToString(random[:]))
	path, err := stage(directory, target)
	if err != nil {
		return err
	}
	defer os.RemoveAll(target)
	// Windows gives the copy the root's access list. Elsewhere apt-get's sandbox user reads it.
	if runtime.GOOS != "windows" && (os.Chmod(target, 0o755) != nil || os.Chmod(path, 0o644) != nil) {
		return errors.New("update_failed")
	}
	return install(path)
}

// markFailedUpdate replaces a download whose install failed with its version alone.
func markFailedUpdate(directory, version string) {
	_ = update.Discard(directory)
	_ = os.WriteFile(filepath.Join(directory, failedUpdate), []byte(version+"\n"), 0o600)
}
