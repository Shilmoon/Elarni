//go:build windows

package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// startHelperCopy runs a copy of this test binary at path, which waits in the test that started it
// (ELARNI_HELPER_TEST) until killed or the test ends, and returns a handle to wait on.
func startHelperCopy(t *testing.T, self, path string) windows.Handle {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := copyHelperFile(self, path); err != nil {
		t.Fatal(err)
	}
	command := exec.Command(path, "-test.run=^"+t.Name()+"$")
	command.Env = append(os.Environ(), "ELARNI_HELPER_TEST=running")
	input, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	process, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(command.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		input.Close()
		_ = command.Wait()
		windows.CloseHandle(process)
	})
	return process
}

func processRunning(process windows.Handle) bool {
	state, err := windows.WaitForSingleObject(process, 0)
	return err == nil && state == uint32(windows.WAIT_TIMEOUT)
}

// Uninstall must end the helper copies still running from the protected root
// before it clears their DNS guard and deletes the root, and must spare every
// program outside it, even one whose path shares the root's name.
func TestHelperUninstallStopsRunningCopiesThenRemovesTheRoot(t *testing.T) {
	if os.Getenv("ELARNI_HELPER_TEST") == "running" {
		_, _ = io.Copy(io.Discard, os.Stdin) // Runs until killed or its owner closes stdin.
		os.Exit(0)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	digest, err := fileDigest(self)
	if err != nil {
		t.Fatal(err)
	}
	// CI temp paths may use 8.3 names; the helper compares long ones.
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(base, "Elarni VPN Helper")
	helper := startHelperCopy(t, self, filepath.Join(helperDirectory(root, digest), "elarni-core.exe"))
	other := startHelperCopy(t, self, filepath.Join(root+" Tools", "elarni-core.exe"))
	if err := os.WriteFile(filepath.Join(root, ".dns-guard"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	guardCleared, helperStopped := false, false
	err = uninstallHelper(root, func() error {
		guardCleared, helperStopped = true, !processRunning(helper)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !guardCleared || !helperStopped {
		t.Fatalf("guard cleared %v, after the running helper stopped %v", guardCleared, helperStopped)
	}
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatal("the helper root was kept:", err)
	}
	if !processRunning(other) {
		t.Fatal("a program outside the helper root was stopped")
	}
}

// Uninstall must end the app and the cores it started, which run from the install
// folder: a running app keeps its tunnel and locks the files the uninstall removes.
// Other programs in that folder, and anything below it, are not the app's.
func TestUninstallStopsTheAppInTheInstallFolder(t *testing.T) {
	if os.Getenv("ELARNI_HELPER_TEST") == "running" {
		_, _ = io.Copy(io.Discard, os.Stdin) // Runs until killed or its owner closes stdin.
		os.Exit(0)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// CI temp paths may use 8.3 names; the helper compares long ones.
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	install := filepath.Join(base, "Elarni Install Folder")
	start := func(directory, name string) windows.Handle {
		t.Helper()
		return startHelperCopy(t, self, filepath.Join(directory, name))
	}
	app, core := start(install, "elarni.exe"), start(install, "Elarni-Core.exe")
	// Windows reports a program under the path that started it, here the folder's short one.
	cli := start(shortPath(t, install), "elarni-cli.exe")
	other, nested := start(install, "other.exe"), start(filepath.Join(install, "tools"), "elarni.exe")
	stopApp(install)
	if processRunning(app) || processRunning(core) || processRunning(cli) {
		t.Fatalf("still running: app %v, core %v, command line tool %v", processRunning(app), processRunning(core), processRunning(cli))
	}
	if !processRunning(other) || !processRunning(nested) {
		t.Fatalf("stopped a program that is not the app: other %v, nested %v", !processRunning(other), !processRunning(nested))
	}
}

// The helper starts the ShadowQUIC client with its own rights, so its copy must be the
// program this core was built with, and a copy without it is not complete.
func TestWindowsHelperHoldsThePinnedShadowQUICClient(t *testing.T) {
	bundle, root := t.TempDir(), t.TempDir()
	executable := filepath.Join(bundle, "elarni-core.exe")
	client := filepath.Join(bundle, shadowquicProgram)
	for path, content := range map[string]string{executable: "core", client: "client", filepath.Join(bundle, "wintun.dll"): "wintun"} {
		if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	digest, _ := fileDigest(executable)
	pinned, _ := fileDigest(client)
	wintun, _ := fileDigest(filepath.Join(bundle, "wintun.dll"))
	if files := windowsHelperFiles(executable, digest); len(files) != 2 {
		t.Fatalf("a core without a pinned client installs %v", files)
	}
	t.Cleanup(func() { shadowquicSHA256 = "" })
	shadowquicSHA256 = pinned
	files := windowsHelperFiles(executable, digest)
	if len(files) != 3 || files[2] != (helperFile{name: shadowquicProgram, source: client, digest: pinned}) {
		t.Fatalf("installs %v", files)
	}
	files[1].digest = wintun // The real one is the pinned Wintun build's.
	if err := installHelper(root, digest, files); err != nil {
		t.Fatal(err)
	}
	directory := helperDirectory(root, digest)
	if copied, err := fileDigest(filepath.Join(directory, shadowquicProgram)); err != nil || copied != pinned || !windowsHelperInstalled(directory) {
		t.Fatalf("installed client has digest %s (%v)", copied, err)
	}
	if err := os.Remove(filepath.Join(directory, shadowquicProgram)); err != nil {
		t.Fatal(err)
	}
	if windowsHelperInstalled(directory) {
		t.Fatal("a copy without the client counts as installed")
	}
	if err := os.WriteFile(client, []byte("another program"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := installHelper(root, digest, files); err == nil || windowsHelperInstalled(directory) {
		t.Fatalf("a client that differs from the pinned build was installed (%v)", err)
	}
}

func openSwapTestHandle(path string) (*os.File, error) {
	utf16Path, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(
		utf16Path,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(handle), path), nil
}

// A reconnect after the helper ended hashes nothing again; a failed look at the file is not kept.
func TestOwnDigestIsComputedOnce(t *testing.T) {
	var known knownDigest
	calls := 0
	compute := func() (string, error) {
		if calls++; calls == 1 {
			return "", errors.New("sharing violation")
		}
		return "digest", nil
	}
	if digest, err := known.get(compute); err == nil {
		t.Fatalf("a failed computation gave %q", digest)
	}
	for range 2 {
		if digest, err := known.get(compute); digest != "digest" || err != nil {
			t.Fatalf("get = %q, %v", digest, err)
		}
	}
	if calls != 2 {
		t.Fatalf("computed %d times, want 2", calls)
	}
}

func TestOpenRunningWindowsImageMatchesLiveExecutable(t *testing.T) {
	image, path, err := openRunningWindowsImage()
	if err != nil {
		t.Fatal(err)
	}
	defer image.Close()
	fromHandle, err := readerDigest(image)
	if err != nil {
		t.Fatal(err)
	}
	fromPath, err := fileDigest(path)
	if err != nil || fromHandle != fromPath {
		t.Fatalf("open image digest %s vs path digest %s (%v)", fromHandle, fromPath, err)
	}
}

func TestOpenRunningWindowsImageFollowsRenamedExecutable(t *testing.T) {
	if os.Getenv("ELARNI_IMAGE_CHECK_CHILD") == "1" {
		// Signal parent that the process is running, then wait until parent renames the binary.
		fmt.Println("ready")
		_, _ = io.Copy(io.Discard, os.Stdin)
		image, path, err := openRunningWindowsImage()
		if err != nil {
			fmt.Fprintf(os.Stderr, "openRunningWindowsImage failed: %v\n", err)
			os.Exit(2)
		}
		defer image.Close()
		digest, err := readerDigest(image)
		if err != nil {
			fmt.Fprintf(os.Stderr, "readerDigest failed: %v\n", err)
			os.Exit(3)
		}
		fmt.Printf("%s\n%s\n", digest, path)
		os.Exit(0)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	expectedDigest, err := fileDigest(self)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	original := filepath.Join(dir, "elarni-core.exe")
	moved := filepath.Join(dir, "elarni-core-moved.exe")
	if _, err := copyHelperFile(self, original); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(original, "-test.run=^TestOpenRunningWindowsImageFollowsRenamedExecutable$")
	cmd.Env = append(os.Environ(), "ELARNI_IMAGE_CHECK_CHILD=1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(stdoutPipe)
	readyLine, err := reader.ReadString('\n')
	if err != nil || strings.TrimSpace(readyLine) != "ready" {
		_ = stdin.Close()
		_ = cmd.Wait()
		t.Fatalf("child did not become ready: %q (%v, stderr=%s)", readyLine, err, stderr.String())
	}
	// Rename the running child away and place a trojan at the original path before
	// letting the child call openRunningWindowsImage.
	if err := os.Rename(original, moved); err != nil {
		_ = stdin.Close()
		_ = cmd.Wait()
		t.Fatal(err)
	}
	if err := os.WriteFile(original, []byte("tampered replacement binary"), 0o755); err != nil {
		_ = stdin.Close()
		_ = cmd.Wait()
		t.Fatal(err)
	}
	_ = stdin.Close()
	rest, _ := io.ReadAll(reader)
	if err := cmd.Wait(); err != nil {
		t.Fatalf("child failed: %v (stderr=%s)", err, stderr.String())
	}
	lines := strings.Split(strings.TrimSpace(string(rest)), "\n")
	if len(lines) < 2 {
		t.Fatalf("unexpected child output: %q", string(rest))
	}
	gotDigest := strings.TrimSpace(lines[0])
	gotPath := strings.TrimSpace(lines[1])
	if gotDigest != expectedDigest {
		t.Fatalf("opened wrong image after rename: got digest %s, want %s", gotDigest, expectedDigest)
	}
	if !strings.EqualFold(filepath.Base(gotPath), filepath.Base(moved)) {
		t.Fatalf("opened path %q did not follow rename to %q", gotPath, moved)
	}
}

func TestOpenRunningWindowsImageWorksFromShortPath(t *testing.T) {
	if os.Getenv("ELARNI_SHORT_PATH_CHILD") == "1" {
		image, _, err := openRunningWindowsImage()
		if err != nil {
			fmt.Fprintf(os.Stderr, "openRunningWindowsImage failed: %v\n", err)
			os.Exit(2)
		}
		defer image.Close()
		digest, err := readerDigest(image)
		if err != nil {
			fmt.Fprintf(os.Stderr, "readerDigest failed: %v\n", err)
			os.Exit(3)
		}
		fmt.Println(digest)
		os.Exit(0)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	expectedDigest, err := fileDigest(self)
	if err != nil {
		t.Fatal(err)
	}
	longDir := filepath.Join(t.TempDir(), "Long Directory Name For Short Path Check")
	if err := os.MkdirAll(longDir, 0o755); err != nil {
		t.Fatal(err)
	}
	exePath := filepath.Join(longDir, "elarni-core.exe")
	if _, err := copyHelperFile(self, exePath); err != nil {
		t.Fatal(err)
	}
	launchPath := shortPath(t, exePath)
	cmd := exec.Command(launchPath, "-test.run=^TestOpenRunningWindowsImageWorksFromShortPath$")
	cmd.Env = append(os.Environ(), "ELARNI_SHORT_PATH_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("short-path child (%q) failed: %v (%s)", launchPath, err, string(out))
	}
	if got := strings.TrimSpace(string(out)); got != expectedDigest {
		t.Fatalf("short-path digest %q != expected %q", got, expectedDigest)
	}
}

// shortPath returns a path by its short 8.3 names, or as it is on a volume that makes none.
func shortPath(t *testing.T, path string) string {
	t.Helper()
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	buffer := make([]uint16, 32768)
	n, err := windows.GetShortPathName(name, &buffer[0], uint32(len(buffer)))
	if err != nil {
		t.Fatal(err)
	}
	return windows.UTF16ToString(buffer[:n])
}

// The elevated helper serves only a broker of its own build: it hashes both programs, and one it cannot
// read or that differs in a single byte is refused.
func TestHelperServesOnlyItsOwnBuild(t *testing.T) {
	directory := t.TempDir()
	write := func(name string, last byte) string {
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, append(bytes.Repeat([]byte("elarni"), 1<<19), last), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	helper, same, other, missing := write("helper", 1), write("same", 1), write("other", 2), filepath.Join(directory, "missing")
	if !sameProgram(helper, same) {
		t.Error("the same build was refused")
	}
	for _, pair := range [][2]string{{helper, other}, {other, helper}, {helper, missing}, {missing, helper}, {missing, missing}} {
		if sameProgram(pair[0], pair[1]) {
			t.Errorf("%s was taken for %s", pair[1], pair[0])
		}
	}
}
