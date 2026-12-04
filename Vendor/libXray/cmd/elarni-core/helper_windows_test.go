//go:build windows

package main

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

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
	// CI temp paths may use 8.3 names; Windows reports a process image by its long one.
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(base, "Elarni VPN Helper")
	start := func(directory string) windows.Handle {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(directory, "elarni-core.exe")
		if _, err := copyHelperFile(self, path); err != nil {
			t.Fatal(err)
		}
		command := exec.Command(path, "-test.run=^TestHelperUninstallStopsRunningCopiesThenRemovesTheRoot$")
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
	running := func(process windows.Handle) bool {
		state, err := windows.WaitForSingleObject(process, 0)
		return err == nil && state == uint32(windows.WAIT_TIMEOUT)
	}
	helper := start(helperDirectory(root, digest))
	other := start(root + " Tools")
	if err := os.WriteFile(filepath.Join(root, ".dns-guard"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	guardCleared, helperStopped := false, false
	err = uninstallHelper(root, func() error {
		guardCleared, helperStopped = true, !running(helper)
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
	if !running(other) {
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
	// CI temp paths may use 8.3 names; Windows reports a process image by its long one.
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	install := filepath.Join(base, "Elarni")
	start := func(directory, name string) windows.Handle {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(directory, name)
		if _, err := copyHelperFile(self, path); err != nil {
			t.Fatal(err)
		}
		command := exec.Command(path, "-test.run=^TestUninstallStopsTheAppInTheInstallFolder$")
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
	running := func(process windows.Handle) bool {
		state, err := windows.WaitForSingleObject(process, 0)
		return err == nil && state == uint32(windows.WAIT_TIMEOUT)
	}
	app, core, cli := start(install, "elarni.exe"), start(install, "Elarni-Core.exe"), start(install, "elarni-cli.exe")
	other, nested := start(install, "other.exe"), start(filepath.Join(install, "tools"), "elarni.exe")
	stopApp(install)
	if running(app) || running(core) || running(cli) {
		t.Fatalf("still running: app %v, core %v, command line tool %v", running(app), running(core), running(cli))
	}
	if !running(other) || !running(nested) {
		t.Fatalf("stopped a program that is not the app: other %v, nested %v", !running(other), !running(nested))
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
