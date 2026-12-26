//go:build windows

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/xtls/libxray/share"
	"github.com/xtls/libxray/update"
	xnet "github.com/xtls/xray-core/common/net"
	"golang.org/x/sys/windows"
)

// An MSI install updates in three processes, none of which runs from the folder the MSI
// replaces:
//
//   - the app's core starts this build's protected helper copy as the user (--apply-update)
//     and tells the app to exit;
//   - that copy waits for the app, has the MSI installed and starts the app again;
//   - the install itself (--install-update) runs the helper copy as SYSTEM through the
//     ElarniVPN service, or elevated behind a consent prompt for an account without it.
const updateInstallTimeout = 15 * time.Minute

// windowsInstallDirectory is where the MSI puts the app (windows/installer/Elarni.wxs).
func windowsInstallDirectory() (string, error) {
	programs, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return "", err
	}
	return filepath.Join(programs, "Elarni"), nil
}

// installedHelper is this build's protected copy, or empty when it is not installed.
func installedHelper() string {
	executable, err := os.Executable()
	if err != nil {
		return ""
	}
	root, err := windowsHelperRoot()
	if err != nil {
		return ""
	}
	digest, err := fileDigest(executable)
	if err != nil {
		return ""
	}
	directory := helperDirectory(root, digest)
	if !windowsHelperInstalled(directory) {
		return ""
	}
	return filepath.Join(directory, "elarni-core.exe")
}

// runsFrom reports a program that lies in the folder directory, whose path is a long one, also when
// the program was started through its short 8.3 path.
func runsFrom(program, directory string) bool {
	return strings.EqualFold(filepath.Dir(xnet.ProgramPath(program)), directory)
}

// updateInstall reports an MSI install, and whether its update needs no consent prompt.
// A portable folder is its user's to replace.
func updateInstall() (update.Kind, bool) {
	executable, err := os.Executable()
	if err != nil {
		return "", false
	}
	directory, err := windowsInstallDirectory()
	if err != nil || !runsFrom(executable, directory) || installedHelper() == "" {
		return "", false
	}
	enabled, _ := vpnServiceStatus().(map[string]any)["enabled"].(bool)
	return update.MSI, enabled
}

// installUpdate hands the update to the helper copy, which outlives this core and the app.
func installUpdate(_ update.Kind, directory string, relaunch bool) (any, error) {
	helper := installedHelper()
	if helper == "" {
		return nil, errors.New("update_unsupported")
	}
	command := exec.Command(helper, "--apply-update", directory, strconv.Itoa(os.Getppid()), strconv.FormatBool(relaunch))
	command.Dir = filepath.Dir(helper)
	command.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW | windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS}
	if err := command.Start(); err != nil {
		return nil, errors.New("update_failed")
	}
	_ = command.Process.Release()
	// The install starts once the app is gone.
	return map[string]any{"exit": true}, nil
}

// applyUpdate runs as the user from the helper copy. Its exit code is for tests: nobody waits for it.
func applyUpdate(directory string, app uint32, relaunch bool) int {
	if process, err := windows.OpenProcess(windows.SYNCHRONIZE, false, app); err == nil {
		// The installer ends an app that is still running after this.
		windows.WaitForSingleObject(process, 60000)
		windows.CloseHandle(process)
	}
	err := applyUpdateWith(directory, func(dir string) (update.Package, error) {
		return update.Staged(dir, update.MSI, share.AppVersion())
	}, elevateUpdate)
	// The app exited for this update, so it comes back whatever became of the install.
	if relaunch {
		// A failed install left the old build, which reports the failure.
		if install, pathErr := windowsInstallDirectory(); pathErr == nil {
			command := exec.Command(filepath.Join(install, "elarni.exe"))
			command.Dir = install
			command.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS}
			if command.Start() == nil {
				_ = command.Process.Release()
			}
		}
	}
	if err != nil {
		return 1
	}
	return 0
}

func applyUpdateWith(directory string, readStaged func(string) (update.Package, error), elevate func(string) error) error {
	staged, err := readStaged(directory)
	if err == nil {
		err = elevate(directory)
	}
	if err == nil {
		update.Discard(directory)
	} else if staged.Version != "" && !errors.Is(err, errElevationDenied) && !errors.Is(err, errUpdateBusy) && err.Error() != "vpn_service_busy" {
		markFailedUpdate(directory, staged.Version)
	}
	return err
}

func elevateUpdateWith(
	directory string,
	caller uint32,
	ask func(serviceRequest) (serviceReply, error),
	runAs func(string, uint32) (windows.Handle, error),
) (windows.Handle, error) {
	reply, err := ask(serviceRequest{Action: "update", Directory: directory})
	if err == nil && reply.Handle != 0 {
		return windows.Handle(reply.Handle), nil
	}
	if err != nil && err.Error() == "vpn_service_busy" {
		return 0, err
	}
	return runAs(directory, caller)
}

// elevateUpdate has the staged update installed and waits for it: through the service for an
// account it serves, otherwise behind a consent prompt. Both paths pass the originating
// broker PID so --install-update always opens source files under the caller's token.
func elevateUpdate(directory string) error {
	directory = resolveUpdateDirectory(directory)
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	process, err := elevateUpdateWith(directory, uint32(os.Getpid()), askVPNService, func(dir string, caller uint32) (windows.Handle, error) {
		return shellRunAs(executable, windows.ComposeCommandLine([]string{"--install-update", dir, strconv.FormatUint(uint64(caller), 10)}))
	})
	if err != nil {
		return err
	}
	defer windows.CloseHandle(process)
	if state, err := windows.WaitForSingleObject(process, uint32(updateInstallTimeout/time.Millisecond)); err != nil || state != windows.WAIT_OBJECT_0 {
		return errors.New("update_failed")
	}
	var code uint32
	if windows.GetExitCodeProcess(process, &code) != nil {
		return errors.New("update_failed")
	}
	switch code {
	case 0:
		return nil
	case updateBusyExit:
		return errUpdateBusy
	}
	return errors.New("update_failed")
}

// startUpdateChild runs this helper's --install-update for the service, as SYSTEM.
// caller is the verified broker PID whose token is impersonated while opening source files.
func startUpdateChild(directory string, caller uint32) (windows.Handle, error) {
	return startHelperChild("--install-update", directory, strconv.FormatUint(uint64(caller), 10))
}

// protectHelperRoot creates the helper root, which only administrators and SYSTEM may change.
func protectHelperRoot() (string, error) {
	root, err := windowsHelperRoot()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		return "", err
	}
	// An explicit protected DACL keeps the folder admin-only whatever it inherited.
	descriptor, err := windows.SecurityDescriptorFromString(windowsHelperACL)
	if err != nil {
		return "", err
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		return "", err
	}
	return root, windows.SetNamedSecurityInfo(root, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

// prepareUpdateRoot creates or validates the admin-only .updates subdirectory
// under helperRoot with a protected DACL granting access only to SYSTEM and
// Administrators (no BUILTIN\Users read access).
func prepareUpdateRoot(helperRoot string) (string, error) {
	descriptor, err := windows.SecurityDescriptorFromString(windowsAdminOnlyACL)
	if err != nil {
		return "", err
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		return "", err
	}
	updateRoot := filepath.Join(helperRoot, windowsUpdateFolder)
	pathPtr, err := windows.UTF16PtrFromString(updateRoot)
	if err != nil {
		return "", err
	}
	attrs := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: descriptor,
	}
	if err := windows.CreateDirectory(pathPtr, &attrs); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return "", err
	}
	handle, err := windows.CreateFile(pathPtr,
		windows.READ_CONTROL|windows.WRITE_DAC|windows.FILE_READ_ATTRIBUTES|windows.FILE_LIST_DIRECTORY|windows.FILE_TRAVERSE|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(handle)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil ||
		info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 ||
		info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return "", errors.New("update_invalid")
	}
	if err := windows.SetSecurityInfo(handle, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		return "", err
	}
	// Prune any legacy staged folders left directly under helperRoot by older versions.
	if entries, err := os.ReadDir(helperRoot); err == nil {
		for _, entry := range entries {
			if info, err := entry.Info(); err == nil && strings.HasPrefix(entry.Name(), stagedUpdatePrefix) && time.Since(info.ModTime()) > time.Hour {
				_ = os.RemoveAll(filepath.Join(helperRoot, entry.Name()))
			}
		}
	}
	return updateRoot, nil
}

func protectUpdateRoot() (string, error) {
	root, err := protectHelperRoot()
	if err != nil {
		return "", err
	}
	return prepareUpdateRoot(root)
}

// callerImpersonator returns a hook that impersonates the verified broker's token
// on a locked OS thread while opening untrusted source update files.
func callerImpersonator(caller uint32) (func(func() error) error, func(), error) {
	executable, err := os.Executable()
	if err != nil {
		return nil, nil, err
	}
	own, err := fileDigest(executable)
	if err != nil {
		return nil, nil, err
	}
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, caller)
	if err != nil {
		return nil, nil, err
	}
	defer windows.CloseHandle(process)
	buffer := make([]uint16, 32768)
	length := uint32(len(buffer))
	if err := windows.QueryFullProcessImageName(process, 0, &buffer[0], &length); err != nil {
		return nil, nil, err
	}
	digest, err := fileDigest(windows.UTF16ToString(buffer[:length]))
	if err != nil || digest != own {
		return nil, nil, errors.New("update_invalid")
	}
	var primary windows.Token
	if err := windows.OpenProcessToken(process, windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &primary); err != nil {
		return nil, nil, err
	}
	defer primary.Close()
	var impersonate windows.Token
	if err := windows.DuplicateTokenEx(primary, windows.TOKEN_IMPERSONATE|windows.TOKEN_QUERY, nil,
		windows.SecurityImpersonation, windows.TokenImpersonation, &impersonate); err != nil {
		return nil, nil, err
	}
	asCaller := func(fn func() error) error {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if err := windows.SetThreadToken(nil, impersonate); err != nil {
			return err
		}
		defer func() {
			if windows.SetThreadToken(nil, 0) != nil {
				_ = windows.RevertToSelf()
			}
		}()
		return fn()
	}
	return asCaller, func() { _ = impersonate.Close() }, nil
}

// installStagedUpdate runs elevated or as SYSTEM. directory is its caller's and may hold
// anything: source files are always opened under the verified caller's token, and only
// the release key's signature on the copies made here lets the MSI run.
func installStagedUpdate(directory string, caller uint32) error {
	if !update.ValidLocalDirectory(directory) || caller == 0 {
		return errors.New("update_invalid")
	}
	asCaller, cleanup, err := callerImpersonator(caller)
	if err != nil {
		return err
	}
	defer cleanup()
	root, err := protectUpdateRoot()
	if err != nil {
		return err
	}
	return installStagedUpdateWith(root, directory, stageUpdateWith(update.MSI, asCaller), func(path string) error {
		install, err := windowsInstallDirectory()
		if err != nil {
			return err
		}
		system, err := windows.GetSystemDirectory()
		if err != nil {
			return err
		}
		// A running app keeps its files locked, and Windows Installer would ask for a restart.
		stopApp(install)
		command := exec.Command(filepath.Join(system, "msiexec.exe"), "/i", path, "/qn", "/norestart")
		command.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
		if err := command.Start(); err != nil {
			return err
		}
		done := make(chan error, 1)
		go func() { done <- command.Wait() }()
		select {
		case err := <-done:
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				switch exit.ExitCode() {
				case int(windows.ERROR_SUCCESS_REBOOT_REQUIRED): // a restart finishes replacing a file that was in use
					return nil
				case int(windows.ERROR_INSTALL_ALREADY_RUNNING):
					return errUpdateBusy
				}
			}
			return err
		case <-time.After(updateInstallTimeout - time.Minute):
			// Windows Installer rolls back an install whose client is gone.
			_ = command.Process.Kill()
			return errors.New("update_failed")
		}
	})
}
