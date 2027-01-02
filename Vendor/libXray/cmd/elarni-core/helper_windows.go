//go:build windows

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	xnet "github.com/xtls/xray-core/common/net"
	"golang.org/x/sys/windows"
)

// Users may read and run the helper; only administrators and SYSTEM may change it.
const windowsHelperACL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"

// Admin-only ACL for staged update and guard directories (no BUILTIN\Users read access).
const windowsAdminOnlyACL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// Admin-only ACL for regular coordination files (no OICI inheritance flags).
const windowsAdminOnlyFileACL = "D:P(A;;FA;;;SY)(A;;FA;;;BA)"

// windowsUpdateFolder holds staged updates under windowsHelperRoot with windowsAdminOnlyACL.
const windowsUpdateFolder = ".updates"

// windowsGuardFolder holds elevated DNS-guard lock and owner coordination files
// under windowsHelperRoot with windowsAdminOnlyACL (no BUILTIN\Users read access).
const windowsGuardFolder = ".guard"

var errElevationDenied = errors.New("elevation_denied")

func windowsHelperRoot() (string, error) {
	programs, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return "", err
	}
	return filepath.Join(programs, "Elarni VPN Helper"), nil
}

// shadowquicProgram is the ShadowQUIC client the core starts from its own folder.
const shadowquicProgram = "elarni-shadowquic.exe"

func currentProcessImagePath(flags uint32) (string, error) {
	buffer := make([]uint16, 32768)
	length := uint32(len(buffer))
	if err := windows.QueryFullProcessImageName(windows.CurrentProcess(), flags, &buffer[0], &length); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buffer[:length]), nil
}

// currentMappedImageNTPath queries the live FILE_OBJECT backing the current process's
// mapped executable section (K32GetMappedFileNameW -> NtQueryVirtualMemory) rather than
// cached launch-time process metadata, so renaming the running binary is observed.
func currentMappedImageNTPath() (string, error) {
	var module windows.Handle
	if err := windows.GetModuleHandleEx(windows.GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, nil, &module); err != nil {
		return "", err
	}
	proc := windows.NewLazySystemDLL("kernel32.dll").NewProc("K32GetMappedFileNameW")
	buffer := make([]uint16, 32768)
	length, _, callErr := proc.Call(
		uintptr(windows.CurrentProcess()),
		uintptr(module),
		uintptr(unsafe.Pointer(&buffer[0])),
		uintptr(len(buffer)),
	)
	if length == 0 || int(length) >= len(buffer) {
		if callErr != nil && callErr != syscall.Errno(0) {
			return "", callErr
		}
		return "", errors.New("helper_image_mismatch")
	}
	return windows.UTF16ToString(buffer[:length]), nil
}

func openWindowsNTPath(ntPath string, access, share uint32) (windows.Handle, error) {
	if !strings.HasPrefix(ntPath, `\`) {
		return 0, errors.New("helper_image_mismatch")
	}
	utf16Path, err := windows.UTF16PtrFromString(`\\?\GLOBALROOT` + ntPath)
	if err != nil {
		return 0, err
	}
	return windows.CreateFile(
		utf16Path,
		access,
		share,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
}

func sameWindowsFile(a, b windows.ByHandleFileInformation) bool {
	return a.VolumeSerialNumber == b.VolumeSerialNumber &&
		a.FileIndexHigh == b.FileIndexHigh &&
		a.FileIndexLow == b.FileIndexLow
}

func windowsHandleDOSPath(handle windows.Handle) (string, error) {
	buffer := make([]uint16, 32768)
	length, err := windows.GetFinalPathNameByHandle(handle, &buffer[0], uint32(len(buffer)), 0)
	if err != nil || length == 0 || int(length) >= len(buffer) {
		return "", errors.New("helper_image_mismatch")
	}
	path := windows.UTF16ToString(buffer[:length])
	if rest, ok := strings.CutPrefix(path, `\\?\UNC\`); ok {
		return `\\` + rest, nil
	}
	return strings.TrimPrefix(path, `\\?\`), nil
}

// openRunningWindowsImage opens the current process's live mapped executable once with
// FILE_SHARE_READ only (locking it against rename, delete, or overwrite while held) and
// verifies its NTFS file identity (volume serial + file index) against a fresh lookup of
// the mapped image section. Comparing file IDs avoids 8.3 short-name mismatches while
// rejecting a portable-bundle rename-and-replace swap.
func openRunningWindowsImage() (*os.File, string, error) {
	mappedNT, err := currentMappedImageNTPath()
	if err != nil {
		return nil, "", err
	}
	handle, err := openWindowsNTPath(mappedNT, windows.GENERIC_READ, windows.FILE_SHARE_READ)
	if err != nil {
		return nil, "", err
	}
	file := os.NewFile(uintptr(handle), mappedNT)
	var openInfo windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &openInfo); err != nil {
		file.Close()
		return nil, "", errors.New("helper_image_mismatch")
	}
	liveNT, err := currentMappedImageNTPath()
	if err != nil {
		file.Close()
		return nil, "", errors.New("helper_image_mismatch")
	}
	verifyHandle, err := openWindowsNTPath(
		liveNT,
		windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
	)
	if err != nil {
		file.Close()
		return nil, "", errors.New("helper_image_mismatch")
	}
	var liveInfo windows.ByHandleFileInformation
	infoErr := windows.GetFileInformationByHandle(verifyHandle, &liveInfo)
	_ = windows.CloseHandle(verifyHandle)
	if infoErr != nil || !sameWindowsFile(openInfo, liveInfo) {
		file.Close()
		return nil, "", errors.New("helper_image_mismatch")
	}
	win32Path, err := windowsHandleDOSPath(handle)
	if err != nil {
		file.Close()
		return nil, "", err
	}
	return file, win32Path, nil
}

// sameProgram reports whether both files are the same build, by the digests of the two. They are hashed
// at the same time: a first connect waits for it.
func sameProgram(first, second string) bool {
	digest := make(chan string, 1)
	go func() {
		// An unreadable file has no digest, which equals none.
		sum, _ := fileDigest(first)
		digest <- sum
	}()
	sum, err := fileDigest(second)
	return <-digest == sum && err == nil
}

// windowsHelperFiles are the files of this build's protected copy, each with the digest
// its copy must have.
func windowsHelperFiles(executable, digest string) []helperFile {
	bundle := filepath.Dir(executable)
	files := []helperFile{
		{name: "elarni-core.exe", source: executable, digest: digest},
		{name: "wintun.dll", source: filepath.Join(bundle, "wintun.dll"), digest: wintunSHA256[runtime.GOARCH]},
	}
	if shadowquicSHA256 != "" {
		files = append(files, helperFile{name: shadowquicProgram, source: filepath.Join(bundle, shadowquicProgram), digest: shadowquicSHA256})
	}
	return files
}

// windowsHelperInstalled reports whether directory holds a complete copy of this build.
func windowsHelperInstalled(directory string) bool {
	names := []string{"elarni-core.exe", "wintun.dll"}
	if shadowquicSHA256 != "" {
		names = append(names, shadowquicProgram)
	}
	return helperInstalled(directory, names...)
}

// knownDigest keeps a digest from the first time it could be computed.
type knownDigest struct {
	sync.Mutex
	digest string
}

func (known *knownDigest) get(compute func() (string, error)) (string, error) {
	known.Lock()
	defer known.Unlock()
	if known.digest == "" {
		digest, err := compute()
		if err != nil {
			return "", err
		}
		known.digest = digest
	}
	return known.digest, nil
}

// ownImage is the digest of the program this process runs. Windows lets nobody write to a running
// program, so it holds until the process ends; the service and the helper hash the file themselves.
var ownImage knownDigest

func runningImageDigest() (string, error) {
	image, _, err := openRunningWindowsImage()
	if err != nil {
		return "", err
	}
	defer image.Close()
	return readerDigest(image)
}

// platformIdle has the digest of this program ready for the first connect (whileIdle).
func platformIdle() { _, _ = ownImage.get(runningImageDigest) }

// windowsHelper returns this build's protected copy, installing it first behind
// its own consent prompt when the build is new to this machine.
func windowsHelper() (string, error) {
	digest, err := ownImage.get(runningImageDigest)
	if err != nil {
		return "", errors.New("native_unavailable")
	}
	root, err := windowsHelperRoot()
	if err != nil {
		return "", errors.New("native_unavailable")
	}
	directory := helperDirectory(root, digest)
	if !windowsHelperInstalled(directory) {
		image, executable, err := openRunningWindowsImage()
		if err != nil {
			return "", errors.New("native_unavailable")
		}
		image.Close()
		if err := runElevated(executable, "--install-helper"); err != nil {
			return "", err
		}
		if !windowsHelperInstalled(directory) {
			return "", errors.New("elevation_failed")
		}
	}
	return filepath.Join(directory, "elarni-core.exe"), nil
}

// installWindowsHelper runs elevated from the bundle being installed.
func installWindowsHelper() error {
	image, executable, err := openRunningWindowsImage()
	if err != nil {
		return err
	}
	defer image.Close()
	root, err := protectHelperRoot()
	if err != nil {
		return err
	}
	if _, err := prepareGuardRoot(root); err != nil {
		return err
	}
	digest, err := readerDigest(image)
	if err != nil {
		return err
	}
	// The VPN service runs from the copy it was pointed at, which locks that
	// directory; it is stopped first and then pointed at this build's copy.
	manager, service, line, release, err := installedVPNService()
	if err == nil {
		defer release()
		if service != nil {
			stopVPNService(service)
		}
	}
	resumeBootBlock := stopBootBlock()
	files := windowsHelperFiles(executable, digest)
	files[0].reader = image
	if err := installHelper(root, digest, files); err != nil {
		return errors.Join(err, resumeBootBlock(""))
	}
	helper := filepath.Join(helperDirectory(root, digest), "elarni-core.exe")
	warmHelper(helper)
	err = resumeBootBlock(helper)
	if service != nil {
		err = errors.Join(err, pointVPNService(manager, service, helper, serviceCommandUsers(line)))
	}
	return err
}

// uninstallWindowsHelper runs elevated from the MSI uninstall, or by hand for a
// portable bundle. It ends the app that runs from this build's folder and removes
// what the helper left on this machine.
func uninstallWindowsHelper() error {
	root, err := windowsHelperRoot()
	if err != nil {
		return err
	}
	// The app goes first: it would answer its helper's end with a reconnect.
	if executable, err := currentProcessImagePath(0); err == nil {
		stopApp(filepath.Dir(xnet.ProgramPath(executable)))
	}
	// The services run from root; deleted first, they no longer hold the folder.
	return errors.Join(removeVPNService(), removeBootBlock(), uninstallHelper(root, func() error { return clearStaleGuard(releaseGuard) }))
}

// uninstallHelper first ends the copies still running from root, which own the
// DNS guard and lock their files, then clears the guard and deletes root.
func uninstallHelper(root string, clearGuard func() error) error {
	stopHelpers(root)
	return errors.Join(clearGuard(), os.RemoveAll(root))
}

// stopHelpers ends every process started from a file under root. A killed
// helper leaves its DNS guard behind, as a crashed one does.
func stopHelpers(root string) {
	stopProcesses(func(image string) bool {
		relative, err := filepath.Rel(root, image)
		return err == nil && filepath.IsLocal(relative)
	})
}

// stopApp ends the app, the cores it started, their ShadowQUIC clients and the command
// line tool running from the install folder, for every signed-in user. A running app
// keeps its tunnel up and its files locked, so an uninstall left both behind. Only these
// names count: a portable bundle may share its folder with other programs.
func stopApp(directory string) {
	stopProcesses(func(image string) bool {
		if !strings.EqualFold(filepath.Dir(image), directory) {
			return false
		}
		name := strings.ToLower(filepath.Base(image))
		return name == "elarni.exe" || name == "elarni-core.exe" || name == "elarni-cli.exe" || name == shadowquicProgram
	})
}

// stopProcesses ends every other process whose image path matches. match gets the long path, also
// of a program started through its short 8.3 one (C:\PROGRA~1\...), which Windows then reports. The
// paths are other accounts' too, so only those on this computer's fixed drives are looked up.
func stopProcesses(match func(image string) bool) {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return
	}
	defer windows.CloseHandle(snapshot)
	entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	image := make([]uint16, 32768)
	for found := windows.Process32First(snapshot, &entry); found == nil; found = windows.Process32Next(snapshot, &entry) {
		if entry.ProcessID == windows.GetCurrentProcessId() {
			continue
		}
		process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, entry.ProcessID)
		if err != nil {
			continue
		}
		length := uint32(len(image))
		if windows.QueryFullProcessImageName(process, 0, &image[0], &length) == nil {
			if match(xnet.ProgramPath(windows.UTF16ToString(image[:length]))) {
				windows.TerminateProcess(process, 1)
				windows.WaitForSingleObject(process, 5000)
			}
		}
		windows.CloseHandle(process)
	}
}

// warmHelper creates the installed copy suspended and ends it, so no code runs.
// Windows Defender scans a new executable on its first launch, ~4 s for the core;
// this takes that scan here, which for the MSI is at setup instead of the first connect.
func warmHelper(path string) {
	command := exec.Command(path)
	command.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_SUSPENDED | windows.CREATE_NO_WINDOW}
	if command.Start() == nil {
		_ = command.Process.Kill()
		_ = command.Wait()
	}
}

// runElevated starts file with consent and waits for it to exit successfully.
func runElevated(file, arguments string) error {
	process, err := shellRunAs(file, arguments)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(process)
	var code uint32
	if state, err := windows.WaitForSingleObject(process, 60000); err != nil || state != windows.WAIT_OBJECT_0 {
		windows.TerminateProcess(process, 1)
		return errors.New("elevation_failed")
	}
	if windows.GetExitCodeProcess(process, &code) != nil || code != 0 {
		return errors.New("elevation_failed")
	}
	return nil
}

func shellRunAs(file, arguments string) (windows.Handle, error) {
	verb, _ := windows.UTF16PtrFromString("runas")
	name, _ := windows.UTF16PtrFromString(file)
	args, _ := windows.UTF16PtrFromString(arguments)
	directory, _ := windows.UTF16PtrFromString(filepath.Dir(file))
	info := shellExecuteInfo{Mask: 0x40 | 0x100 | 0x400 | 0x8000, Verb: verb, File: name, Parameters: args, Directory: directory}
	info.Size = uint32(unsafe.Sizeof(info))
	proc := windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW")
	ok, _, callErr := proc.Call(uintptr(unsafe.Pointer(&info)))
	if ok == 0 {
		if errors.Is(callErr, windows.ERROR_CANCELLED) {
			return 0, errElevationDenied
		}
		return 0, errors.New("elevation_failed")
	}
	if info.Process == 0 {
		return 0, errors.New("elevation_failed")
	}
	return info.Process, nil
}
