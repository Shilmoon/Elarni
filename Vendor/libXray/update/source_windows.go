//go:build windows

package update

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// isLocalDriveType admits local volumes (fixed, removable, and RAM disks) while
// refusing network/SMB/WebDAV shares (DRIVE_REMOTE) and optical/unknown roots.
func isLocalDriveType(driveType uint32) bool {
	return driveType == windows.DRIVE_FIXED ||
		driveType == windows.DRIVE_REMOVABLE ||
		driveType == windows.DRIVE_RAMDISK
}

// ValidLocalDirectory admits only a plain drive-letter path on a local volume
// (no UNC, WebDAV, mapped network drive, device, NT, relative, forward-slash or
// dot-dot paths).
func ValidLocalDirectory(directory string) bool {
	if len(directory) < 4 || len(directory) > 1024 || strings.ContainsAny(directory, "\"\r\n\x00/") {
		return false
	}
	drive := directory[0]
	if !(drive >= 'A' && drive <= 'Z' || drive >= 'a' && drive <= 'z') || directory[1] != ':' || directory[2] != '\\' {
		return false
	}
	if filepath.Clean(directory) != directory || filepath.VolumeName(directory) != directory[:2] {
		return false
	}
	root, err := windows.UTF16PtrFromString(directory[:3])
	if err != nil {
		return false
	}
	return isLocalDriveType(windows.GetDriveType(root))
}

type sourceDir struct {
	handle    windows.Handle
	finalPath string // normalized DOS path without the \\?\ prefix
}

func (d *sourceDir) Close() error {
	if d == nil || d.handle == 0 || d.handle == windows.InvalidHandle {
		return nil
	}
	handle := d.handle
	d.handle = 0
	return windows.CloseHandle(handle)
}

func openSourceDir(source string, asCaller func(func() error) error) (*sourceDir, error) {
	if !ValidLocalDirectory(source) {
		return nil, errInvalid
	}
	var dir *sourceDir
	open := func() error {
		var err error
		dir, err = openSourceDirDirect(source)
		return err
	}
	if asCaller != nil {
		if err := asCaller(open); err != nil {
			return nil, err
		}
		return dir, nil
	}
	if err := open(); err != nil {
		return nil, err
	}
	return dir, nil
}

func ntOpenRelative(parent windows.Handle, name string, access, share, options uint32) (windows.Handle, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `\/:?*`+"\x00") {
		return 0, errInvalid
	}
	objName, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return 0, errInvalid
	}
	oa := &windows.OBJECT_ATTRIBUTES{
		Length:        uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
		RootDirectory: parent,
		ObjectName:    objName,
		Attributes:    windows.OBJ_CASE_INSENSITIVE,
	}
	var handle windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&handle, access, oa, &iosb, nil, 0, share, windows.FILE_OPEN, options, 0, 0)
	runtime.KeepAlive(objName)
	runtime.KeepAlive(oa)
	if err != nil {
		if errors.Is(err, windows.STATUS_OBJECT_NAME_NOT_FOUND) || errors.Is(err, windows.STATUS_OBJECT_PATH_NOT_FOUND) {
			return 0, errMissing
		}
		return 0, errInvalid
	}
	return handle, nil
}

func isDirectChildFinalPath(parentFinal, childFinal string) bool {
	prefix := parentFinal
	if !strings.HasSuffix(prefix, `\`) {
		prefix += `\`
	}
	if len(childFinal) <= len(prefix) || !strings.EqualFold(childFinal[:len(prefix)], prefix) {
		return false
	}
	leaf := childFinal[len(prefix):]
	return leaf != "" && !strings.ContainsAny(leaf, `\/`)
}

// openSourceDirDirect walks source strictly relative to retained directory
// handles using NtCreateFile with RootDirectory and FILE_OPEN_REPARSE_POINT,
// checking every component for reparse points and verifying direct-child final
// paths on the fixed local volume so renamed ancestors, junctions, symlinks,
// volume mount points, and SUBST drive aliases cannot redirect reads.
func openSourceDirDirect(source string) (*sourceDir, error) {
	parts := strings.Split(source[3:], `\`)
	if len(parts) == 0 {
		return nil, errInvalid
	}
	const shareAll = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	rootExpected := `\\?\` + source[:3]
	rootPtr, err := windows.UTF16PtrFromString(rootExpected)
	if err != nil {
		return nil, errInvalid
	}
	current, err := windows.CreateFile(rootPtr,
		windows.FILE_READ_ATTRIBUTES|windows.FILE_TRAVERSE|windows.SYNCHRONIZE,
		shareAll, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, errInvalid
	}
	var rootInfo windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(current, &rootInfo); err != nil ||
		rootInfo.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 ||
		rootInfo.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		windows.CloseHandle(current)
		return nil, errInvalid
	}
	currentFinal, err := finalPathByHandle(current)
	if err != nil || !isFixedLocalExtendedRoot(currentFinal) || !strings.EqualFold(currentFinal, rootExpected) {
		windows.CloseHandle(current)
		return nil, errInvalid
	}
	for index, part := range parts {
		leaf := index == len(parts)-1
		access := uint32(windows.FILE_READ_ATTRIBUTES | windows.FILE_TRAVERSE | windows.SYNCHRONIZE)
		if leaf {
			access |= windows.FILE_LIST_DIRECTORY
		}
		options := uint32(windows.FILE_DIRECTORY_FILE | windows.FILE_SYNCHRONOUS_IO_NONALERT | windows.FILE_OPEN_REPARSE_POINT)
		child, err := ntOpenRelative(current, part, access, shareAll, options)
		if err != nil {
			windows.CloseHandle(current)
			return nil, err
		}
		var info windows.ByHandleFileInformation
		if err := windows.GetFileInformationByHandle(child, &info); err != nil ||
			info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 ||
			info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			windows.CloseHandle(child)
			windows.CloseHandle(current)
			return nil, errInvalid
		}
		childFinal, err := finalPathByHandle(child)
		if err != nil || !isFixedLocalExtendedPath(childFinal) || !isDirectChildFinalPath(currentFinal, childFinal) {
			windows.CloseHandle(child)
			windows.CloseHandle(current)
			return nil, errInvalid
		}
		windows.CloseHandle(current)
		current = child
		currentFinal = childFinal
	}
	return &sourceDir{handle: current, finalPath: strings.TrimRight(currentFinal[4:], `\`)}, nil
}

func (d *sourceDir) openRegular(name string, limit int64, asCaller func(func() error) error) (*os.File, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `\/:?*`+"\x00") {
		return nil, errInvalid
	}
	var file *os.File
	open := func() error {
		const options = windows.FILE_NON_DIRECTORY_FILE | windows.FILE_SYNCHRONOUS_IO_NONALERT | windows.FILE_OPEN_REPARSE_POINT
		handle, err := ntOpenRelative(d.handle, name, windows.FILE_GENERIC_READ|windows.SYNCHRONIZE, windows.FILE_SHARE_READ, options)
		if err != nil {
			return err
		}
		fileType, err := windows.GetFileType(handle)
		if err != nil || fileType != windows.FILE_TYPE_DISK {
			windows.CloseHandle(handle)
			return errInvalid
		}
		var info windows.ByHandleFileInformation
		if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
			windows.CloseHandle(handle)
			return errInvalid
		}
		const forbidden = windows.FILE_ATTRIBUTE_DIRECTORY | windows.FILE_ATTRIBUTE_REPARSE_POINT | windows.FILE_ATTRIBUTE_DEVICE
		size := int64(info.FileSizeHigh)<<32 | int64(info.FileSizeLow)
		if info.FileAttributes&forbidden != 0 || size < 0 || size > limit {
			windows.CloseHandle(handle)
			return errInvalid
		}
		expected := `\\?\` + d.finalPath + `\` + name
		final, err := finalPathByHandle(handle)
		if err != nil || !isFixedLocalExtendedPath(final) || !strings.EqualFold(final, expected) {
			windows.CloseHandle(handle)
			return errInvalid
		}
		file = os.NewFile(uintptr(handle), name)
		return nil
	}
	if asCaller != nil {
		if err := asCaller(open); err != nil {
			return nil, err
		}
		return file, nil
	}
	if err := open(); err != nil {
		return nil, err
	}
	return file, nil
}

func finalPathByHandle(handle windows.Handle) (string, error) {
	buffer := make([]uint16, 1024)
	for {
		n, err := windows.GetFinalPathNameByHandle(handle, &buffer[0], uint32(len(buffer)), 0)
		if err != nil {
			return "", err
		}
		if n == 0 {
			return "", errInvalid
		}
		if int(n) < len(buffer) {
			return windows.UTF16ToString(buffer[:n]), nil
		}
		if n > 32768 {
			return "", errInvalid
		}
		buffer = make([]uint16, n+1)
	}
}

func isFixedLocalExtendedRoot(path string) bool {
	if len(path) != 7 || !strings.HasPrefix(path, `\\?\`) {
		return false
	}
	drive := path[4]
	if !(drive >= 'A' && drive <= 'Z' || drive >= 'a' && drive <= 'z') || path[5] != ':' || path[6] != '\\' {
		return false
	}
	root, err := windows.UTF16PtrFromString(path[4:7])
	if err != nil {
		return false
	}
	return isLocalDriveType(windows.GetDriveType(root))
}

func isFixedLocalExtendedPath(path string) bool {
	if !strings.HasPrefix(path, `\\?\`) || len(path) < 8 {
		return false
	}
	return isFixedLocalExtendedRoot(path[:7])
}
