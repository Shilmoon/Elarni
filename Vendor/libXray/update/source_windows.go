//go:build windows

package update

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// ValidLocalDirectory admits only a plain drive-letter path on a fixed local
// volume (no UNC, WebDAV, device, NT, relative, forward-slash or dot-dot paths).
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
	return windows.GetDriveType(root) == windows.DRIVE_FIXED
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

// openSourceDirDirect verifies every ancestor component and the source
// directory itself with FILE_FLAG_OPEN_REPARSE_POINT and GetFinalPathNameByHandleW
// so junctions, symlinks, volume mount points and NT object-manager redirects
// cannot redirect privileged reads.
func openSourceDirDirect(source string) (*sourceDir, error) {
	parts := strings.Split(source[3:], `\`)
	if len(parts) == 0 {
		return nil, errInvalid
	}
	const shareAll = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	current := source[:2]
	var dirHandle windows.Handle
	for index, part := range parts {
		if part == "" || part == "." || part == ".." {
			return nil, errInvalid
		}
		current += `\` + part
		leaf := index == len(parts)-1
		access := uint32(windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE)
		if leaf {
			access |= windows.FILE_LIST_DIRECTORY
		}
		pathPtr, err := windows.UTF16PtrFromString(`\\?\` + current)
		if err != nil {
			return nil, errInvalid
		}
		handle, err := windows.CreateFile(pathPtr, access, shareAll, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if err != nil {
			if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
				return nil, errMissing
			}
			return nil, errInvalid
		}
		var info windows.ByHandleFileInformation
		if err := windows.GetFileInformationByHandle(handle, &info); err != nil ||
			info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 ||
			info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			windows.CloseHandle(handle)
			return nil, errInvalid
		}
		if leaf {
			dirHandle = handle
		} else {
			windows.CloseHandle(handle)
		}
	}
	final, err := finalPathByHandle(dirHandle)
	if err != nil || !isFixedLocalExtendedPath(final) || !strings.EqualFold(final[4:6], source[:2]) {
		windows.CloseHandle(dirHandle)
		return nil, errInvalid
	}
	return &sourceDir{handle: dirHandle, finalPath: strings.TrimRight(final[4:], `\`)}, nil
}

func (d *sourceDir) openRegular(name string, limit int64, asCaller func(func() error) error) (*os.File, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `\/:`+"\x00") {
		return nil, errInvalid
	}
	var file *os.File
	open := func() error {
		expected := `\\?\` + d.finalPath + `\` + name
		pathPtr, err := windows.UTF16PtrFromString(expected)
		if err != nil {
			return errInvalid
		}
		handle, err := windows.CreateFile(pathPtr, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if err != nil {
			if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
				return errMissing
			}
			return errInvalid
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
		final, err := finalPathByHandle(handle)
		if err != nil || !strings.EqualFold(final, expected) {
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

func isFixedLocalExtendedPath(path string) bool {
	if !strings.HasPrefix(path, `\\?\`) || len(path) < 8 {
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
	return windows.GetDriveType(root) == windows.DRIVE_FIXED
}
