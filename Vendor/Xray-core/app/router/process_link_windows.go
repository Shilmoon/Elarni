package router

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// LocalRulePath reports a rule's path on a local fixed drive, which this computer's disk may be
// asked about. Others are not opened: a UNC path in an imported profile would make Windows sign
// in to that server, and a mapped drive is a server too.
func LocalRulePath(path string) bool {
	if len(path) < 3 || path[1] != ':' || path[2] != '\\' && path[2] != '/' {
		return false
	}
	letter := path[0] | 0x20
	if letter < 'a' || letter > 'z' {
		return false
	}
	root, err := windows.UTF16PtrFromString(path[:2] + `\`)
	return err == nil && windows.GetDriveType(root) == windows.DRIVE_FIXED
}

// volumeNameDOS asks GetFinalPathNameByHandle for a path with a drive letter, normalized
// (VOLUME_NAME_DOS and FILE_NAME_NORMALIZED, both 0), which golang.org/x/sys does not name.
const volumeNameDOS = 0x0

// realRulePath returns the path that a path on a local fixed drive leads to through its links:
// symbolic links, and directory junctions such as Scoop's current, which filepath.EvalSymlinks
// leaves as they are since Go 1.23 (a junction is a mount point). The links are read one by one
// first (localRuleLinks), so a link that leads off the local fixed drives is not opened, nor what
// follows it; the path they lead to is then opened, and Windows tells the final path of what it
// opened, in the disk's letter case and with long names. Empty for a path that is gone or cannot
// be opened; elsewhere is true when the links lead off the local fixed drives.
func realRulePath(path string) (real string, elsewhere bool) {
	if !LocalRulePath(path) {
		return "", false
	}
	path, elsewhere = localRuleLinks(path, linkMode, os.Readlink, LocalRulePath)
	if path == "" {
		return "", elsewhere
	}
	if len(path) >= 248 { // too long for a folder's name without the prefix, as in Go's os
		path = `\\?\` + filepath.Clean(path)
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", false
	}
	// Opened for none of its data, and a folder with backup semantics.
	handle, err := windows.CreateFile(name, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", false
	}
	defer windows.CloseHandle(handle)
	buffer := make([]uint16, windows.MAX_PATH)
	for {
		n, err := windows.GetFinalPathNameByHandle(handle, &buffer[0], uint32(len(buffer)), volumeNameDOS)
		if err != nil {
			return "", false
		}
		if n < uint32(len(buffer)) {
			buffer = buffer[:n]
			break
		}
		buffer = make([]uint16, n) // the length it needs, with the terminating zero
	}
	final, ok := strings.CutPrefix(windows.UTF16ToString(buffer), `\\?\`)
	if !ok {
		return "", false
	}
	if !LocalRulePath(final) {
		return "", true // \\?\UNC\<server>\<share>\..., or a drive that is not fixed
	}
	return final, false
}

// linkMode tells a name's mode without following it, for localRuleLinks.
func linkMode(path string) (fs.FileMode, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return 0, err
	}
	return info.Mode(), nil
}
