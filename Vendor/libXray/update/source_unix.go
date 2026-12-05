//go:build !windows

package update

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// ValidLocalDirectory reports whether directory is an absolute path safe to pass
// to an elevated installer.
func ValidLocalDirectory(directory string) bool {
	return filepath.IsAbs(directory) && len(directory) <= 1024 && !strings.ContainsAny(directory, "\"\r\n\x00")
}

type sourceDir struct {
	fd int
}

func (d *sourceDir) Close() error {
	if d == nil || d.fd < 0 {
		return nil
	}
	fd := d.fd
	d.fd = -1
	return unix.Close(fd)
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

// openSourceDirDirect walks source from / using O_DIRECTORY|O_NOFOLLOW so
// user-controlled ancestor or leaf symlinks cannot redirect privileged reads.
// Root-owned OS symlinks in root-owned non-writable directories (such as
// /var -> private/var on macOS or /home -> /var/home on immutable Linux) are
// permitted for non-leaf ancestors only; the leaf directory itself is never
// followed across a symlink.
func openSourceDirDirect(source string) (*sourceDir, error) {
	rawParts := strings.Split(source, "/")
	parts := make([]string, 0, len(rawParts))
	for _, part := range rawParts {
		if part == "" {
			continue
		}
		if part == "." || part == ".." {
			return nil, errInvalid
		}
		parts = append(parts, part)
	}
	if len(parts) == 0 {
		return nil, errInvalid
	}
	current, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, errInvalid
	}
	for index, part := range parts {
		leaf := index == len(parts)-1
		next, err := unix.Openat(current, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil && !leaf && (errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR)) {
			if trustedAncestorSymlink(current, part) {
				next, err = unix.Openat(current, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			}
		}
		unix.Close(current)
		if err != nil {
			if errors.Is(err, unix.ENOENT) {
				return nil, errMissing
			}
			return nil, errInvalid
		}
		current = next
	}
	return &sourceDir{fd: current}, nil
}

func trustedAncestorSymlink(parentFD int, name string) bool {
	var parentStat, linkStat unix.Stat_t
	if unix.Fstat(parentFD, &parentStat) != nil {
		return false
	}
	if parentStat.Uid != 0 || parentStat.Mode&0o022 != 0 {
		return false
	}
	if unix.Fstatat(parentFD, name, &linkStat, unix.AT_SYMLINK_NOFOLLOW) != nil {
		return false
	}
	return (linkStat.Mode&unix.S_IFMT) == unix.S_IFLNK && linkStat.Uid == 0
}

func (d *sourceDir) openRegular(name string, limit int64, asCaller func(func() error) error) (*os.File, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return nil, errInvalid
	}
	var file *os.File
	open := func() error {
		fd, err := unix.Openat(d.fd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			if errors.Is(err, unix.ENOENT) {
				return errMissing
			}
			return errInvalid
		}
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil || (st.Mode&unix.S_IFMT) != unix.S_IFREG || st.Size < 0 || st.Size > limit {
			unix.Close(fd)
			return errInvalid
		}
		_ = unix.SetNonblock(fd, false)
		file = os.NewFile(uintptr(fd), name)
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
