//go:build !unix

package geo

import (
	"errors"
	"os"
)

func openNoFollow(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, errors.New("invalid_assets")
	}
	return os.Open(path)
}

func syncDir(string) error { return nil }
