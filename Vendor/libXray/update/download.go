package update

import (
	"context"
	"errors"
	"os"
	"path/filepath"
)

// Asset is a file of a release and where the update feed says it is.
type Asset struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

// Request asks for the feed's release in the form this install has.
type Request struct {
	Assets []Asset `json:"assets"`
	Kind   Kind    `json:"kind"`
	// Directory holds this download only: Download deletes whatever else is in it.
	Directory string `json:"directory"`
}

// Fetch reads address, which is https, into memory, or into the file destination when
// that is set. It fails on a body of more than limit bytes.
type Fetch func(ctx context.Context, address string, limit int64, destination string) ([]byte, error)

var (
	errUnsigned = errors.New("update_unsigned")
	// Local directory creation or staging writes can fail transiently (e.g. disk full)
	// and must stay retryable rather than permanently refusing a valid signed release.
	errStorage       = errors.New("assets_unavailable")
	writeUpdateFile  = os.WriteFile
	removeUpdatePath = os.RemoveAll
)

// Download leaves the release's package for this install in request.Directory, beside the
// signed sums that vouch for it, where Staged and Stage find them. A release that is unsigned,
// not newer than current or damaged leaves the directory empty unless a valid staged download
// was already present and the failure was a transient fetch error. A package an earlier run
// downloaded is kept as it is.
func Download(ctx context.Context, request Request, current string, fetch Fetch) (Package, error) {
	if !filepath.IsAbs(request.Directory) || len(request.Assets) > MaxAssets {
		return Package{}, errInvalid
	}
	return download(ctx, request, current, fetch)
}

func download(ctx context.Context, request Request, current string, fetch Fetch) (Package, error) {
	address := func(name string) string {
		for _, asset := range request.Assets {
			if asset.Name == name && isHTTPSURL(asset.URL) {
				return asset.URL
			}
		}
		return ""
	}
	// A release from before updates were signed, or a feed that lists no files.
	if address(SumsName) == "" || address(SignatureName) == "" {
		clearDirectory(request.Directory)
		return Package{}, errUnsigned
	}
	sums, err := fetch(ctx, address(SumsName), 64*1024, "")
	if err != nil {
		return Package{}, err
	}
	signature, err := fetch(ctx, address(SignatureName), 4*1024, "")
	if err != nil {
		return Package{}, err
	}
	found, err := Select(sums, signature, request.Kind, current)
	if err != nil {
		clearDirectory(request.Directory)
		return Package{}, err
	}
	if staged, err := Staged(request.Directory, request.Kind, current); err == nil && staged == found {
		return found, nil
	}
	source := address(found.Name)
	if source == "" {
		clearDirectory(request.Directory)
		return Package{}, errMissing
	}
	if err := os.MkdirAll(request.Directory, 0o700); err != nil {
		return Package{}, errStorage
	}
	tempPath := filepath.Join(request.Directory, ".download-"+found.Name)
	_ = os.Remove(tempPath)
	if _, err := fetch(ctx, source, maxPackage, tempPath); err != nil {
		_ = os.Remove(tempPath)
		if _, stagedErr := Staged(request.Directory, request.Kind, current); stagedErr != nil {
			clearDirectory(request.Directory)
		}
		return Package{}, err
	}
	if err := found.checkFileDigest(tempPath); err != nil {
		_ = os.Remove(tempPath)
		if _, stagedErr := Staged(request.Directory, request.Kind, current); stagedErr != nil {
			clearDirectory(request.Directory)
		}
		return Package{}, err
	}
	clearDirectoryExcept(request.Directory, filepath.Base(tempPath))
	path := filepath.Join(request.Directory, found.Name)
	if err := os.Rename(tempPath, path); err != nil {
		clearDirectory(request.Directory)
		return Package{}, errStorage
	}
	// The signed sums come last: Staged finds nothing until the package is whole.
	for name, data := range map[string][]byte{SumsName: sums, SignatureName: signature} {
		if err := writeUpdateFile(filepath.Join(request.Directory, name), data, 0o600); err != nil {
			clearDirectory(request.Directory)
			return Package{}, errStorage
		}
	}
	return found, nil
}

func clearDirectory(directory string) error {
	return clearDirectoryExcept(directory, "")
}

func clearDirectoryExcept(directory, keep string) error {
	entries, err := os.ReadDir(directory)
	if err != nil {
		// Windows reports a file read as a directory as a missing path: only a
		// path that is really absent has nothing to clear.
		if errors.Is(err, os.ErrNotExist) {
			if info, statErr := os.Lstat(directory); statErr == nil && !info.IsDir() {
				return &os.PathError{Op: "readdir", Path: directory, Err: errors.New("not a directory")}
			}
			return nil
		}
		return err
	}
	var firstErr error
	for _, entry := range entries {
		if keep != "" && entry.Name() == keep {
			continue
		}
		if err := removeUpdatePath(filepath.Join(directory, entry.Name())); err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Discard removes a download, when the release in directory can no longer be installed.
func Discard(directory string) error { return clearDirectory(directory) }
