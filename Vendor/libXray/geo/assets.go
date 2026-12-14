package geo

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

var (
	assetRevision      = regexp.MustCompile(`^[a-f0-9]{64}$`)
	legacyUUIDRevision = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)

	errAssetsUnavailable = errors.New("assets_unavailable")

	// Test seams for deterministic fault and race injection.
	retireAfterOpenRoot func()
	sameFileChunkHook   func()
	syncFileHook        = func(file *os.File) error { return file.Sync() }
	linkAssetFile       = os.Link
)

// Validators are the ETag and Last-Modified a server sent with a stored original.
type Validators struct {
	ETag         string `json:"etag,omitempty"`
	LastModified string `json:"lastModified,omitempty"`
}

// Fetch downloads url into the new file destination and reports whether it did: given the stored
// original's validators, false means that original is current.
type Fetch func(ctx context.Context, name, url string, stored Validators, destination string) (downloaded bool, fresh Validators, err error)

type PrepareRequest struct {
	Revision   string            `json:"revision"` // optional caller-chosen 64-hex name; "" = random
	AllowReuse bool              `json:"allowReuse,omitempty"`
	Previous   string            `json:"previous"`
	Files      map[string]string `json:"files"`
	Selectors  []string          `json:"selectors"`
	// From Direct and Block rules and domestic DNS domains; see Reduce.
	Optional []string `json:"optional"`
	Reduce   bool     `json:"reduce"`
	Refresh  bool     `json:"refresh"`
	File     string   `json:"file"`
	// Emit empty runtime files when Reduce is true and no selector names this file.
	DropUnreferenced bool `json:"dropUnreferenced,omitempty"`
}

type PreparedFile struct {
	Name           string  `json:"name"`
	Source         string  `json:"source"`
	Bytes          int64   `json:"bytes"`
	OriginalBytes  int64   `json:"originalBytes"`
	OriginalSha256 string  `json:"originalSha256"`
	Original       string  `json:"original"`
	UpdatedAt      float64 `json:"updatedAt"`
	Downloaded     bool    `json:"downloaded"`
}

type Prepared struct {
	AssetRevision   string         `json:"assetRevision"`
	Geofiles        []PreparedFile `json:"geofiles"`
	GeofileStatus   string         `json:"geofileStatus"`
	ReductionStatus string         `json:"reductionStatus"`
	SkippedGeodata  []string       `json:"skippedGeodata"`
}

func fetchError(err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return errCanceled
	}
	return err
}

func Prepare(ctx context.Context, root string, request PrepareRequest, fetch Fetch) (*Prepared, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(request.Files) > 2 || len(request.Selectors)+len(request.Optional) > 65536 ||
		request.Revision != "" && !assetRevision.MatchString(request.Revision) ||
		request.Previous != "" && !assetRevision.MatchString(request.Previous) ||
		request.File != "" && request.File != "geoip" && request.File != "geosite" {
		return nil, errors.New("invalid_assets")
	}
	for name, url := range request.Files {
		if name != "geoip" && name != "geosite" || len(url) > 8192 {
			return nil, errors.New("invalid_assets")
		}
	}
	rootDir, err := openValidatedRoot(root, true)
	if err != nil {
		return nil, err
	}
	defer rootDir.Close()
	if ctx.Err() != nil {
		return nil, errCanceled
	}
	var previousDir string
	if request.Previous != "" {
		info, err := rootDir.Lstat(request.Previous)
		if err == nil {
			if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				return nil, errors.New("invalid_assets")
			}
			previousDir = filepath.Join(root, request.Previous)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, errAssetsUnavailable
		}
	}
	revision := request.Revision
	if revision == "" {
		var random [32]byte
		if _, err := rand.Read(random[:]); err != nil {
			return nil, errAssetsUnavailable
		}
		revision = hex.EncodeToString(random[:])
	}
	stageName := revision
	stage := filepath.Join(root, stageName)
	if rootDir.Mkdir(stageName, 0700) != nil {
		return nil, errAssetsUnavailable
	}
	complete := false
	defer func() {
		if !complete {
			_ = rootDir.RemoveAll(stageName)
		}
	}()
	files := []PreparedFile{}
	skipped := []string{}
	var missing MissingError
	status := ReductionDisabled
	if request.Reduce {
		status = ReductionReady
	}
	for _, name := range []string{"geoip", "geosite"} {
		url := request.Files[name]
		if url == "" {
			continue
		}
		if ctx.Err() != nil {
			return nil, errCanceled
		}
		// Originals stay on disk (Elarni): one may be far larger than the core's limit.
		original := filepath.Join(stage, name+".original.dat")
		var stored string
		var validators Validators
		if previousDir != "" {
			candidate := filepath.Join(previousDir, name+".original.dat")
			info, err := os.Lstat(candidate)
			if err == nil {
				if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
					return nil, errors.New("invalid_assets")
				}
				source, ok := readAssetSourceFile(filepath.Join(previousDir, name+".source.json"))
				if !ok || source.URL == "" || source.URL == url {
					stored = candidate
					if ok && source.URL == url {
						validators = source.Validators
					}
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				return nil, errors.New("assets_unavailable")
			}
		}
		downloaded := false
		var err error
		if stored == "" {
			if fetch == nil {
				return nil, errors.New("assets_unavailable")
			}
			downloaded, validators, err = fetch(ctx, name, url, Validators{}, original)
		} else if request.Refresh && (request.File == "" || request.File == name) {
			if fetch == nil {
				return nil, errors.New("assets_unavailable")
			}
			var fresh Validators
			if downloaded, fresh, err = fetch(ctx, name, url, validators, original); downloaded {
				validators = fresh
			}
		}
		if err != nil {
			return nil, fetchError(err)
		}
		if ctx.Err() != nil {
			return nil, errCanceled
		}
		if !downloaded {
			if err := copyAssetFile(ctx, stored, original); err != nil {
				if errors.Is(err, errTooLarge) || errors.Is(err, errCanceled) || err.Error() == "invalid_assets" {
					return nil, err
				}
				return nil, errAssetsUnavailable
			}
		}
		if ctx.Err() != nil {
			return nil, errCanceled
		}
		target := filepath.Join(stage, name+".dat")
		reduction, skips, err := reduceFile(ctx, name, original, target, request.Selectors, request.Optional, request.Reduce, request.DropUnreferenced)
		var lacks MissingError
		if err != nil && !downloaded && !errors.As(err, &lacks) && !errors.Is(err, errTooLarge) && !errors.Is(err, errCanceled) && err.Error() != "assets_unavailable" {
			// The stored copy is damaged. Its validators would only tell that the server's file has not
			// changed, so it is downloaded in full.
			if err := os.Remove(original); err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, errAssetsUnavailable
			}
			os.Remove(target)
			if fetch == nil {
				return nil, errors.New("assets_unavailable")
			}
			if downloaded, validators, err = fetch(ctx, name, url, Validators{}, original); err != nil {
				return nil, fetchError(err)
			}
			if ctx.Err() != nil {
				return nil, errCanceled
			}
			reduction, skips, err = reduceFile(ctx, name, original, target, request.Selectors, request.Optional, request.Reduce, request.DropUnreferenced)
		}
		if errors.As(err, &lacks) {
			// Name the codes from both files at once.
			missing = append(missing, lacks...)
			continue
		}
		if err != nil && (errors.Is(err, errTooLarge) || errors.Is(err, errCanceled) || err.Error() == "assets_unavailable") {
			return nil, err
		}
		if err != nil {
			return nil, errInvalid
		}
		if ctx.Err() != nil {
			return nil, errCanceled
		}
		skipped = append(skipped, skips...)
		if reduction == ReductionFullFileFallback {
			status = reduction
		}
		originalInfo, errOriginal := os.Lstat(original)
		targetInfo, errTarget := os.Lstat(target)
		if errOriginal != nil || errTarget != nil || !originalInfo.Mode().IsRegular() || !targetInfo.Mode().IsRegular() {
			return nil, errors.New("assets_unavailable")
		}
		source, _ := json.Marshal(assetSource{URL: url, Validators: validators})
		if writeAssetFile(filepath.Join(stage, name+".source.json"), source) != nil {
			return nil, errors.New("assets_unavailable")
		}
		kind := "domain"
		if name == "geoip" {
			kind = "ip"
		}
		if err := CountGeoData(stage, name, kind); err != nil {
			if errors.Is(err, errAssetsUnavailable) {
				return nil, errAssetsUnavailable
			}
			return nil, errInvalid
		}
		if ctx.Err() != nil {
			return nil, errCanceled
		}
		// CountGeoData's result is the file, not the function's return value.
		counts, err := readFileNoFollow(filepath.Join(stage, name+".json"), MaxFileBytes)
		if err != nil || !json.Valid(counts) {
			return nil, errInvalid
		}
		digest, errDigest := sha256AssetFile(original)
		if errDigest != nil {
			return nil, errors.New("assets_unavailable")
		}
		if ctx.Err() != nil {
			return nil, errCanceled
		}
		files = append(files, PreparedFile{
			Name: name, Source: url, Bytes: targetInfo.Size(), OriginalBytes: originalInfo.Size(),
			OriginalSha256: digest, UpdatedAt: float64(time.Now().UnixMilli()) / 1000, Downloaded: downloaded,
		})
	}
	if len(missing) > 0 {
		slices.Sort(missing)
		return nil, missing
	}
	if ctx.Err() != nil {
		return nil, errCanceled
	}
	reusePrevious := false
	// Reuse previous unless the caller pinned an explicit revision without opting into reuse.
	if (request.Revision == "" || request.AllowReuse) && previousDir != "" {
		var err error
		if reusePrevious, err = sameAssetFiles(ctx, stage, previousDir); err != nil {
			return nil, err
		}
	}
	if ctx.Err() != nil {
		return nil, errCanceled
	}
	if reusePrevious {
		// Retain the immutable revision when downloading/reducing produced identical data.
		revision = request.Previous
		// Only the source URL or validators may have changed; the core never reads them.
		for _, name := range []string{"geoip.source.json", "geosite.source.json"} {
			if os.Rename(filepath.Join(stage, name), filepath.Join(previousDir, name)) != nil {
				os.Remove(filepath.Join(previousDir, name))
			}
		}
		if syncDir(previousDir) != nil {
			return nil, errAssetsUnavailable
		}
	} else {
		if syncDir(stage) != nil || syncDir(root) != nil {
			return nil, errAssetsUnavailable
		}
		if ctx.Err() != nil {
			return nil, errCanceled
		}
		complete = true
	}
	// The interface reads the complete lists from the original (Elarni).
	for i := range files {
		files[i].Original = filepath.Join(root, revision, files[i].Name+".original.dat")
	}
	return &Prepared{
		AssetRevision: revision, Geofiles: files, GeofileStatus: "ready",
		ReductionStatus: status, SkippedGeodata: skipped,
	}, nil
}

func readFileNoFollow(path string, limit int64) ([]byte, error) {
	file, err := openNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("assets_unavailable")
	}
	return data, nil
}

func sha256AssetFile(path string) (string, error) {
	file, err := openNoFollow(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

// assetSource is stored beside an original; its validators hold only for the link it came from.
type assetSource struct {
	URL string `json:"url"`
	Validators
}

func readAssetSourceFile(path string) (assetSource, bool) {
	var source assetSource
	data, err := readFileNoFollow(path, 16*1024)
	if err != nil || json.Unmarshal(data, &source) != nil {
		return assetSource{}, false
	}
	return source, true
}

func readAssetSource(path, url string) Validators {
	source, ok := readAssetSourceFile(path)
	if !ok || source.URL != url {
		return Validators{}
	}
	return source.Validators
}

func sameAssetFiles(ctx context.Context, first, second string) (bool, error) {
	for _, name := range []string{"geoip.dat", "geosite.dat", "geoip.original.dat", "geosite.original.dat", "geoip.json", "geosite.json"} {
		if ctx.Err() != nil {
			return false, errCanceled
		}
		_, errA := os.Lstat(filepath.Join(first, name))
		_, errB := os.Lstat(filepath.Join(second, name))
		if errors.Is(errA, os.ErrNotExist) && errors.Is(errB, os.ErrNotExist) {
			continue
		}
		same, err := sameFile(ctx, filepath.Join(first, name), filepath.Join(second, name))
		if err != nil {
			return false, err
		}
		if !same {
			return false, nil
		}
	}
	return true, nil
}

// sameFile compares two files a chunk at a time; an original may be far larger than the core's limit.
func sameFile(ctx context.Context, first, second string) (bool, error) {
	if ctx.Err() != nil {
		return false, errCanceled
	}
	a, errA := openNoFollow(first)
	b, errB := openNoFollow(second)
	if errA == nil {
		defer a.Close()
	}
	if errB == nil {
		defer b.Close()
	}
	if errA != nil || errB != nil {
		return false, nil
	}
	infoA, errA := a.Stat()
	infoB, errB := b.Stat()
	if errA != nil || errB != nil {
		return false, nil
	}
	if os.SameFile(infoA, infoB) {
		return true, nil
	}
	if infoA.Size() != infoB.Size() {
		return false, nil
	}
	bufA, bufB := make([]byte, 64<<10), make([]byte, 64<<10)
	for {
		if sameFileChunkHook != nil {
			sameFileChunkHook()
		}
		if ctx.Err() != nil {
			return false, errCanceled
		}
		n, errA := io.ReadFull(a, bufA)
		m, errB := io.ReadFull(b, bufB)
		if n != m || !bytes.Equal(bufA[:n], bufB[:m]) {
			return false, nil
		}
		if errA != nil || errB != nil {
			// ReadFull reports a short last chunk as ErrUnexpectedEOF and none as EOF.
			return errA == errB && (errA == io.EOF || errA == io.ErrUnexpectedEOF), nil
		}
	}
}

// copyAssetFile stages a stored original into a new revision by hard-linking it when the
// filesystem allows, falling back to a synced byte copy otherwise, while enforcing MaxSourceBytes.
func copyAssetFile(ctx context.Context, source, target string) error {
	if ctx.Err() != nil {
		return errCanceled
	}
	in, err := openNoFollow(source)
	if err != nil {
		return err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("invalid_assets")
	}
	if info.Size() > MaxSourceBytes {
		return errTooLarge
	}
	if err := linkAssetFile(source, target); err == nil {
		linked, openErr := openNoFollow(target)
		if openErr != nil {
			os.Remove(target)
			return errors.New("invalid_assets")
		}
		linkedInfo, statErr := linked.Stat()
		linked.Close()
		if statErr != nil || !linkedInfo.Mode().IsRegular() || !os.SameFile(info, linkedInfo) {
			os.Remove(target)
			return errors.New("invalid_assets")
		}
		return nil
	}
	out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	var written int64
	buf := make([]byte, 64<<10)
	limited := io.LimitReader(in, MaxSourceBytes+1)
	var copyErr error
	for {
		if ctx.Err() != nil {
			copyErr = errCanceled
			break
		}
		n, readErr := limited.Read(buf)
		if n > 0 {
			written += int64(n)
			if written > MaxSourceBytes {
				copyErr = errTooLarge
				break
			}
			if _, err := out.Write(buf[:n]); err != nil {
				copyErr = err
				break
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			copyErr = readErr
			break
		}
	}
	if copyErr != nil {
		out.Close()
		os.Remove(target)
		return copyErr
	}
	if err := errors.Join(syncFileHook(out), out.Close()); err != nil {
		os.Remove(target)
		return err
	}
	return nil
}

func writeAssetFile(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(data)
	return errors.Join(writeErr, syncFileHook(file), file.Close())
}

func writeSyncedFile(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(data)
	return errors.Join(writeErr, syncFileHook(file), file.Close())
}

func isRetirableRevision(name string, legacyUUID bool) bool {
	return assetRevision.MatchString(name) || legacyUUID && legacyUUIDRevision.MatchString(name)
}

func openValidatedRoot(root string, create bool) (*os.Root, error) {
	if root == "" || !filepath.IsAbs(root) || filepath.Clean(root) != root || strings.ContainsRune(root, 0) {
		return nil, errors.New("invalid_assets")
	}
	lstatBefore, err := os.Lstat(root)
	if errors.Is(err, os.ErrNotExist) {
		if !create {
			return nil, os.ErrNotExist
		}
		if os.MkdirAll(root, 0700) != nil {
			return nil, errAssetsUnavailable
		}
		lstatBefore, err = os.Lstat(root)
		if err != nil {
			return nil, errAssetsUnavailable
		}
	} else if err != nil {
		return nil, errAssetsUnavailable
	}
	if !lstatBefore.IsDir() || lstatBefore.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("invalid_assets")
	}
	dir, err := os.OpenRoot(root)
	if errors.Is(err, os.ErrNotExist) {
		if !create {
			return nil, os.ErrNotExist
		}
		return nil, errAssetsUnavailable
	}
	if err != nil {
		return nil, errAssetsUnavailable
	}
	openedInfo, err := dir.Stat(".")
	lstatAfter, err2 := os.Lstat(root)
	if err != nil || err2 != nil || !lstatAfter.IsDir() || lstatAfter.Mode()&os.ModeSymlink != 0 ||
		!os.SameFile(lstatBefore, openedInfo) || !os.SameFile(lstatAfter, openedInfo) {
		dir.Close()
		return nil, errors.New("invalid_assets")
	}
	return dir, nil
}

func Retire(root string, keep []string, legacyUUID bool) error {
	if len(keep) > 256 {
		return errors.New("invalid_assets")
	}
	retained := map[string]bool{}
	for _, revision := range keep {
		if !isRetirableRevision(revision, legacyUUID) {
			return errors.New("invalid_assets")
		}
		retained[revision] = true
	}
	dir, err := openValidatedRoot(root, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer dir.Close()
	if retireAfterOpenRoot != nil {
		retireAfterOpenRoot()
	}
	handle, err := dir.Open(".")
	if err != nil {
		return errAssetsUnavailable
	}
	entries, err := handle.ReadDir(-1)
	handle.Close()
	if err != nil {
		return errAssetsUnavailable
	}
	// A revision that cannot be removed now stays for the next sweep and does not keep the others.
	var failed error
	for _, entry := range entries {
		if !entry.IsDir() || entry.Type()&os.ModeSymlink != 0 || !isRetirableRevision(entry.Name(), legacyUUID) || retained[entry.Name()] {
			continue
		}
		if info, err := dir.Lstat(entry.Name()); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if err := dir.RemoveAll(entry.Name()); err != nil && !errors.Is(err, os.ErrNotExist) {
			failed = errAssetsUnavailable
		}
	}
	return failed
}
