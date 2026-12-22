//go:build android

package libXray

import (
	"bytes"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/xtls/libxray/geo"
	"github.com/xtls/libxray/share"
	"github.com/xtls/libxray/xray"
	"github.com/xtls/xray-core/common/platform/filesystem"
)

// DecodeAndroidQRImage uses the shared QR image decoder and bounds.
func DecodeAndroidQRImage(data []byte) (string, error) {
	return share.DecodeQRImage(data)
}

// DecodeAndroidQRLuma reads a camera frame's brightness plane, width*height bytes row by row,
// so a frame needs no image file in between.
func DecodeAndroidQRLuma(luma []byte, width, height int) (string, error) {
	return share.DecodeQRLuma(luma, width, height)
}

// androidFiles is the content of one revision directory, or none for no directory. A revision
// directory never changes (RoutingAssets.kt), and generation identifies the content to the caches
// of parsed geodata: matchers built from it serve again whenever it is the content in use.
type androidFiles struct {
	directory  string
	generation uint64
	files      map[string][]byte
}

// heldFiles stays loaded while a probe that needs its directory runs or waits for its start, and for
// heldFilesLinger after the last one.
type heldFiles struct {
	users  int
	loaded *androidFiles
	expiry *time.Timer
}

// Probes of servers that share an address or SNI start 500 ms apart (ProbeLanes.kt), and between a server's
// host mappings and its ping its names are looked up, for up to 5 s (Lookups.await in Engine.kt): a batch may
// hold its files with such gaps.
var heldFilesLinger = 6 * time.Second

var androidAssets struct {
	sync.RWMutex
	once       sync.Once
	current    androidFiles
	held       map[string]*heldFiles
	generation uint64 // the last one given out
}

// Called by the serialized Android native owner before config compilation or
// startup. Readers retain immutable bytes; no config can name arbitrary files.
// Serializes against probe and profileHostMappings asset scopes via xray.WithAssetScope.
func UseAndroidAssets(directory string) error {
	return xray.WithAssetScope(nil, func() error {
		return useAndroidAssetsLocked(directory)
	})
}

func useAndroidAssetsLocked(directory string) error {
	androidAssets.RLock()
	current, held := androidAssets.current, androidAssets.held[directory]
	androidAssets.RUnlock()
	if directory != "" && directory == current.directory {
		return nil
	}
	if held != nil && held.loaded != nil {
		installAndroidFiles(*held.loaded)
		return nil
	}
	next, err := readAndroidFiles(directory)
	if err != nil {
		return err
	}
	androidAssets.Lock()
	if known := knownAndroidFiles(next.files); known != nil {
		next.files, next.generation = known.files, known.generation
	} else {
		androidAssets.generation++
		next.generation = androidAssets.generation
	}
	if held != nil {
		held.loaded = &next
	}
	androidAssets.Unlock()
	installAndroidFiles(next)
	return nil
}

// knownAndroidFiles returns the loaded content equal to files: two routes may have prepared the same
// geofiles in a directory each. The caller holds the lock.
func knownAndroidFiles(files map[string][]byte) *androidFiles {
	if maps.EqualFunc(androidAssets.current.files, files, bytes.Equal) {
		return &androidAssets.current
	}
	for _, held := range androidAssets.held {
		if held.loaded != nil && maps.EqualFunc(held.loaded.files, files, bytes.Equal) {
			return held.loaded
		}
	}
	return nil
}

func readAndroidFiles(directory string) (androidFiles, error) {
	next := androidFiles{directory: directory, files: map[string][]byte{}}
	if directory == "" {
		return next, nil
	}
	for _, name := range []string{"geoip", "geosite"} {
		file, err := os.Open(filepath.Join(directory, name+".dat"))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return next, errors.New("assets_unavailable")
		}
		data, readErr := io.ReadAll(io.LimitReader(file, 64*1024*1024+1))
		_ = file.Close()
		if readErr != nil {
			return next, errors.New("assets_unavailable")
		}
		if _, _, _, err := geo.Reduce(name, data, nil, nil, false); err != nil {
			return next, errors.New("invalid_geodata")
		}
		next.files[name+".dat"] = data
	}
	return next, nil
}

// installAndroidFiles serves next to every configuration built from now on.
func installAndroidFiles(next androidFiles) {
	androidAssets.Lock()
	androidAssets.current = next
	androidAssets.Unlock()
	filesystem.AssetGeneration.Store(next.generation)
	androidAssets.once.Do(func() {
		filesystem.NewAssetReader = func(name string) (io.ReadCloser, error) {
			androidAssets.RLock()
			data, found := androidAssets.current.files[name]
			androidAssets.RUnlock()
			if !found {
				return nil, errors.New("asset_unavailable")
			}
			return filesystem.MemoryAsset{Reader: bytes.NewReader(data)}, nil
		}
	})
}
