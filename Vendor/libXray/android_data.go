//go:build android

package libXray

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"sync"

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

// ReduceAndroidGeoFile writes the reduced copy of the downloaded geofile at source to the new
// file target, one record at a time (see geo.ReduceFile). The result names missing required
// codes instead of failing, so the caller can show them; other failures are their error codes.
func ReduceAndroidGeoFile(name, source, target, selectorsJSON, optionalJSON string, reduce bool) (string, error) {
	var selectors, optional []string
	if len(selectorsJSON)+len(optionalJSON) > 4*1024*1024 || json.Unmarshal([]byte(selectorsJSON), &selectors) != nil ||
		json.Unmarshal([]byte(optionalJSON), &optional) != nil || len(selectors)+len(optional) > 65536 {
		return "", errors.New("invalid_assets")
	}
	status, skipped, err := geo.ReduceFile(name, source, target, selectors, optional, reduce)
	var missing geo.MissingError
	if errors.As(err, &missing) {
		encoded, err := json.Marshal(map[string]any{"missing": missing})
		return string(encoded), err
	}
	if err != nil {
		return "", err
	}
	encoded, err := json.Marshal(map[string]any{"status": status, "skipped": skipped})
	return string(encoded), err
}

var androidAssets struct {
	sync.RWMutex
	once      sync.Once
	directory string // the files' revision directory
	files     map[string][]byte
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
	loaded := directory != "" && directory == androidAssets.directory
	androidAssets.RUnlock()
	if loaded {
		// A revision directory never changes (RoutingAssets.kt), so its files are already served.
		return nil
	}
	files := map[string][]byte{}
	if directory != "" {
		for _, name := range []string{"geoip", "geosite"} {
			file, err := os.Open(filepath.Join(directory, name+".dat"))
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				return errors.New("assets_unavailable")
			}
			data, readErr := io.ReadAll(io.LimitReader(file, 64*1024*1024+1))
			_ = file.Close()
			if readErr != nil {
				return errors.New("assets_unavailable")
			}
			if _, _, _, err := geo.Reduce(name, data, nil, nil, false); err != nil {
				return errors.New("invalid_geodata")
			}
			files[name+".dat"] = data
		}
	}
	androidAssets.Lock()
	changed := !maps.EqualFunc(androidAssets.files, files, bytes.Equal)
	androidAssets.files, androidAssets.directory = files, directory
	androidAssets.Unlock()
	if changed {
		// Parsed-geodata caches key on this; each route serves its own files.
		filesystem.AssetGeneration.Add(1)
	}
	androidAssets.once.Do(func() {
		filesystem.NewAssetReader = func(name string) (io.ReadCloser, error) {
			androidAssets.RLock()
			data, found := androidAssets.files[name]
			androidAssets.RUnlock()
			if !found {
				return nil, errors.New("asset_unavailable")
			}
			return filesystem.MemoryAsset{Reader: bytes.NewReader(data)}, nil
		}
	})
	return nil
}
