package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/xtls/libxray/geo"
	"github.com/xtls/libxray/share"
	"github.com/xtls/xray-core/common/platform/filesystem"
)

var assetRevision = regexp.MustCompile(`^[a-f0-9]{64}$`)

func prepareHelperAssets(root string, payload json.RawMessage) (any, error) {
	var request struct {
		geo.PrepareRequest
		// The running VPN's SOCKS listener, which downloads then resolve and travel through.
		Proxy string `json:"proxy"`
	}
	if json.Unmarshal(payload, &request) != nil {
		return nil, errors.New("invalid_assets")
	}
	prepared, err := geo.Prepare(context.Background(), root, request.PrepareRequest, downloadAsset(request.Proxy))
	var missing geo.MissingError
	if errors.As(err, &missing) {
		return map[string]any{"missing": []string(missing)}, missing
	}
	if err != nil {
		return nil, err
	}
	return prepared, nil
}

func readAssetFile(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("assets_unavailable")
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, geo.MaxFileBytes+1))
	if err != nil || len(data) > geo.MaxFileBytes {
		return nil, errors.New("invalid_geodata")
	}
	return data, nil
}

func readAssets(root, revision string) (map[string][]byte, error) {
	result := map[string][]byte{}
	if revision == "" {
		return result, nil
	}
	if !assetRevision.MatchString(revision) {
		return nil, errors.New("invalid_assets")
	}
	// A route names a revision only after its files were prepared; without it the
	// core would start and then fail on the first geodata rule.
	if _, err := os.Stat(filepath.Join(root, revision)); errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("assets_missing")
	}
	for _, name := range []string{"geoip", "geosite"} {
		path := filepath.Join(root, revision, name+".dat")
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			// A route may use one geofile only; a download without its prepared file is a lost one.
			if _, err := os.Stat(filepath.Join(root, revision, name+".original.dat")); err == nil {
				return nil, errors.New("assets_missing")
			}
			continue
		}
		data, err := readAssetFile(path)
		if err != nil {
			return nil, err
		}
		if _, _, _, err = geo.Reduce(name, data, nil, nil, false); err != nil {
			return nil, errors.New("invalid_geodata")
		}
		result[name+".dat"] = data
	}
	return result, nil
}

func installAssets(assets map[string][]byte) error {
	if len(assets) > 2 {
		return errors.New("invalid_assets")
	}
	for name, data := range assets {
		kind := ""
		if name == "geoip.dat" {
			kind = "geoip"
		}
		if name == "geosite.dat" {
			kind = "geosite"
		}
		if _, _, _, err := geo.Reduce(kind, data, nil, nil, false); err != nil {
			return errors.New("invalid_geodata")
		}
	}
	useAssets(assets)
	return nil
}

// useAssets serves geodata that installAssets verified to the next core.
func useAssets(assets map[string][]byte) {
	filesystem.NewAssetReader = func(name string) (io.ReadCloser, error) {
		data, found := assets[name]
		if !found {
			return nil, errors.New("asset_unavailable")
		}
		return filesystem.MemoryAsset{Reader: bytes.NewReader(data)}, nil
	}
	// Parsed-geodata caches key on this; a reused helper serves each route's own files.
	filesystem.AssetGeneration.Add(1)
}

func downloadAsset(proxy string) geo.Fetch {
	return func(ctx context.Context, _, url string, stored geo.Validators, destination string) (bool, geo.Validators, error) {
		result, err := share.FetchResourceToFile(ctx, share.SubscriptionFetchRequest{URL: url, ETag: stored.ETag, LastModified: stored.LastModified, Proxy: proxy}, geo.MaxSourceBytes, 180*time.Second, destination)
		if err != nil {
			return false, geo.Validators{}, err
		}
		value := result.(map[string]any)
		if value["warning"] != nil {
			return false, geo.Validators{}, errors.New("approval_required")
		}
		if value["notModified"] == true {
			return false, stored, nil
		}
		etag, _ := value["etag"].(string)
		modified, _ := value["lastModified"].(string)
		return true, geo.Validators{ETag: etag, LastModified: modified}, nil
	}
}
