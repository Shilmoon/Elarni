//go:build !windows && !linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/xtls/libxray/geo"
	"github.com/xtls/libxray/share"
	"github.com/xtls/libxray/xray"
)

func deviceVersion() string { return runtime.GOOS }

func recordingDirectories() []string {
	if runtime.GOOS == "darwin" && !processElevated() {
		if dir := os.Getenv("ELARNI_DIAGNOSTICS_DIR"); filepath.IsAbs(dir) {
			return []string{dir}
		}
	}
	return []string{userRecordingDirectory()}
}

func processElevated() bool { return os.Geteuid() == 0 }

func platformMain() (bool, int) { return false, 0 }
func platformRunning() bool     { return false }
func platformTunnelUp() bool    { return false }
func platformStop() error       { return nil }
func platformMetrics() (xray.RuntimeMetrics, error) {
	return xray.RuntimeMetrics{}, errors.New("not_running")
}

// The Linux and Windows hosts watch a local proxy's network path (proxy_path_linux.go,
// platform_windows.go): there the app asks the core to change servers by itself.
func watchLocalProxyPath() {}

// No tunnel helper here reports a path, and the proxy core watches none: macOS keeps its own.
func platformPathGeneration() (uint64, bool) { return 0, false }

var proxyPathWatch func(moved func()) (stop func())

func platformRequest(method string, payload json.RawMessage) (any, error, bool) {
	if runtime.GOOS != "darwin" {
		return nil, nil, false
	}
	switch method {
	case "fetchResource":
		var request struct {
			share.SubscriptionFetchRequest
			ResourceKind string `json:"resourceKind"`
			Destination  string `json:"destination"`
		}
		if json.Unmarshal(payload, &request) != nil {
			return nil, errors.New("invalid_fetch_options"), true
		}
		if request.ResourceKind != "geofile" && request.ResourceKind != "domains" {
			return nil, errors.New("invalid_resource_kind"), true
		}
		if (request.ResourceKind == "geofile") != (request.Destination != "") ||
			request.Destination != "" && !filepath.IsAbs(request.Destination) {
			return nil, errors.New("invalid_fetch_options"), true
		}
		limit, timeout := int64(4*1024*1024), 30*time.Second
		if request.ResourceKind == "geofile" {
			limit, timeout = geo.MaxSourceBytes, 180*time.Second
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		if request.Destination != "" {
			data, err := share.FetchResourceToFile(ctx, request.SubscriptionFetchRequest, limit, timeout, request.Destination)
			return data, err, true
		}
		data, err := share.FetchResource(ctx, request.SubscriptionFetchRequest, limit, timeout, true)
		return data, err, true
	case "prepareRoutingAssets":
		var request struct {
			geo.PrepareRequest
			ResourceKind   string              `json:"resourceKind"`
			Root           string              `json:"root"`
			ApprovedChains map[string][]string `json:"approvedChains"`
			Proxy          string              `json:"proxy"`
		}
		if json.Unmarshal(payload, &request) != nil || request.ResourceKind != "routingAssets" {
			return nil, errors.New("invalid_fetch_options"), true
		}
		for key := range request.ApprovedChains {
			if key != "geoip" && key != "geosite" {
				return nil, errors.New("invalid_assets"), true
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 420*time.Second)
		defer cancel()
		var warning map[string]any
		errWarning := errors.New("approval_required")
		fetch := func(ctx context.Context, name, url string, stored geo.Validators, destination string) (bool, geo.Validators, error) {
			result, err := share.FetchResourceToFile(ctx, share.SubscriptionFetchRequest{
				URL: url, ApprovedChain: request.ApprovedChains[name],
				ETag: stored.ETag, LastModified: stored.LastModified, Proxy: request.Proxy,
			}, geo.MaxSourceBytes, 180*time.Second, destination)
			if err != nil {
				return false, geo.Validators{}, err
			}
			value := result.(map[string]any)
			if w := value["warning"]; w != nil {
				warning = map[string]any{"warning": w, "file": name}
				return false, geo.Validators{}, errWarning
			}
			if value["notModified"] == true {
				return false, stored, nil
			}
			etag, _ := value["etag"].(string)
			modified, _ := value["lastModified"].(string)
			return true, geo.Validators{ETag: etag, LastModified: modified}, nil
		}
		prepared, err := geo.Prepare(ctx, request.Root, request.PrepareRequest, fetch)
		if errors.Is(err, errWarning) && warning != nil {
			return warning, nil, true
		}
		var missing geo.MissingError
		if errors.As(err, &missing) {
			return map[string]any{"missing": []string(missing)}, missing, true
		}
		if err != nil {
			return nil, err, true
		}
		return prepared, nil, true
	case "retireRoutingAssets":
		var request struct {
			Root       string   `json:"root"`
			Keep       []string `json:"keep"`
			LegacyUUID bool     `json:"legacyUUID"`
		}
		if json.Unmarshal(payload, &request) != nil {
			return nil, errors.New("invalid_assets"), true
		}
		if err := geo.Retire(request.Root, request.Keep, request.LegacyUUID); err != nil {
			return nil, err, true
		}
		return map[string]any{}, nil, true
	}
	return nil, nil, false
}
