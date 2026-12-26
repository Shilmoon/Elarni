package libXray

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"runtime/debug"
	"sync"
	"time"

	"github.com/xtls/libxray/geo"
	"github.com/xtls/libxray/share"
	"github.com/xtls/libxray/update"
)

// downloadUpdate fetches and verifies an update package; tests swap it for a stub.
var downloadUpdate = share.DownloadUpdate

var fetchOperations = struct {
	sync.Mutex
	items map[string]*probeOperation
}{items: make(map[string]*probeOperation)}

// Prepare before dispatch. A cancelled or released ID can never start a fetch.
func invokeFetch(method LibXrayMethod, payload json.RawMessage) string {
	if method == LibXrayMethodRetireRoutingAssets {
		return invokeRetireRoutingAssets(payload)
	}
	var request struct {
		share.SubscriptionFetchRequest
		geo.PrepareRequest
		OperationID  string `json:"operationId"`
		ResourceKind string `json:"resourceKind"`
		// A geofile's body goes to this file as it arrives (Elarni). An update's files go to
		// this directory, which holds nothing else.
		Destination string `json:"destination"`
		// The files of the release an update feed names, for downloadUpdate.
		Assets         []update.Asset      `json:"assets"`
		Root           string              `json:"root"`
		ApprovedChains map[string][]string `json:"approvedChains"`
		// The release already downloaded and held back, for checkUpdate.
		Held string `json:"held"`
	}
	if json.Unmarshal(payload, &request) != nil || len(request.OperationID) != 36 {
		return encodeInvokeResponse(nil, errors.New("invalid_fetch_operation"))
	}
	for _, c := range request.OperationID {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c == '-') {
			return encodeInvokeResponse(nil, errors.New("invalid_fetch_operation"))
		}
	}
	limit, timeout := int64(4*1024*1024), 30*time.Second
	if request.ResourceKind == "geofile" {
		limit, timeout = geo.MaxSourceBytes, 180*time.Second
	}
	if request.ResourceKind == "routingAssets" {
		timeout = 420 * time.Second
	}
	if request.ResourceKind == "update" {
		timeout = 30 * time.Minute
	}
	if method == LibXrayMethodDownloadUpdate && (request.ResourceKind != "update" || !filepath.IsAbs(request.Destination)) {
		return encodeInvokeResponse(nil, errors.New("invalid_fetch_options"))
	}
	if method == LibXrayMethodPrepareRoutingAssets && request.ResourceKind != "routingAssets" {
		return encodeInvokeResponse(nil, errors.New("invalid_fetch_options"))
	}
	if method == LibXrayMethodFetchResource && request.ResourceKind != "geofile" && request.ResourceKind != "domains" {
		return encodeInvokeResponse(nil, errors.New("invalid_resource_kind"))
	}
	if method == LibXrayMethodFetchResource && ((request.ResourceKind == "geofile") != (request.Destination != "") ||
		request.Destination != "" && !filepath.IsAbs(request.Destination)) {
		return encodeInvokeResponse(nil, errors.New("invalid_fetch_options"))
	}
	fetching := method == LibXrayMethodFetchSubscription || method == LibXrayMethodSubscriptionAccountInfo ||
		method == LibXrayMethodFetchResource || method == LibXrayMethodCheckUpdate ||
		method == LibXrayMethodDownloadUpdate || method == LibXrayMethodPrepareRoutingAssets
	fetchOperations.Lock()
	op := fetchOperations.items[request.OperationID]
	if method == LibXrayMethodPrepareFetch {
		if op != nil || len(fetchOperations.items) >= 32 {
			fetchOperations.Unlock()
			return encodeInvokeResponse(nil, errors.New("fetch_admission_failed"))
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		op = &probeOperation{ctx: ctx, cancel: cancel}
		fetchOperations.items[request.OperationID] = op
		context.AfterFunc(ctx, func() {
			fetchOperations.Lock()
			defer fetchOperations.Unlock()
			if fetchOperations.items[request.OperationID] == op && !op.started {
				delete(fetchOperations.items, request.OperationID)
			}
		})
	} else if fetching {
		if op == nil || op.started || op.ctx.Err() != nil {
			fetchOperations.Unlock()
			return encodeInvokeResponse(nil, errors.New("fetch_cancelled"))
		}
		op.started = true
	} else if op != nil {
		op.cancel()
		if method == LibXrayMethodReleaseFetch && !op.started {
			delete(fetchOperations.items, request.OperationID)
		}
	}
	fetchOperations.Unlock()
	if !fetching {
		return encodeInvokeResponse(map[string]bool{"accepted": true}, nil)
	}
	defer func() {
		fetchOperations.Lock()
		defer fetchOperations.Unlock()
		op.cancel()
		delete(fetchOperations.items, request.OperationID)
	}()
	if method == LibXrayMethodPrepareRoutingAssets {
		data, err := PrepareRoutingAssets(op.ctx, request.Root, request.PrepareRequest, request.ApprovedChains, request.Proxy)
		debug.FreeOSMemory()
		return encodeInvokeResponse(data, err)
	}
	if method == LibXrayMethodCheckUpdate {
		return encodeInvokeResponse(share.CheckUpdate(op.ctx, request.URL, request.Held, request.Proxy))
	}
	if method == LibXrayMethodDownloadUpdate {
		// Android installs only an APK signed like the installed one; the release key's
		// signature also keeps a damaged or foreign download from reaching the installer.
		// Permanent refusals return {"refused": "<code>"} as success so Native.call does not
		// collapse them into operation_failed, while transient failures stay errors.
		result, err := downloadUpdate(op.ctx, update.Request{Assets: request.Assets, Kind: update.APK, Directory: request.Destination}, request.Proxy)
		if err != nil && (update.Permanent(err) || err.Error() == "approval_required") {
			return encodeInvokeResponse(map[string]string{"refused": err.Error()}, nil)
		}
		return encodeInvokeResponse(result, err)
	}
	if method == LibXrayMethodFetchResource && request.Destination != "" {
		return encodeInvokeResponse(share.FetchResourceToFile(op.ctx, request.SubscriptionFetchRequest, limit, timeout, request.Destination))
	}
	if method == LibXrayMethodFetchResource {
		return encodeInvokeResponse(share.FetchResource(op.ctx, request.SubscriptionFetchRequest, limit, timeout, true))
	}
	if method == LibXrayMethodSubscriptionAccountInfo {
		return encodeInvokeResponse(share.SubscriptionAccountInfo(op.ctx, request.SubscriptionFetchRequest))
	}
	result, err := share.FetchSubscription(op.ctx, request.SubscriptionFetchRequest)
	return encodeInvokeResponse(result, err)
}

// PrepareRoutingAssets downloads and prepares the geofiles for prepareRoutingAssets. A source
// that needs approval is a reply of its own; a missing category comes with its error.
func PrepareRoutingAssets(ctx context.Context, root string, request geo.PrepareRequest, approvedChains map[string][]string, proxy string) (any, error) {
	for key := range approvedChains {
		if key != "geoip" && key != "geosite" {
			return nil, errors.New("invalid_assets")
		}
	}
	var warning map[string]any
	errWarning := errors.New("approval_required")
	fetch := func(ctx context.Context, name, url string, stored geo.Validators, destination string) (bool, geo.Validators, error) {
		result, err := share.FetchResourceToFile(ctx, share.SubscriptionFetchRequest{
			URL: url, ApprovedChain: approvedChains[name],
			ETag: stored.ETag, LastModified: stored.LastModified, Proxy: proxy,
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
	prepared, err := geo.Prepare(ctx, root, request, fetch)
	if errors.Is(err, errWarning) && warning != nil {
		return warning, nil
	}
	var missing geo.MissingError
	if errors.As(err, &missing) {
		return map[string]any{"missing": []string(missing)}, missing
	}
	if err != nil {
		return nil, err
	}
	return prepared, nil
}

func invokeRetireRoutingAssets(payload json.RawMessage) string {
	var request struct {
		Root       string   `json:"root"`
		Keep       []string `json:"keep"`
		LegacyUUID bool     `json:"legacyUUID"`
	}
	if json.Unmarshal(payload, &request) != nil {
		return encodeInvokeResponse(nil, errors.New("invalid_assets"))
	}
	return encodeInvokeNoDataResponse(geo.Retire(request.Root, request.Keep, request.LegacyUUID))
}
