package libXray

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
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
	var request struct {
		share.SubscriptionFetchRequest
		OperationID  string `json:"operationId"`
		ResourceKind string `json:"resourceKind"`
		// A geofile's body goes to this file as it arrives (Elarni). An update's files go to
		// this directory, which holds nothing else.
		Destination string `json:"destination"`
		// The files of the release an update feed names, for downloadUpdate.
		Assets []update.Asset `json:"assets"`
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
	if request.ResourceKind == "update" {
		timeout = 30 * time.Minute
	}
	if method == LibXrayMethodDownloadUpdate && (request.ResourceKind != "update" || !filepath.IsAbs(request.Destination)) {
		return encodeInvokeResponse(nil, errors.New("invalid_fetch_options"))
	}
	if method == LibXrayMethodFetchResource && request.ResourceKind != "geofile" && request.ResourceKind != "domains" {
		return encodeInvokeResponse(nil, errors.New("invalid_resource_kind"))
	}
	if method == LibXrayMethodFetchResource && ((request.ResourceKind == "geofile") != (request.Destination != "") ||
		request.Destination != "" && !filepath.IsAbs(request.Destination)) {
		return encodeInvokeResponse(nil, errors.New("invalid_fetch_options"))
	}
	fetching := method == LibXrayMethodFetchSubscription || method == LibXrayMethodSubscriptionAccountInfo || method == LibXrayMethodFetchResource || method == LibXrayMethodCheckUpdate || method == LibXrayMethodDownloadUpdate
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
