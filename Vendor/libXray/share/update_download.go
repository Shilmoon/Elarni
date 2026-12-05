package share

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"time"

	"github.com/xtls/libxray/update"
)

// AppVersion is the running build's version: an update must be newer (Elarni).
func AppVersion() string { return appVersion }

type updateResourceFetch func(ctx context.Context, request SubscriptionFetchRequest, limit int64, timeout time.Duration, binaryBody bool, destination string) (any, error)

func updateFetch(proxy string, run updateResourceFetch) update.Fetch {
	return func(ctx context.Context, address string, limit int64, destination string) ([]byte, error) {
		target, err := feedTarget(address)
		if err != nil || target.Scheme != "https" {
			return nil, errors.New("invalid_target")
		}
		fetch := SubscriptionFetchRequest{URL: address, Proxy: proxy, UserAgent: "Elarni"}
		timeout := 30 * time.Second
		if destination != "" {
			timeout = 30 * time.Minute
		}
		result, err := run(ctx, fetch, limit, timeout, true, destination)
		if err != nil {
			return nil, err
		}
		value, _ := result.(map[string]any)
		// A release file or feed on a private or cleartext address would need the approval a subscription asks for.
		if value == nil || value["warning"] != nil {
			return nil, errors.New("approval_required")
		}
		body, _ := value["body"].([]byte)
		return body, nil
	}
}

// CheckUpdate reads the update feed at address and reports its release against the running build
// and an optional held version (update.Check). proxy is the running core's loopback SOCKS inbound,
// or empty.
func CheckUpdate(ctx context.Context, address, held, proxy string) (any, error) {
	release, err := update.Check(ctx, address, appVersion, held, updateFetch(proxy, fetchResource))
	if err != nil {
		return nil, err
	}
	return release, nil
}

func checkUpdateUsing(ctx context.Context, address, held, proxy string, resolve func(context.Context, string, string) ([]netip.Addr, error), newTransport func() *http.Transport) (update.Release, error) {
	return update.Check(ctx, address, appVersion, held, updateFetch(proxy, func(ctx context.Context, request SubscriptionFetchRequest, limit int64, timeout time.Duration, binaryBody bool, destination string) (any, error) {
		return fetchResourceUsing(ctx, request, resolve, newTransport, limit, timeout, binaryBody, destination)
	}))
}

// DownloadUpdate fetches the feed's release for this install into request.Directory and
// verifies it (update.Download). proxy is the running core's loopback SOCKS inbound, or
// empty: Android's own sockets bypass its VPN.
func DownloadUpdate(ctx context.Context, request update.Request, proxy string) (any, error) {
	found, err := update.Download(ctx, request, appVersion, updateFetch(proxy, fetchResource))
	if err != nil {
		return nil, err
	}
	return map[string]any{"version": found.Version, "name": found.Name}, nil
}
