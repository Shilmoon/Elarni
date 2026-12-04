package main

import (
	"context"
	"runtime"

	"github.com/xtls/libxray/share"
)

type fetchRequest = share.SubscriptionFetchRequest

// fetchFeed fetches a subscription's feed, or its 3x-ui account page when accountInfo is set.
func fetchFeed(request fetchRequest, accountInfo bool) (any, error) {
	request.DeviceOS, request.DeviceVersion, request.DeviceModel = runtime.GOOS, deviceVersion(), "PC"
	switch runtime.GOOS {
	case "windows":
		request.DeviceOS = "Windows"
	case "linux":
		request.DeviceOS = "Linux"
	case "darwin":
		request.DeviceOS, request.DeviceModel = "macOS", "Mac"
	}
	if accountInfo {
		return share.SubscriptionAccountInfo(context.Background(), request)
	}
	return share.FetchSubscription(context.Background(), request)
}
