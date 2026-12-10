package main

import (
	"context"
	"runtime"
	"time"

	"github.com/xtls/libxray/share"
)

type fetchRequest = share.SubscriptionFetchRequest

// fetchFeed fetches a subscription's feed, or its 3x-ui account page when accountInfo is set.
func fetchFeed(request fetchRequest, accountInfo bool) (any, error) {
	if request.DeviceOS == "" {
		request.DeviceOS = runtime.GOOS
		switch runtime.GOOS {
		case "windows":
			request.DeviceOS = "Windows"
		case "linux":
			request.DeviceOS = "Linux"
		case "darwin":
			request.DeviceOS = "macOS"
		}
	}
	if request.DeviceVersion == "" {
		request.DeviceVersion = deviceVersion()
	}
	if request.DeviceModel == "" {
		if runtime.GOOS == "darwin" {
			request.DeviceModel = "Mac"
		} else {
			request.DeviceModel = "PC"
		}
	}
	if accountInfo {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		return share.SubscriptionAccountInfo(ctx, request)
	}
	return share.FetchSubscription(context.Background(), request)
}
