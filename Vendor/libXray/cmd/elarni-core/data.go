package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/xtls/libxray/share"
	"github.com/xtls/libxray/xray"
	"github.com/xtls/xray-core/core"
)

func dataRequest(method string, payload json.RawMessage) (any, error, bool) {
	switch method {
	case "xrayVersion":
		return map[string]string{"version": xray.XrayVersion()}, nil, true
	case "validateConfig":
		var request struct {
			ConfigJSON string `json:"configJSON"`
		}
		if json.Unmarshal(payload, &request) != nil || request.ConfigJSON == "" {
			return nil, errors.New("invalid_configuration"), true
		}
		if err := share.ValidateClientFileAccess([]byte(request.ConfigJSON)); err != nil {
			return nil, errors.New("invalid_configuration"), true
		}
		// Build only, in this disposable process: config loading can set global
		// environment variables. Never instantiate a core, bind ports or open TUN.
		if _, err := core.LoadConfig("json", bytes.NewReader([]byte(request.ConfigJSON))); err != nil {
			return nil, errors.New("invalid_configuration"), true
		}
		return map[string]bool{"valid": true}, nil, true
	case "decodeQRImage":
		var request struct {
			Image string `json:"image"`
		}
		if json.Unmarshal(payload, &request) != nil || len(request.Image) > 12*1024*1024 {
			return nil, errors.New("invalid_qr_image"), true
		}
		data, err := base64.StdEncoding.DecodeString(request.Image)
		if err != nil || len(data) > share.MaxQRImageBytes {
			return nil, errors.New("invalid_qr_image"), true
		}
		text, err := share.DecodeQRImage(data)
		return map[string]any{"text": text}, err, true
	case "lookupHost":
		var request struct {
			Host string `json:"host"`
		}
		if json.Unmarshal(payload, &request) != nil || request.Host == "" || len(request.Host) > 253 {
			return nil, errors.New("invalid_request"), true
		}
		// The bound the app's own lookup had.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		addresses, err := share.LookupHost(ctx, request.Host)
		if err != nil || len(addresses) == 0 {
			return nil, errors.New("dns_failed"), true
		}
		return map[string]any{"addresses": addresses}, nil, true
	case "fetchSubscription", "subscriptionAccountInfo":
		var request fetchRequest
		if json.Unmarshal(payload, &request) != nil {
			return nil, errors.New("invalid_target"), true
		}
		data, err := fetchFeed(request, method == "subscriptionAccountInfo")
		return data, err, true
	}
	return nil, nil, false
}
