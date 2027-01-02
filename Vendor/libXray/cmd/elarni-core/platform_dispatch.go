package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"time"

	libxray "github.com/xtls/libxray"
	"github.com/xtls/libxray/geo"
)

// pingEndpointRequest holds validated parameters for a direct TCP reachability probe.
type pingEndpointRequest struct {
	address netip.Addr
	port    int
	timeout time.Duration
}

// parsePingEndpointRequest validates the JSON payload shared by desktop pingEndpoint handlers.
func parsePingEndpointRequest(payload json.RawMessage) (pingEndpointRequest, error) {
	var request struct {
		Address string `json:"address"`
		Port    int    `json:"port"`
		Timeout int    `json:"timeout"`
	}
	if decodeStrictJSON(payload, &request) != nil {
		return pingEndpointRequest{}, errors.New("invalid_request")
	}
	if request.Port < 1 || request.Port > 65535 || request.Timeout < 1 || request.Timeout > 15 {
		return pingEndpointRequest{}, errors.New("invalid_request")
	}
	address, err := netip.ParseAddr(request.Address)
	if err != nil || address.IsUnspecified() || address.IsMulticast() {
		return pingEndpointRequest{}, errors.New("invalid_request")
	}
	return pingEndpointRequest{
		address: address,
		port:    request.Port,
		timeout: time.Duration(request.Timeout) * time.Second,
	}, nil
}

// desktopPlatform holds the OS-specific implementations behind the shared Windows/Linux
// helper dispatch. Optional hooks (such as pingICMP on Linux) remain nil where unsupported.
type desktopPlatform struct {
	assetRoot        func() (string, error)
	catalogRoot      func() (string, error)
	runVPN           func(json.RawMessage) (any, error)
	reloadVPN        func(json.RawMessage) (any, error)
	switchVPN        func(json.RawMessage) (any, error)
	stopVPN          func(json.RawMessage) (any, error)
	tunnelUp         func() bool
	controlVPN       func(string, json.RawMessage) (any, error)
	otherVPNNames    func() []string
	otherVPNs        func() []otherVPN
	staleVPNGuard    func() bool
	guardOwnerEnds   func() bool
	clearVPNGuard    func(json.RawMessage) (any, error)
	vpnServiceStatus func() any
	setVPNService    func(json.RawMessage) (any, error)
	bootBlocks       func() bool
	setBootBlock     func(json.RawMessage) (any, error)
	pingEndpoint     func(json.RawMessage) (any, error)
	pingICMP         func(json.RawMessage) (any, error)
	onPingLoaded     func(ctx context.Context, payload json.RawMessage, packetPath bool, assets map[string][]byte) (any, error, bool)
	acquireCatalog   func(root string) error
	catalogOperation func(root, method string, payload json.RawMessage) (any, error)
}

func (p desktopPlatform) resolveAssetRoot() (string, error) {
	root, err := p.assetRoot()
	if err != nil || root == "" {
		return "", errors.New("assets_unavailable")
	}
	return root, nil
}

func (p desktopPlatform) resolveCatalogRoot() (string, error) {
	root, err := p.catalogRoot()
	if err != nil || root == "" {
		return "", errors.New("storage_unavailable")
	}
	return root, nil
}

// dispatchDesktopRequest handles the helper methods shared by Windows and Linux while
// preserving each OS's root paths, method availability, and physical-probe hooks.
func dispatchDesktopRequest(p desktopPlatform, method string, payload json.RawMessage) (any, error, bool) {
	switch method {
	case "runVPN":
		data, err := p.runVPN(payload)
		return data, err, true
	case "reloadVPN":
		data, err := p.reloadVPN(payload)
		return data, err, true
	case "switchVPN":
		data, err := p.switchVPN(payload)
		return data, err, true
	case "stopVPN":
		data, err := p.stopVPN(payload)
		return data, err, true
	case "readPolicyGroups", "selectPolicyMember", "checkPolicyGroup",
		"reserveProbeStart", "releaseProbeStart", "readConnections", "readFailover":
		if p.tunnelUp != nil && p.tunnelUp() && p.controlVPN != nil {
			data, err := p.controlVPN(method, payload)
			return data, err, true
		}
		return nil, nil, false
	case "otherVPNNames":
		return map[string]any{"names": p.otherVPNNames()}, nil, true
	case "otherVPNs":
		return map[string]any{"vpns": p.otherVPNs()}, nil, true
	case "staleVPNGuard":
		reply := map[string]any{}
		var options struct {
			Quit bool `json:"quit"`
		}
		_ = json.Unmarshal(payload, &options)
		// Asked before stale: an owner that ends in between shows as stale, not as nothing at all.
		if options.Quit && p.guardOwnerEnds != nil {
			reply["wait"] = p.guardOwnerEnds()
		}
		reply["stale"] = p.staleVPNGuard()
		reply["bootBlocks"] = p.bootBlocks()
		return reply, nil, true
	case "clearVPNGuard":
		data, err := p.clearVPNGuard(payload)
		return data, err, true
	case "vpnServiceStatus":
		return p.vpnServiceStatus(), nil, true
	case "setVPNService":
		data, err := p.setVPNService(payload)
		return data, err, true
	case "setBootBlock":
		data, err := p.setBootBlock(payload)
		return data, err, true
	case "pingICMP":
		if p.pingICMP == nil {
			return nil, nil, false
		}
		data, err := p.pingICMP(payload)
		return data, err, true
	case "pingEndpoint":
		data, err := p.pingEndpoint(payload)
		return data, err, true
	case "retireRoutingAssets":
		var request struct {
			Keep []string `json:"keep"`
		}
		if json.Unmarshal(payload, &request) != nil {
			return nil, errors.New("invalid_assets"), true
		}
		root, err := p.resolveAssetRoot()
		if err != nil {
			return nil, err, true
		}
		// The interface names originals of revisions prepared before it read them.
		return map[string]any{"root": root}, geo.Retire(root, request.Keep, false), true
	case "prepareRoutingAssets":
		root, err := p.resolveAssetRoot()
		if err != nil {
			return nil, err, true
		}
		data, err := prepareHelperAssets(root, payload)
		return data, err, true
	case "runXrayFromJson", "ping", "validateConfig", "profileHostMappings":
		var request struct {
			AssetRevision string `json:"assetRevision"`
			PacketPath    bool   `json:"packetPath"`
		}
		if json.Unmarshal(payload, &request) != nil {
			return nil, errors.New("invalid_assets"), true
		}
		root, err := p.resolveAssetRoot()
		if err != nil {
			return nil, err, true
		}
		assets, err := readAssets(root, request.AssetRevision)
		if err != nil {
			return nil, err, true
		}
		// readAssets verified the files in this process.
		useAssets(assets)
		if method == "ping" && p.onPingLoaded != nil {
			if data, err, handled := p.onPingLoaded(context.Background(), payload, request.PacketPath, assets); handled {
				return data, err, true
			}
		}
		return nil, nil, false
	case "servePings":
		var request struct {
			AssetRevision string `json:"assetRevision"`
		}
		if json.Unmarshal(payload, &request) != nil {
			return nil, errors.New("invalid_assets"), true
		}
		root, err := p.resolveAssetRoot()
		if err != nil {
			return nil, err, true
		}
		assets, err := readAssets(root, request.AssetRevision)
		if err != nil {
			return nil, err, true
		}
		// Every test of this process reads the files of one revision: the reader is the process's own.
		useAssets(assets)
		return pingServer(func(ctx context.Context, payload json.RawMessage) string {
			if p.onPingLoaded != nil {
				if data, err, handled := p.onPingLoaded(ctx, payload, false, assets); handled {
					return nativeResponse(data, err)
				}
			}
			return pingReply(libxray.InvokePing(ctx, payload))
		}), nil, true
	case "acquireCatalog":
		root, err := p.resolveCatalogRoot()
		if err != nil {
			return nil, err, true
		}
		return map[string]any{}, p.acquireCatalog(root), true
	case "loadCatalog", "saveCatalog", "setAsideCatalog":
		root, err := p.resolveCatalogRoot()
		if err != nil {
			return nil, err, true
		}
		data, err := p.catalogOperation(root, method, payload)
		return data, err, true
	}
	return nil, nil, false
}
