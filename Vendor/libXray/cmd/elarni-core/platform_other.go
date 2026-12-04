//go:build !windows && !linux

package main

import (
	"encoding/json"
	"errors"
	"os"
	"runtime"

	"github.com/xtls/libxray/xray"
)

func deviceVersion() string { return runtime.GOOS }

func recordingDirectories() []string { return []string{userRecordingDirectory()} }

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
	return nil, nil, false
}
