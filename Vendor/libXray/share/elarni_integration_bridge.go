//go:build (darwin || android) && elarni_integration

package share

// On macOS the Rust library comes from CGO_LDFLAGS (scripts/check-live-tunnel): Go 1.27.4 and
// later refuse a static library with LTO sections that a "#cgo LDFLAGS" line names.

/*
#cgo CFLAGS: -I${SRCDIR}/../../../include
#cgo darwin LDFLAGS: -lSystem -lc -lm
#cgo android,arm64 LDFLAGS: -L${SRCDIR}/../../../.build/android-native/jniLibs/arm64-v8a
#cgo android,amd64 LDFLAGS: -L${SRCDIR}/../../../.build/android-native/jniLibs/x86_64
#cgo android LDFLAGS: -lelarni_domain -llog -ldl -lm
#include "elarni_ffi.h"
*/
import "C"

import (
	"encoding/json"
	"fmt"
	"unsafe"
)

func compileElarniOutboundFFI(outbound json.RawMessage) ([]byte, error) {
	return compileElarniFFI("compileOutbound", map[string]any{
		"outbound": outbound,
		"routes": map[string]any{
			"rules":          []any{},
			"dnsServers":     []string{"198.18.0.1"},
			"staticHosts":    map[string]any{},
			"fallbackAction": "proxy",
		},
		"socksPort": 1080,
	})
}

func compileElarniProfileFFI(profile json.RawMessage, socksPort int) ([]byte, error) {
	return compileElarniFFI("compileProfile", map[string]any{"profile": profile, "socksPort": socksPort})
}

func callElarniFFIRaw(operation string, payload map[string]any) ([]byte, error) {
	request, err := json.Marshal(map[string]any{"schemaVersion": 1, "operation": operation, "payload": payload})
	if err != nil {
		return nil, err
	}
	handle := C.elarni_handle_new()
	if handle == nil {
		return nil, fmt.Errorf("elarni handle allocation failed")
	}
	defer C.elarni_handle_free(handle)
	var output C.ElarniBuffer
	status := C.elarni_request(
		handle,
		(*C.uint8_t)(unsafe.Pointer(&request[0])),
		C.size_t(len(request)),
		&output,
	)
	defer C.elarni_buffer_free(output)
	if status != C.ELARNI_STATUS_OK || output.data == nil {
		body := ""
		if output.data != nil {
			body = string(C.GoBytes(unsafe.Pointer(output.data), C.int(output.len)))
		}
		return nil, fmt.Errorf("elarni %s failed with status %d: %s", operation, status, body)
	}
	return C.GoBytes(unsafe.Pointer(output.data), C.int(output.len)), nil
}

func compileElarniFFI(operation string, payload map[string]any) ([]byte, error) {
	responseData, err := callElarniFFIRaw(operation, payload)
	if err != nil {
		return nil, err
	}
	var response struct {
		Config string `json:"configUtf8"`
	}
	if err := json.Unmarshal(responseData, &response); err != nil {
		return nil, err
	}
	if response.Config == "" {
		return nil, fmt.Errorf("elarni returned an empty config")
	}
	return []byte(response.Config), nil
}
