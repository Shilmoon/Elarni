package xray

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/xtls/libxray/share"
)

// DecodeEmptyPayload accepts an absent, null or empty-object payload of a method without arguments.
func DecodeEmptyPayload(payload json.RawMessage, method string) error {
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if len(trimmed) <= 1024 {
		if val, err := share.DecodeStrictJSONNumbers(trimmed); err != nil {
			return fmt.Errorf("%w: invalid JSON payload", ErrPolicyInvalid)
		} else if obj, ok := val.(map[string]any); ok && len(obj) == 0 {
			return nil
		}
	}
	return fmt.Errorf("%w: %s accepts no payload fields", ErrPolicyInvalid, method)
}

// RunPolicyCommand answers one live policy or probe-start command of the running core, for every host. known is false
// for any other method.
func RunPolicyCommand(method string, payload json.RawMessage) (reply any, err error, known bool) {
	switch method {
	case "readPolicyGroups":
		if err = DecodeEmptyPayload(payload, method); err == nil {
			reply, err = answer(ReadPolicyGroups())
		}
	case "selectPolicyMember":
		reply, err = runDecoded(payload, DecodePolicySelectRequest, SelectPolicyMember)
	case "checkPolicyGroup":
		reply, err = runDecoded(payload, DecodePolicyCheckRequest, CheckPolicyGroup)
	case "reserveProbeStart":
		reply, err = runDecoded(payload, DecodeProbeReserveRequest, func(req ProbeReserveRequest) (ProbeReserveResponse, error) {
			ctx, cancel := context.WithTimeout(context.Background(), MaxExternalQueueWait+2*time.Second)
			defer cancel()
			return ReserveProbeStart(ctx, req)
		})
	case "releaseProbeStart":
		reply, err = runDecoded(payload, DecodeProbeReleaseRequest, ReleaseProbeStart)
	default:
		return nil, nil, false
	}
	return reply, err, true
}

func runDecoded[Q, A any](payload json.RawMessage, decode func(json.RawMessage) (Q, error), run func(Q) (A, error)) (any, error) {
	request, err := decode(payload)
	if err != nil {
		return nil, err
	}
	return answer(run(request))
}

// answer leaves no partial reply beside an error.
func answer[A any](reply A, err error) (any, error) {
	if err != nil {
		return nil, err
	}
	return reply, nil
}
