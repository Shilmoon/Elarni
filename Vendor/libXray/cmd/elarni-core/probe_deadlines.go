package main

import (
	"encoding/json"
	"time"

	"github.com/xtls/libxray/nodep"
)

// linuxProbeDeadlines are how long the desktop core waits on the Linux probe service's socket, how
// long the service keeps the connection, and how long the probe child runs. The fixed parts cover
// one request of up to 15 s with the child's start and the service's queue; a sampled probe adds
// the time its samples may take beyond that request (nodep.ProbeLimit). A payload the core would
// refuse, a transfer check or a TCP probe gets the fixed parts.
func linuxProbeDeadlines(payload json.RawMessage) (socket, service, child time.Duration) {
	var request struct {
		Timeout  int    `json:"timeout"`
		Samples  int    `json:"samples"`
		Mode     string `json:"mode"`
		Transfer bool   `json:"transfer"`
	}
	extra := time.Duration(0)
	if json.Unmarshal(payload, &request) == nil && !request.Transfer &&
		request.Timeout >= 1 && request.Timeout <= 15 && request.Samples >= 0 && request.Samples <= 5 {
		extra = nodep.ProbeLimit(request.Timeout, request.Samples, request.Mode) - time.Duration(request.Timeout)*time.Second
	}
	return 22*time.Second + extra, 25*time.Second + extra, 20*time.Second + extra
}
