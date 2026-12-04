package main

import (
	"encoding/json"
	"testing"
	"time"
)

// The Linux probe service gave every request fixed deadlines sized for one 15 s request; a
// sampled probe's warm-up and samples keep the timeout each, so its deadlines grow by them.
func TestLinuxProbeDeadlinesGrowWithSamples(t *testing.T) {
	for _, test := range []struct {
		payload                string
		socket, service, child time.Duration
	}{
		{`{"timeout":5}`, 22 * time.Second, 25 * time.Second, 20 * time.Second},
		{`{"timeout":15,"samples":0}`, 22 * time.Second, 25 * time.Second, 20 * time.Second},
		{`{"timeout":5,"samples":3}`, 37 * time.Second, 40 * time.Second, 35 * time.Second},
		{`{"timeout":15,"samples":5}`, 97 * time.Second, 100 * time.Second, 95 * time.Second},
		// Transfer checks take no samples, and a request the core refuses gets no more time.
		{`{"timeout":5,"samples":3,"transfer":true}`, 22 * time.Second, 25 * time.Second, 20 * time.Second},
		{`{"timeout":5,"samples":9}`, 22 * time.Second, 25 * time.Second, 20 * time.Second},
		{`{"timeout":40,"samples":3}`, 22 * time.Second, 25 * time.Second, 20 * time.Second},
		{`not json`, 22 * time.Second, 25 * time.Second, 20 * time.Second},
	} {
		socket, service, child := linuxProbeDeadlines(json.RawMessage(test.payload))
		if socket != test.socket || service != test.service || child != test.child {
			t.Errorf("%s: deadlines %v %v %v, want %v %v %v", test.payload, socket, service, child, test.socket, test.service, test.child)
		}
		if !(child < socket && socket < service) {
			t.Errorf("%s: the child must end before the client stops waiting, and the client before the service", test.payload)
		}
	}
}
