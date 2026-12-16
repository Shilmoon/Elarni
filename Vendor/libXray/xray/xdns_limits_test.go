package xray

import (
	"testing"
	"time"

	"github.com/xtls/xray-core/transport/internet/finalmask/xdns"
)

// The XDNS account of the process, which the main core and the probe cores share, starts with the limits of
// the platform: a phone gets half the clients of a desktop and the same question budget.
func TestXDNSDefaultLimitsByPlatform(t *testing.T) {
	for _, tc := range []struct {
		mobile  bool
		clients int
	}{{true, 4}, {false, 8}} {
		want := xdns.Limits{Rate: 100, Burst: 1, EndpointRate: 100, EndpointBurst: 1, InFlight: 128, EndpointInFlight: 64, Clients: tc.clients, MaxWait: time.Second}
		if got := xdns.DefaultLimits(tc.mobile); got != want {
			t.Errorf("mobile %v: default limits %+v, want %+v", tc.mobile, got, want)
		}
	}
}
