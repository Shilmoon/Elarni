package xray

import (
	"crypto/sha256"
	"encoding/hex"
	"sync/atomic"
	"testing"
	"time"
)

// Over a slow line that loses packets one probe may miss its limit though the server works. A server whose part of the
// handshake came is asked once more before the traffic leaves it, and a slow request keeps its connection. One that only
// takes connections, as a hung server does or a censor for it, is left at once, and so is one that misses the limit twice.
func TestFailoverAsksAServerThatSpokeOnceMore(t *testing.T) {
	for name, test := range map[string]struct {
		handshake bool
		late      int32 // how many probes of a miss their limit
		active    string
		asked     int32
	}{
		"spoke, late once":  {true, 1, "a", 2},
		"spoke, late twice": {true, 2, "b", 2},
		"said nothing":      {false, 1, "b", 1},
	} {
		t.Run(name, func(t *testing.T) {
			a, b := newFailoverServer(t, "a"), newFailoverServer(t, "b")
			outbound := redirectTo("a", a.address)
			if test.handshake {
				certificate, _ := reserveCertificate(t)
				a.tls = certificate
				pin := sha256.Sum256(certificate.Certificates[0].Certificate[0])
				outbound["streamSettings"] = map[string]any{"security": "tls",
					"tlsSettings": map[string]any{"serverName": "probe.test", "pinnedPeerCertSha256": hex.EncodeToString(pin[:])}}
			}
			timings := testFailoverTimings()
			timings.probe, timings.hedge = time.Second, 0
			var asked atomic.Int32
			timings.onDialStart = func(tag string, _ time.Time, _ time.Duration) {
				if tag != "a" {
					return
				}
				a.delay.Store(0)
				if asked.Add(1) <= test.late {
					a.delay.Store(int64(time.Minute))
				}
			}
			runFailoverOutbounds(t, outbound, redirectTo("b", b.address))
			spec := FailoverSpec{Balancer: "elarni-failover", Members: []string{"a", "b"}, Targets: []FailoverTarget{{URL: "http://probe.test/204"}}}
			f := detachedFailover(t, spec, timings)
			if outcome := f.confirm(t.Context()); outcome.IsFailureEvidence() {
				f.round(t.Context(), "silent", time.Now())
			}
			if active := f.members[f.active].tag; active != test.active || asked.Load() != test.asked {
				t.Fatalf("the traffic goes to %s after %d probes of a", active, asked.Load())
			}
		})
	}
}
