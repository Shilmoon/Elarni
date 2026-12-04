package xray

import "testing"

// A core whose tun stopped reading carried nothing while every app went on showing it connected.
// The failure is the core's that started the inbound: it is not running for the apps and takes
// no reload, but a late report of a core that was stopped leaves the one that replaced it alone.
func TestInboundFailureOnlyChangesItsOwnersHealth(t *testing.T) {
	// with a router and a tagged outbound, so that a core that runs takes it as a reload
	const config = `{"routing":{"rules":[]},"outbounds":[{"tag":"direct","protocol":"freedom"}]}`
	if err := RunXrayFromJSON(config); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = StopXray() })
	if !GetXrayState() {
		t.Fatal("a core that started is not running")
	}
	if err := ReloadRouting(config); err != nil {
		t.Fatal("a running core did not take a reload: ", err)
	}
	coreServerMu.Lock()
	first := coreServer
	coreServerMu.Unlock()
	first.ReportInboundFailure()
	if GetXrayState() {
		t.Fatal("a core with a failed inbound was reported running")
	}
	if ReloadRouting(config) == nil {
		t.Fatal("a core with a failed inbound took a reload")
	}
	if err := StopXray(); err != nil {
		t.Fatal(err)
	}
	if err := RunXrayFromJSON(config); err != nil {
		t.Fatal(err)
	}
	first.ReportInboundFailure()
	if !GetXrayState() {
		t.Fatal("a late failure of a stopped core marked the replacement down")
	}
}

// The apps show the Go heap of the running core; the counters come from runtime/metrics names,
// which read as empty when misspelled.
func TestRuntimeMetricsReportTheHeap(t *testing.T) {
	if err := RunXrayFromJSON(`{"outbounds":[{"protocol":"freedom"}]}`); err != nil {
		t.Fatal(err)
	}
	defer StopXray()
	metrics, err := GetRuntimeMetrics()
	if err != nil || metrics.HeapAllocBytes == 0 || metrics.HeapSysBytes < metrics.HeapAllocBytes {
		t.Fatalf("metrics %+v, %v", metrics, err)
	}
}
