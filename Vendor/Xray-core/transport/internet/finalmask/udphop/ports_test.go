package udphop

import (
	"testing"

	"github.com/xtls/xray-core/common/net"
)

func TestHopPortsPickEveryPortOfTheirRanges(t *testing.T) {
	ports := newHopPorts(&net.PortList{Range: []*net.PortRange{
		{From: 443, To: 443}, {From: 20000, To: 20003}, {From: 9, To: 8}, {From: 65534, To: 65535},
	}})
	if ports.count != 7 {
		t.Fatalf("%d ports, want 7", ports.count)
	}
	got := map[net.Port]int{}
	for range 7000 {
		got[ports.pick()]++
	}
	for _, port := range []net.Port{443, 20000, 20001, 20002, 20003, 65534, 65535} {
		if got[port] < 700 {
			t.Errorf("port %d picked %d times of 7000", port, got[port])
		}
	}
	if len(got) != 7 {
		t.Errorf("picked %v", got)
	}
	if all := newHopPorts(&net.PortList{Range: []*net.PortRange{{From: 0, To: 65535}}}); all.count != 65536 {
		t.Errorf("the full range has %d ports", all.count)
	}
	for _, none := range []*net.PortList{nil, {}, {Range: []*net.PortRange{{From: 9, To: 8}}}} {
		if newHopPorts(none).count != 0 {
			t.Errorf("%v has ports", none)
		}
	}
}
