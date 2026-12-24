package conf

import (
	"encoding/json"
	"testing"

	"github.com/xtls/xray-core/transport/internet/finalmask/udphop"
	"google.golang.org/protobuf/proto"
)

func TestUDPHopKeepsItsPortsAsRanges(t *testing.T) {
	var hop UDPHop
	if err := json.Unmarshal([]byte(`{"mode": "intervalRemote", "remotePorts": "443,1024-65535"}`), &hop); err != nil {
		t.Fatal(err)
	}
	built, err := hop.Build()
	if err != nil {
		t.Fatal(err)
	}
	if size := proto.Size(built); size > 64 {
		t.Errorf("two ranges take %d bytes", size)
	}
	if ports := built.(*udphop.Config).RemotePorts.Ports(); len(ports) != 1+65535-1024+1 || ports[0] != 443 || ports[1] != 1024 {
		t.Errorf("%d ports", len(ports))
	}
}
