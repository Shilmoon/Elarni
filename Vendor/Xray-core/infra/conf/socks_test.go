package conf_test

import (
	"encoding/json"
	"testing"

	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/socks"
)

// The app turns on udpSocketFlows for the SOCKS inbound of the Apple packet bridge; any other SOCKS inbound
// keeps serving its UDP associations as before.
func TestSocksInboundUDPSocketFlows(t *testing.T) {
	for settings, want := range map[string]bool{
		`{"udp": true, "udpSocketFlows": true}`: true,
		`{"udp": true}`:                         false,
	} {
		t.Run(settings, func(t *testing.T) {
			var config conf.SocksServerConfig
			if err := json.Unmarshal([]byte(settings), &config); err != nil {
				t.Fatal(err)
			}
			built, err := config.Build()
			if err != nil {
				t.Fatal(err)
			}
			server := built.(*socks.ServerConfig)
			if !server.UdpEnabled || server.UdpSocketFlows != want {
				t.Fatalf("udpEnabled %t, udpSocketFlows %t, want true, %t", server.UdpEnabled, server.UdpSocketFlows, want)
			}
		})
	}
}
