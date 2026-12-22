//go:build (linux && !android) || windows

package xray

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
)

// The running core's tun outlives a switch: it keeps its addresses and routes at every moment of it, and the new
// core reads what the system sends into it; a refused switch leaves the old core reading it. A switch whose new
// core does not start closes it, whether that core failed before its tun inbound took the device or after; the
// next start makes it again. It makes a real tun, a Wintun session on Windows: on Linux it needs root and a
// network namespace of its own, as a container is, on Windows an elevated process with wintun.dll beside it.
func TestSwitchKeepsTheTun(t *testing.T) {
	if !mayMakeTun() {
		t.Skip("making a tun needs root and /dev/net/tun, or on Windows an elevated process with wintun.dll beside it")
	}
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	const device = "elarnisw0"
	const tun = `"protocol":"tun","settings":{"name":"` + device + `","mtu":1500,"gateway":["10.255.0.1/30"],"autoSystemRoutingTable":["198.51.100.0/24"],"autoOutboundsInterface":""}`
	socks := fmt.Sprintf(`"listen":"127.0.0.1","port":%d,"protocol":"socks"`, taken.Addr().(*net.TCPAddr).Port)
	config := func(inbounds ...string) string {
		return `{"inbounds":[{` + strings.Join(inbounds, "},{") + `}],"outbounds":[{"tag":"block","protocol":"blackhole"}]}`
	}
	running := config(`"tag":"tun",` + tun)
	index := func() int {
		if iface, err := net.InterfaceByName(device); err == nil {
			return iface.Index
		}
		return 0
	}
	addressed := func() bool {
		iface, err := net.InterfaceByName(device)
		if err != nil {
			return false
		}
		addresses, _ := iface.Addrs()
		for _, address := range addresses {
			if strings.HasPrefix(address.String(), "10.255.0.1/") {
				return true
			}
		}
		return false
	}
	// reads tells whether the running core routes what the system sends to address through the tun
	reads := func(address string) {
		t.Helper()
		conn, err := net.Dial("udp", address+":9")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		d := runningCore().(*core.Instance).GetFeature(routing.DispatcherType()).(*dispatcher.DefaultDispatcher)
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			_, _ = conn.Write([]byte("probe"))
			_, _, entries := d.RecentConnections(0)
			for _, entry := range entries {
				if entry.Host == address {
					return
				}
			}
		}
		t.Fatal("the running core did not read what was sent to ", address)
	}

	t.Cleanup(func() { _ = StopXray() })
	if err := RunXrayFromJSON(running); err != nil {
		t.Fatal(err)
	}
	made := index()
	reads("198.51.100.1")
	if err := SwitchXrayFromJSON(`{"outbounds":[{"protocol":"nonesuch"}]}`, nil); !errors.Is(err, ErrRestartNeeded) {
		t.Fatal("a configuration that does not load: ", err)
	}
	reads("198.51.100.2")
	// a tun that is closed and made again is without its address meanwhile, and then nothing is routed into it
	var bare atomic.Bool
	switched := make(chan struct{})
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		for {
			if !addressed() {
				bare.Store(true)
			}
			select {
			case <-switched:
				return
			default:
			}
		}
	}()
	err = SwitchXrayFromJSON(running, nil)
	close(switched)
	<-watched
	if err != nil {
		t.Fatal(err)
	}
	if index() != made || bare.Load() {
		t.Fatal("the switch made the tun anew, or it was without its address meanwhile: ", bare.Load())
	}
	reads("198.51.100.3")

	for name, failing := range map[string]string{
		// the tagged inbounds start first
		"before the tun inbound": config(`"tag":"socks",`+socks, tun),
		"after the tun inbound":  config(`"tag":"tun",`+tun, socks),
	} {
		if err := SwitchXrayFromJSON(failing, nil); err == nil || errors.Is(err, ErrRestartNeeded) {
			t.Fatal(name, ": ", err)
		}
		if runningCore() != (*core.Instance)(nil) {
			t.Fatal(name, ": a core runs")
		}
		// Linux removes the device; Windows keeps the adapter for the next start, without session or address
		for deadline := time.Now().Add(5 * time.Second); addressed() || tunIsRemoved && index() != 0; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal(name, ": the tun is still there")
			}
		}
		if err := RunXrayFromJSON(running); err != nil {
			t.Fatal(name, ": no start after the failed switch: ", err)
		}
		reads("198.51.100.4")
	}
}
