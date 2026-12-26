// Package coretest runs whole cores in tests (Elarni).
package coretest

import (
	"math/rand/v2"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
)

// givenPorts are the ports FreePort returned: tests that run at once would share one that is given twice.
var givenPorts sync.Map

// FreePort picks a port below the ephemeral ranges (Linux 32768 and up, Windows and macOS 49152 and
// up), free for TCP and UDP: a port the system handed out and this test freed could go to another test
// process's outgoing connection before the core binds it ("bind: address already in use" under CI load,
// 2026-12-04).
func FreePort(t testing.TB) int {
	t.Helper()
	for range 64 {
		port := 20000 + rand.IntN(12000)
		address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		tcp, err := net.Listen("tcp", address)
		if err != nil {
			continue
		}
		udp, err := net.ListenPacket("udp", address)
		tcp.Close()
		if err != nil {
			continue
		}
		udp.Close()
		if _, given := givenPorts.LoadOrStore(port, true); !given {
			return port
		}
	}
	t.Fatal("no free port below the ephemeral range")
	return 0
}

// Start runs a core with this JSON config until the test ends. The test imports the features that it names.
func Start(t testing.TB, config string) *core.Instance {
	t.Helper()
	parsed, err := serial.LoadJSONConfig(strings.NewReader(config))
	if err != nil {
		t.Fatal(err)
	}
	instance, err := core.New(parsed)
	if err != nil {
		t.Fatal(err)
	}
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { instance.Close() })
	return instance
}
