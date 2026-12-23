//go:build (darwin && !ios) || windows || (linux && !android)

package router

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	gonet "net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	routingsession "github.com/xtls/xray-core/features/routing/session"
)

// serveConnections accepts and drains connections until the listener closes, as a local proxy
// serves its port.
func serveConnections(listener gonet.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			_, _ = io.Copy(io.Discard, conn)
			conn.Close()
		}()
	}
}

// The helper process is a local proxy: it serves a port on ELARNI_OWN_PROXY_SERVER and opens one
// connection of its own to ELARNI_OWN_PROXY_DIAL, then prints both addresses and waits for its
// stdin to close.
func TestOwnProxyHelperProcess(t *testing.T) {
	ip := os.Getenv("ELARNI_OWN_PROXY_SERVER")
	if ip == "" {
		return
	}
	listener, err := gonet.Listen("tcp", gonet.JoinHostPort(ip, "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go serveConnections(listener)
	own, err := gonet.Dial("tcp", os.Getenv("ELARNI_OWN_PROXY_DIAL"))
	if err != nil {
		t.Fatal(err)
	}
	defer own.Close()
	if err := json.NewEncoder(os.Stdout).Encode([]string{listener.Addr().String(), own.LocalAddr().String()}); err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
}

// patientProbe is the product's probe with more time than its 100 ms: a busy machine can take longer to accept the
// connection or to name its owner. The router then asks again a second later, but a test asks once.
func patientProbe(server net.Destination) (proxyProgram, bool) {
	return proxyServerProgram(server, 5*time.Second, 5*time.Second)
}

// The real probe connects to a loopback port and asks this system's process finder who accepted the
// connection: a proxy in another process, or this process itself. The router then skips the rule
// that sends that proxy's own connection back to it.
func TestTheProbeFindsTheProgramServingALoopbackPort(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"127.0.0.1", "::1"} {
		t.Run(ip+" served by another process", func(t *testing.T) {
			target, err := gonet.Listen("tcp", gonet.JoinHostPort(ip, "0"))
			if err != nil {
				t.Fatal(err)
			}
			defer target.Close()
			go serveConnections(target)

			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, executable, "-test.run=^TestOwnProxyHelperProcess$")
			cmd.Env = append(os.Environ(), "ELARNI_OWN_PROXY_SERVER="+ip, "ELARNI_OWN_PROXY_DIAL="+target.Addr().String())
			cmd.Stderr = os.Stderr
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			in, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { in.Close(); cancel(); _ = cmd.Wait() }()
			var addresses []string
			if err := json.NewDecoder(bufio.NewReader(out)).Decode(&addresses); err != nil || len(addresses) != 2 {
				t.Fatalf("the helper's addresses: %v, %v", addresses, err)
			}
			served, err := gonet.ResolveTCPAddr("tcp", addresses[0])
			common.Must(err)
			own, err := gonet.ResolveTCPAddr("tcp", addresses[1])
			common.Must(err)
			server := net.DestinationFromAddr(served)

			program, found := patientProbe(server)
			if !found || program.pid != cmd.Process.Pid || !strings.EqualFold(filepath.Base(filepath.FromSlash(program.path)), filepath.Base(executable)) {
				t.Fatalf("%s served by %+v (found %t), want pid %d of %s", server, program, found, cmd.Process.Pid, executable)
			}

			// The helper's own connection, routed by a rule that lists it and sends it to its own port.
			handlers := ownProxyHandlers()
			handlers["local-proxy"] = testHandler{tag: "local-proxy", server: server, loopback: true}
			name := strings.TrimSuffix(filepath.Base(executable), ".exe")
			r := new(Router)
			common.Must(r.Init(context.Background(), &Config{Rule: []*RoutingRule{
				{Process: []string{name}, TargetTag: toTag("local-proxy")},
				{Networks: allNetworks, TargetTag: toTag("unlisted")},
			}}, &countingDNS{}, handlers, nil))
			defer r.Close()
			r.ownProxies.serves = patientProbe
			dialed := net.DestinationFromAddr(target.Addr())
			route, err := r.PickRoute(&routingsession.Context{
				Inbound:  &session.Inbound{Source: net.DestinationFromAddr(own)},
				Outbound: &session.Outbound{Target: dialed, OriginalTarget: dialed},
			})
			if err != nil || route.GetOutboundTag() != "unlisted" {
				t.Fatalf("the proxy's own connection routed to %v (%v), want unlisted", route, err)
			}
		})
		t.Run(ip+" served by this process", func(t *testing.T) {
			listener, err := gonet.Listen("tcp", gonet.JoinHostPort(ip, "0"))
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			go serveConnections(listener)
			server := net.DestinationFromAddr(listener.Addr())
			program, found := patientProbe(server)
			if !found || program.pid != os.Getpid() {
				t.Fatalf("%s served by %+v (found %t), want this process, pid %d", server, program, found, os.Getpid())
			}
		})
	}
	t.Run("a port nobody serves", func(t *testing.T) {
		listener, err := gonet.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		server := net.DestinationFromAddr(listener.Addr())
		listener.Close()
		if program, found := proxyServerProgram(server, proxyProbeDial, proxyProbeSettle); found {
			t.Fatalf("a closed port served by %+v", program)
		}
	})
}
