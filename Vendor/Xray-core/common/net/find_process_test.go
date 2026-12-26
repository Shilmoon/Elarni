//go:build (darwin && !ios) || windows || (linux && !android)

package net_test

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/router"
	routingsession "github.com/xtls/xray-core/app/router/session"
	"github.com/xtls/xray-core/common/geodata"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

type processTestDNS struct{ dns.Client }

func (processTestDNS) LookupIP(context.Context, string, dns.IPOption) ([]xnet.IP, uint32, error) {
	return []xnet.IP{xnet.ParseIP("192.0.2.123")}, 60, nil
}

// The child keeps its TCP and UDP sockets open while the parent attributes them.
// This exercises foreign-process lookup without installing or starting a VPN.
func TestFindProcessChild(t *testing.T) {
	address := os.Getenv("ELARNI_PROCESS_FIXTURE")
	if address == "" {
		return
	}
	tcp, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	udp, err := net.Dial("udp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	if _, err := udp.Write([]byte("fixture")); err != nil {
		t.Fatal(err)
	}
	if err := json.NewEncoder(os.Stdout).Encode([]string{tcp.LocalAddr().String(), udp.LocalAddr().String()}); err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
}

func TestFindProcessAttributesForeignTCPAndUDP(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "::1"} {
		t.Run(ip, func(t *testing.T) {
			listener, udp := tcpAndUDPOnOnePort(t, ip)
			defer listener.Close()
			defer udp.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			executable, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(ctx, executable, "-test.run=^TestFindProcessChild$")
			cmd.Env = append(os.Environ(), "ELARNI_PROCESS_FIXTURE="+listener.Addr().String())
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
			defer func() { in.Close(); cancel(); cmd.Wait() }()
			var sources []string
			if err := json.NewDecoder(out).Decode(&sources); err != nil {
				t.Fatal(err)
			}
			if len(sources) != 2 {
				t.Fatal("missing fixture sockets")
			}
			for index, network := range []string{"tcp", "udp"} {
				source, err := net.ResolveTCPAddr("tcp", sources[index])
				if err != nil {
					t.Fatal(err)
				}
				pid, name, path, err := xnet.FindProcess(network, source.IP.String(), uint16(source.Port), ip, uint16(listener.Addr().(*net.TCPAddr).Port))
				if err != nil {
					t.Fatalf("%s attribution: %v", network, err)
				}
				expected := filepath.Base(executable)
				if runtime.GOOS == "windows" {
					expected = strings.TrimSuffix(expected, ".exe")
				}
				if pid != cmd.Process.Pid || name != expected || !filepath.IsAbs(filepath.FromSlash(path)) {
					t.Fatalf("%s attributed to pid=%d name=%s; expected pid=%d name=%s", network, pid, name, cmd.Process.Pid, expected)
				}
				// Sniffing/FakeDNS and IPOnDemand must not replace the OS socket's
				// remote endpoint with a freshly resolved address during lookup.
				original := xnet.DestinationFromAddr(listener.Addr())
				origin := xnet.DestinationFromAddr(source)
				if network == "udp" {
					original.Network, origin.Network = xnet.Network_UDP, xnet.Network_UDP
				}
				target := original
				target.Address = xnet.DomainAddress("sniffed.example")
				routingContext := &routingsession.Context{
					Inbound:  &session.Inbound{Source: origin},
					Outbound: &session.Outbound{Target: target, OriginalTarget: original},
				}
				// The rule's address is the one the lookup gives, so the process is asked after it.
				resolved, err := geodata.ParseIPRules([]string{"192.0.2.123"})
				if err != nil {
					t.Fatal(err)
				}
				rules := new(router.Router)
				if err := rules.Init(context.Background(), &router.Config{DomainStrategy: router.Config_IpOnDemand, Rule: []*router.RoutingRule{
					{Ip: resolved, Process: []string{path}, TargetTag: &router.RoutingRule_Tag{Tag: "child"}},
				}}, processTestDNS{}, nil, nil); err != nil {
					t.Fatal(err)
				}
				if route, err := rules.PickRoute(routingContext); err != nil || route.GetOutboundTag() != "child" {
					t.Fatalf("%s sniffing/DNS lost the originating process: %v", network, err)
				}
				if !router.NewProcessNameMatcher([]string{path}).Apply(routingContext) {
					t.Fatalf("%s sniffing lost the originating process", network)
				}
			}
		})
	}
}

// tcpAndUDPOnOnePort listens on one port number for both: the child dials both
// at the listener's address. The system picks a port for one protocol without a
// look at the other: another process may hold it there (seen on macOS CI), and
// Windows, which hands ports out one after the other, reserves them for UDP in
// blocks of 100. So the two take turns to pick the port.
func tcpAndUDPOnOnePort(t *testing.T, ip string) (net.Listener, net.PacketConn) {
	t.Helper()
	free := net.JoinHostPort(ip, "0")
	var err error
	for try := range 20 {
		var listener net.Listener
		var udp net.PacketConn
		if try%2 == 0 {
			if listener, err = net.Listen("tcp", free); err != nil {
				t.Fatal(err)
			}
			if udp, err = net.ListenPacket("udp", listener.Addr().String()); err == nil {
				return listener, udp
			}
			listener.Close()
		} else {
			if udp, err = net.ListenPacket("udp", free); err != nil {
				t.Fatal(err)
			}
			if listener, err = net.Listen("tcp", udp.LocalAddr().String()); err == nil {
				return listener, udp
			}
			udp.Close()
		}
	}
	t.Fatalf("no port number free for both TCP and UDP: %v", err)
	return nil, nil
}

// An IPv6 socket can connect to an IPv4 address (IPV6_V6ONLY off, as Java and Go
// sockets bound to [::] are). The TUN sees an IPv4 flow, while Linux lists the socket
// only in its IPv6 tables, with the address mapped into IPv6.
func TestFindProcessOfADualStackSocket(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	server, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	target, udpTarget := listener.Addr().(*net.TCPAddr), server.LocalAddr().(*net.UDPAddr)
	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv6zero}}
	tcp, err := dialer.Dial("tcp", target.String())
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	client, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv6zero})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.WriteTo([]byte("dual"), udpTarget); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		network        string
		source, target int
	}{
		{"tcp", tcp.LocalAddr().(*net.TCPAddr).Port, target.Port},
		{"udp", client.LocalAddr().(*net.UDPAddr).Port, udpTarget.Port},
	} {
		pid, _, _, err := xnet.FindProcess(c.network, "127.0.0.1", uint16(c.source), "127.0.0.1", uint16(c.target))
		if err != nil || pid != os.Getpid() {
			t.Errorf("%s from a dual-stack socket: pid %d, %v; want %d", c.network, pid, err, os.Getpid())
		}
	}
}
