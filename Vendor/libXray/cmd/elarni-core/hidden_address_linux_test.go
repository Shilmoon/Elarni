//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/xtls/libxray/share"
	"github.com/xtls/libxray/xray"
	"golang.org/x/sys/unix"
)

func TestLinuxHidingTablesPerFamily(t *testing.T) {
	network := linuxNetwork{Name: "rv0123456789ab"}
	for _, test := range []struct {
		noIPv6, arp bool
		want        []string
	}{
		{false, true, []string{"arp", "ip", "ip6"}},
		{false, false, []string{"ip", "ip6"}},
		{true, true, []string{"arp", "ip"}},
	} {
		network.NoIPv6 = test.noIPv6
		for _, rules := range []bool{true, false} {
			var added, left []string
			for _, line := range strings.Split(network.hiding(rules, test.arp), "\n") {
				words := strings.Fields(line)
				if len(words) < 4 || words[3] != network.Name {
					if line != "" {
						t.Fatalf("a line about something else: %q", line)
					}
					continue
				}
				switch words[0] + " " + words[1] {
				case "add table":
					left = append(left, words[2])
				case "delete table":
					left = left[:len(left)-1]
				case "add rule":
					if strings.HasSuffix(line, " drop") {
						added = append(added, words[2])
					}
				}
			}
			var want []string
			if rules {
				want = test.want
			}
			if !reflect.DeepEqual(added, want) || len(left) != len(want) {
				t.Errorf("no IPv6 %v, ARP %v, rules %v: rules in %q, tables left %q", test.noIPv6, test.arp, rules, added, left)
			}
		}
	}
}

// TestLinuxRealWorkerFixture is the worker itself, for the test below.
func TestLinuxRealWorkerFixture(t *testing.T) {
	if os.Getenv("ELARNI_LINUX_REAL_WORKER") == "" {
		return
	}
	output := os.Stdout
	os.Stdout = os.Stderr
	os.Exit(linuxWorker(context.Background(), os.Stdin, output))
}

// linuxNeighbor asks for the tunnel's addresses from its own namespace, as another computer on the
// local network: by ARP, and with a TCP connection it routes by way of this computer, which a host
// that has the address refuses. asked returns each way that got an answer.
type linuxNeighbor struct {
	namespace int
	link      string
	source    netip.Addr
}

func (neighbor linuxNeighbor) arp(target netip.Addr) (bool, error) {
	link, err := net.InterfaceByName(neighbor.link)
	if err != nil {
		return false, err
	}
	arp := uint16(unix.ETH_P_ARP<<8&0xff00 | unix.ETH_P_ARP>>8)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, int(arp))
	if err != nil {
		return false, err
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: arp, Ifindex: link.Index}); err != nil {
		return false, err
	}
	request := []byte{0, 1, 8, 0, 6, 4, 0, 1}
	request = append(append(request, link.HardwareAddr...), neighbor.source.AsSlice()...)
	request = append(append(request, 0, 0, 0, 0, 0, 0), target.AsSlice()...)
	broadcast := unix.SockaddrLinklayer{Protocol: arp, Ifindex: link.Index, Halen: 6, Addr: [8]byte{255, 255, 255, 255, 255, 255}}
	if err := unix.Sendto(fd, request, 0, &broadcast); err != nil {
		return false, err
	}
	timeout := unix.NsecToTimeval((50 * time.Millisecond).Nanoseconds())
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &timeout)
	buffer := make([]byte, 128)
	for deadline := time.Now().Add(50 * time.Millisecond); time.Now().Before(deadline); {
		n, _, err := unix.Recvfrom(fd, buffer, 0)
		if err == nil && n >= 28 && binary.BigEndian.Uint16(buffer[6:]) == 2 && netip.AddrFrom4([4]byte(buffer[14:18])) == target {
			return true, nil
		}
	}
	return false, nil
}

func (neighbor linuxNeighbor) asked() (answers []string, err error) {
	target4, target6 := netip.MustParsePrefix(share.TunGateway4).Addr(), netip.MustParsePrefix(share.TunGateway6).Addr()
	if answered, err := neighbor.arp(target4); err != nil {
		return nil, err
	} else if answered {
		answers = append(answers, "ARP")
	}
	for _, target := range []netip.Addr{target4, target6} {
		connection, err := net.DialTimeout("tcp", netip.AddrPortFrom(target, 9).String(), 50*time.Millisecond)
		if err == nil {
			connection.Close()
		}
		if err == nil || errors.Is(err, syscall.ECONNREFUSED) {
			answers = append(answers, "TCP "+target.String())
		}
	}
	return answers, nil
}

// watch asks over and over, three times at least, until the returned function is called, which
// returns the answers.
func (neighbor linuxNeighbor) watch(t *testing.T) func() []string {
	stop, done := make(chan struct{}), make(chan struct{})
	var answers []string
	var err error
	go func() {
		defer close(done)
		// Not unlocked: the thread ends with its namespace.
		runtime.LockOSThread()
		if err = unix.Setns(neighbor.namespace, unix.CLONE_NEWNET); err != nil {
			return
		}
		for round := 0; ; round++ {
			select {
			case <-stop:
				if round >= 3 {
					return
				}
			default:
			}
			var got []string
			if got, err = neighbor.asked(); err != nil {
				return
			}
			answers = append(answers, got...)
		}
	}()
	return func() []string {
		close(stop)
		<-done
		if err != nil {
			t.Fatal("the neighbor could not ask:", err)
		}
		return answers
	}
}

// A neighbor on the local network gets no answer for the tunnel's addresses, the same on every
// install, from before the core has them until they are gone. Another program that empties the
// ruleset does not change that for longer than the firewall is gone, and neither a stop nor a
// killed worker leaves a table.
func TestLinuxNeighborCannotAskForTheTunnelAddressInANamespace(t *testing.T) {
	runtime.LockOSThread()
	namespace := func() int {
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			t.Skip("a private network namespace needs root:", err)
		}
		fd, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { unix.Close(fd) })
		lo, err := netlink.LinkByName("lo")
		if err != nil || netlink.LinkSetUp(lo) != nil {
			t.Fatal("loopback:", err)
		}
		return fd
	}
	configure := func(name string, addresses ...string) netlink.Link {
		link, err := netlink.LinkByName(name)
		if err != nil || netlink.LinkSetUp(link) != nil {
			t.Fatal(name, err)
		}
		for _, address := range addresses {
			parsed, err := netlink.ParseAddr(address)
			if err != nil {
				t.Fatal(err)
			}
			if parsed.IP.To4() == nil {
				parsed.Flags = unix.IFA_F_NODAD
			}
			if err := netlink.AddrAdd(link, parsed); err != nil {
				t.Fatal(name, address, err)
			}
		}
		return link
	}
	other, host := namespace(), namespace()
	network, err := reserveLinuxNetwork()
	if errors.Is(err, errLinuxFirewallUnavailable) {
		t.Skip("nftables is not installed")
	} else if err != nil {
		t.Fatal(err)
	}
	// The network's interface has a name as the tunnel's.
	attrs := netlink.NewLinkAttrs()
	attrs.Name = "rv0"
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: attrs, PeerName: "peer0", PeerNamespace: netlink.NsFd(other)}); err != nil {
		t.Fatal(err)
	}
	wan := configure("rv0", "203.0.113.2/24", "2001:db8:5::2/64")
	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: wan.Attrs().Index, Gw: net.ParseIP("203.0.113.1")}); err != nil {
		t.Fatal(err)
	}
	if err := unix.Setns(other, unix.CLONE_NEWNET); err != nil {
		t.Fatal(err)
	}
	peer := configure("peer0", "203.0.113.1/24", "2001:db8:5::1/64")
	for target, via := range map[string]string{share.TunGateway4: "203.0.113.2", share.TunGateway6: "2001:db8:5::2"} {
		_, destination, _ := net.ParseCIDR(target)
		if err := netlink.RouteAdd(&netlink.Route{LinkIndex: peer.Attrs().Index, Dst: destination, Gw: net.ParseIP(via)}); err != nil {
			t.Fatal(target, err)
		}
	}
	if err := unix.Setns(host, unix.CLONE_NEWNET); err != nil {
		t.Fatal(err)
	}
	neighbor := linuxNeighbor{namespace: other, link: "peer0", source: netip.MustParseAddr("203.0.113.1")}

	// The ways it asks are answered by a computer that has the addresses and hides nothing.
	attrs = netlink.NewLinkAttrs()
	attrs.Name = "plain0"
	if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: attrs}); err != nil {
		t.Fatal(err)
	}
	plain := configure("plain0", share.TunGateway4, share.TunGateway6)
	answers := neighbor.watch(t)()
	for _, way := range []string{"ARP", "TCP " + netip.MustParsePrefix(share.TunGateway4).Addr().String(), "TCP " + netip.MustParsePrefix(share.TunGateway6).Addr().String()} {
		if !strings.Contains(strings.Join(answers, ","), way) {
			t.Fatalf("a plain computer did not answer by %s: %q", way, answers)
		}
	}
	if err := netlink.LinkDel(plain); err != nil {
		t.Fatal(err)
	}

	tables := func() string {
		// nft gives up on a listing that a change of the ruleset interrupts.
		for attempt := 1; ; attempt++ {
			output, err := exec.Command(linuxTool("nft"), "list", "tables").CombinedOutput()
			if err == nil {
				return string(output)
			}
			if t.Logf("nft list tables: %v, %s", err, output); attempt == 5 {
				t.Fatal("the tables could not be listed")
			}
		}
	}
	connect := func(network linuxNetwork) *linuxChild {
		command := exec.Command(os.Args[0], "-test.run=^TestLinuxRealWorkerFixture$")
		command.Env = append(os.Environ(), "ELARNI_LINUX_REAL_WORKER=1")
		worker, err := startLinuxChild(command, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { command.Process.Kill(); <-worker.done })
		policy := &share.WindowsRoutePolicy{IncludedRoutes: []string{"192.0.2.0/24"}}
		if _, err := worker.request(linuxCommand{Action: "start", Network: network, Owner: -1,
			Request: vpnRequest{Config: linuxConfigFixture, RoutePolicy: policy}}, 30*time.Second); err != nil {
			t.Fatal("the worker did not start:", err)
		}
		link, err := netlink.LinkByName(network.Name)
		if err != nil {
			t.Fatal(err)
		}
		if addresses, err := netlink.AddrList(link, netlink.FAMILY_V4); err != nil || len(addresses) != 1 || addresses[0].IPNet.String() != share.TunGateway4 {
			t.Fatalf("the tunnel's addresses: %v, %v", addresses, err)
		}
		return worker
	}
	quiet := func(what string, watched func() []string) {
		t.Helper()
		if answers := watched(); len(answers) != 0 {
			t.Fatalf("%s the neighbor got %d answers: %q", what, len(answers), answers)
		}
	}
	gone := func(what string) {
		t.Helper()
		if listed := tables(); strings.Contains(listed, "rv") {
			t.Fatalf("%s left tables:\n%s", what, listed)
		}
	}

	watched := neighbor.watch(t)
	worker := connect(network)
	time.Sleep(300 * time.Millisecond)
	if err := worker.stop(); err != nil {
		t.Fatal("the worker's end:", err)
	}
	quiet("from the start to the stop", watched)
	gone("the stop")

	// On a kernel without ARP tables, a check finds nothing missing.
	if err := nft(network.hiding(true, false)); err != nil {
		t.Fatal(err)
	}
	cursor := xray.LastLogSeq()
	network.hidingKeeper(false)()
	if strings.Contains(tables(), "arp") || len(xray.ReadLogs(cursor).Entries) != 0 {
		t.Fatalf("a check without ARP tables put some in:\n%s\n%v", tables(), xray.ReadLogs(cursor).Entries)
	}

	// The same kernel after a start that could not tell: the first check with something to put back does.
	if err := nft("flush ruleset ip\n"); err != nil {
		t.Fatal(err)
	}
	attempts, check, real := 0, network.hidingKeeper(true), nftWithOutput
	defer func() { nftWithOutput = real }()
	nftWithOutput = func(script string) (string, error) {
		attempts++
		if strings.Contains(script, "table arp") {
			return "Error: Could not process rule: Operation not supported", errors.New("vpn_firewall_failed")
		}
		return real(script)
	}
	for range 2 {
		if check(); attempts != 2 || !strings.Contains(tables(), "table ip "+network.Name) {
			t.Fatalf("after %d attempts without ARP tables:\n%s", attempts, tables())
		}
	}
	nftWithOutput = real

	// The supervisor makes the table again for the next tunnel.
	again := func() {
		if err := nft("create table inet " + network.Name + "\n"); err != nil {
			t.Fatal(err)
		}
	}
	again()
	worker = connect(network)
	for _, script := range []string{"flush ruleset arp", "flush ruleset ip", "flush ruleset ip6", "flush table ip " + network.Name, "flush ruleset"} {
		if err := nft(script + "\n"); err != nil {
			t.Fatal(err)
		}
		for deadline := time.Now().Add(10 * time.Second); strings.Count(tables(), network.Name) != 4 || len(neighbor.watch(t)()) != 0; {
			if time.Now().After(deadline) {
				t.Fatalf("after %q the neighbor is still answered, with the tables:\n%s", script, tables())
			}
		}
	}
	records := t.TempDir()
	if err := network.record(records); err != nil {
		t.Fatal(err)
	}
	if err := worker.command.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	<-worker.done
	if !strings.Contains(tables(), "arp "+network.Name) {
		t.Fatal("a killed worker's tables went by themselves, so this test shows nothing")
	}
	// A device with the dead tunnel's name and addresses, and one of its own.
	attrs = netlink.NewLinkAttrs()
	attrs.Name = network.Name
	if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: attrs}); err != nil {
		t.Fatal(err)
	}
	named := configure(network.Name, share.TunGateway4, share.TunGateway6, "192.0.2.77/32")
	// The next supervisor takes this process's record for a dead one's: it is no supervisor.
	reapLinuxNetworks(records, linuxNetwork.cleanup)
	left, err := netlink.AddrList(named, netlink.FAMILY_ALL)
	left = slices.DeleteFunc(left, func(address netlink.Addr) bool { return address.IP.IsLinkLocalUnicast() })
	if err != nil || len(left) != 1 || left[0].IP.String() != "192.0.2.77" {
		t.Fatalf("the cleanup left the addresses %v, %v; want only the one that is not the tunnel's", left, err)
	}
	gone("the cleanup after a killed worker")
	if left, err := os.ReadDir(records); err != nil || len(left) != 0 {
		t.Fatal("the record stayed:", left, err)
	}
}
