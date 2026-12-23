//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Conntrack keeps a finished lookup's entry, and the next program to get its source port must not
// take that lookup's path: an app's lookup goes to the tunnel's DNS after one of the core's or of
// systemd-resolved's from the same port, and theirs to the network's resolver after an app's.
func TestLinuxLookupsFromAUsedPortKeepTheirPathInANamespace(t *testing.T) {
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
		return fd
	}
	enter := func(fd int) {
		if err := unix.Setns(fd, unix.CLONE_NEWNET); err != nil {
			t.Fatal(err)
		}
	}
	up := func(name string, addresses ...string) {
		link, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatal(name, err)
		}
		for _, address := range addresses {
			parsed, _ := netlink.ParseAddr(address)
			if parsed.IP.To4() == nil {
				parsed.Flags = unix.IFA_F_NODAD
			}
			if err := netlink.AddrAdd(link, parsed); err != nil {
				t.Fatal(name, address, err)
			}
		}
		if err := netlink.LinkSetUp(link); err != nil {
			t.Fatal(name, err)
		}
	}
	// answer replies to each lookup with who it is.
	answer := func(who, address string) {
		conn, err := net.ListenPacket("udp", address)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		go func() {
			buffer := make([]byte, 64)
			for {
				_, from, err := conn.ReadFrom(buffer)
				if err != nil {
					return
				}
				_, _ = conn.WriteTo([]byte(who), from)
			}
		}()
	}
	const resolvedUID = 4242
	defer func(real func() (uint64, bool)) { linuxResolvedUID = real }(linuxResolvedUID)
	linuxResolvedUID = func() (uint64, bool) { return resolvedUID, true }

	other, host := namespace(), namespace()
	up("lo")
	network, err := reserveLinuxNetwork()
	if errors.Is(err, errLinuxFirewallUnavailable) {
		t.Skip("nftables is not installed")
	} else if err != nil {
		t.Fatal(err)
	}
	defer network.cleanup()
	network.noZone = new(bool)
	attrs := netlink.NewLinkAttrs()
	attrs.Name = "eth9"
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: attrs, PeerName: "peer0", PeerNamespace: netlink.NsFd(other)}); err != nil {
		t.Fatal(err)
	}
	up("eth9", "10.98.0.1/24", "fd98::1/64")
	enter(other)
	up("peer0", "10.98.0.53/24", "fd98::53/64")
	answer("resolver", "10.98.0.53:53")
	answer("resolver", "[fd98::53]:53")
	enter(host)
	answer("resolver", "127.0.0.53:53")
	answer("tunnel", fmt.Sprintf("127.0.0.1:%d", network.DNSPort))
	answer("tunnel", fmt.Sprintf("[::1]:%d", network.DNSPort))
	// A host firewall that lets in from the network only what belongs to a flow it knows.
	if err := nft("add table inet fixture\nadd chain inet fixture in { type filter hook input priority 0; policy accept; }\n" +
		"add rule inet fixture in iifname \"eth9\" meta l4proto udp ct state != established drop\n"); err != nil {
		t.Fatal(err)
	}

	// ask sends one lookup as the sender from a port, and says who answered it.
	ask := func(sender string, port uint16, resolver netip.AddrPort) string {
		source := netip.MustParseAddr("10.98.0.1")
		if resolver.Addr().Is6() {
			source = netip.MustParseAddr("fd98::1")
		} else if resolver.Addr().IsLoopback() {
			source = netip.MustParseAddr("127.0.0.1")
		}
		dialer := net.Dialer{LocalAddr: net.UDPAddrFromAddrPort(netip.AddrPortFrom(source, port)),
			Control: func(_, _ string, raw syscall.RawConn) (result error) {
				if sender != "core" {
					return nil
				}
				return linuxMarkControl(network.Mark)("", "", raw)
			}}
		if sender == "systemd-resolved" {
			// This thread's sockets are the account's.
			if err := unix.Setfsuid(resolvedUID); err != nil {
				t.Fatal(err)
			}
			defer unix.Setfsuid(0)
		}
		conn, err := dialer.DialContext(context.Background(), "udp", resolver.String())
		if err != nil {
			t.Fatal(sender, err)
		}
		defer conn.Close()
		if _, err := conn.Write([]byte("lookup")); err != nil {
			return err.Error()
		}
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		buffer := make([]byte, 64)
		n, err := conn.Read(buffer)
		if err != nil {
			return err.Error()
		}
		return string(buffer[:n])
	}
	// free is a new port to ask from, never the one the tunnel's DNS listens on.
	port := uint16(40000)
	free := func() uint16 {
		if port++; int(port) == network.DNSPort {
			port++
		}
		return port
	}
	resolvers := []netip.AddrPort{netip.MustParseAddrPort("10.98.0.53:53"), netip.MustParseAddrPort("[fd98::53]:53"), netip.MustParseAddrPort("127.0.0.53:53")}
	// The new link carries a lookup some time after it is up.
	for _, resolver := range resolvers {
		for deadline := time.Now().Add(10 * time.Second); ask("app", free(), resolver) != "resolver"; {
			if time.Now().After(deadline) {
				t.Fatal("no answer without the firewall from ", resolver)
			}
		}
	}
	if err := network.restoreFirewall(nil, linuxDNS{}); err != nil {
		t.Fatal(err)
	}
	if *network.noZone {
		// A kernel that takes a plain zone rule must have taken the firewall's.
		detail, err := nftWithOutput("add table inet zones\nadd chain inet zones out { type filter hook output priority raw; }\nadd rule inet zones out ct original zone set 1\n")
		if err == nil {
			t.Fatal("the firewall went in without its zone on a kernel that has zones")
		}
		t.Skip("NOT TESTED, nft refuses a conntrack zone here: ", detail)
	}
	senders := []string{"core"}
	_ = unix.Setfsuid(resolvedUID)
	if previous, _ := unix.SetfsuidRetUid(0); previous == resolvedUID {
		senders = append(senders, "systemd-resolved")
	} else {
		t.Log("not tested for systemd-resolved: this user namespace has no other account")
	}
	for _, resolver := range resolvers {
		for _, own := range senders {
			for _, order := range [][2]string{{own, "app"}, {"app", own}} {
				port := free()
				for _, sender := range order {
					want := "resolver"
					if sender == "app" {
						want = "tunnel"
					}
					if got := ask(sender, port, resolver); got != want {
						t.Errorf("%s, %s and then %s from one port: the lookup of %s got %q, want an answer from the %s",
							resolver, order[0], order[1], sender, got, want)
					}
				}
			}
		}
	}
}
