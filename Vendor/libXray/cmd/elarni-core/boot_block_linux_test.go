//go:build linux

package main

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// bootBlockFixture is a host whose systemctl enables and disables units as systemd does, and refuses the commands in
// refused. Nothing it does reaches this computer's own block.
func bootBlockFixture(t *testing.T) (host linuxServiceHost, unit string, refused map[string]bool, calls func() []string) {
	t.Helper()
	marker, nft := linuxBootBlockMarker, nftWithOutput
	t.Cleanup(func() { linuxBootBlockMarker, nftWithOutput = marker, nft })
	linuxBootBlockMarker = filepath.Join(t.TempDir(), "elarni-boot-block")
	nftWithOutput = func(string) (string, error) { return "", nil }
	host, calls = linuxServiceFixtureHost(t)
	refused, unit = map[string]bool{}, filepath.Join(host.units, linuxBootBlockUnit)
	wants := filepath.Join(host.units, "sysinit.target.wants")
	record := host.systemctl
	host.systemctl = func(arguments ...string) error {
		_ = record(arguments...)
		if refused[arguments[0]] {
			return errors.New("exit status 1")
		}
		switch arguments[0] {
		case "enable":
			return errors.Join(os.MkdirAll(wants, 0o755), os.Symlink(unit, filepath.Join(wants, linuxBootBlockUnit)))
		case "disable":
			return os.Remove(filepath.Join(wants, linuxBootBlockUnit))
		}
		return nil
	}
	return host, unit, refused, calls
}

// A change that systemd or nftables refuses must not leave a switch that promises a block the next start does not have,
// nor one that is off while the block stays.
func TestLinuxBootBlockStaysAsItWasWhenAChangeFails(t *testing.T) {
	host, unit, refused, _ := bootBlockFixture(t)
	state := func(when string, on bool) {
		t.Helper()
		if _, err := os.Lstat(unit); (err == nil) != on || host.bootBlockEnabled() != on {
			t.Errorf("%s: the unit is there %t and enabled %t, want %t", when, err == nil, host.bootBlockEnabled(), on)
		}
	}
	for _, command := range []string{"daemon-reload", "enable"} {
		refused[command] = true
		if err := host.bootBlock(true, "/usr/sbin/nft"); err == nil {
			t.Errorf("turned on although %s failed", command)
		}
		delete(refused, command)
		if command == "enable" {
			state("enable refused", false)
		}
		_ = host.bootBlock(false, "")
	}
	if err := host.bootBlock(true, "/usr/sbin/nft"); err != nil {
		t.Fatal(err)
	}
	refused["daemon-reload"] = true
	if err := host.bootBlock(true, "/opt/other/nft"); err == nil {
		t.Error("turned on again although the reload failed")
	}
	delete(refused, "daemon-reload")
	if text, _ := os.ReadFile(unit); !strings.Contains(string(text), "ExecStart=/usr/sbin/nft ") {
		t.Errorf("the unit that worked is gone:\n%s", text)
	}
	state("turned on again in vain", true)

	if err := os.Mkdir(linuxBootBlockMarker, 0o755); err != nil {
		t.Fatal(err)
	}
	nftWithOutput = func(string) (string, error) { return "Error: Operation not permitted", errors.New("exit status 1") }
	if err := host.bootBlock(false, ""); err == nil || !bootBlocks() {
		t.Errorf("turned off although the block stays: %v", err)
	}
	state("the lift refused", true)
	lifts := 0
	nftWithOutput = func(string) (string, error) { lifts++; return "", nil }
	refused["disable"] = true
	if err := host.bootBlock(false, ""); err == nil {
		t.Error("turned off although the next start has the block")
	}
	state("disable refused", true)
	if lifts != 0 || !bootBlocks() {
		t.Error("the internet is open although the option is still on")
	}
	delete(refused, "disable")
	if err := host.bootBlock(false, ""); err != nil {
		t.Error(err)
	}
	state("turned off", false)
	if lifts != 1 || bootBlocks() {
		t.Error("turned off, but the block stays")
	}
}

func TestLinuxBootBlockTurnsOnAndOff(t *testing.T) {
	host, unit, _, calls := bootBlockFixture(t)

	if err := host.bootBlock(true, ""); err == nil {
		t.Fatal("turned on without nftables")
	}
	if err := host.bootBlock(true, "/usr/sbin/nft"); err != nil {
		t.Fatal(err)
	}
	// Not started: the session it is turned on in stays as it is.
	if got := calls(); !slices.Equal(got, []string{"daemon-reload", "enable " + linuxBootBlockUnit}) {
		t.Fatalf("turning on ran %q", got)
	}
	text, err := os.ReadFile(unit)
	if err != nil {
		t.Fatal(err)
	}
	command, found := strings.CutPrefix(strings.Split(string(text), "ExecStart=")[1], "/usr/sbin/nft '")
	command, _, closed := strings.Cut(command, "'\n")
	if !found || !closed || command != linuxBootBlockRules() || strings.ContainsAny(command, "'\"\\$%\n") {
		t.Fatalf("systemd would not pass the rules on as they are: %q", command)
	}

	// Off removes the block that is there as well.
	if err := os.Mkdir(linuxBootBlockMarker, 0o755); err != nil {
		t.Fatal(err)
	}
	var scripts []string
	nftWithOutput = func(script string) (string, error) { scripts = append(scripts, script); return "", nil }
	if err := host.bootBlock(false, "/usr/sbin/nft"); err != nil {
		t.Fatal(err)
	}
	if got := calls(); !slices.Equal(got, []string{"disable " + linuxBootBlockUnit, "daemon-reload"}) {
		t.Fatalf("turning off ran %q", got)
	}
	if _, err := os.Lstat(unit); !errors.Is(err, os.ErrNotExist) || bootBlocks() || !slices.Equal(scripts, []string{"delete table inet elarni_boot_block\n"}) {
		t.Fatalf("left behind: unit %v, blocks %t, nft %q", err, bootBlocks(), scripts)
	}
	// Turned off twice, or by the package's removal: nothing is left to do.
	if err := host.bootBlock(false, ""); err != nil {
		t.Fatal(err)
	}
}

// A lift that fails leaves the marker, so the app goes on saying that the internet is blocked.
func TestLinuxBootBlockStaysKnownUntilItIsLifted(t *testing.T) {
	marker, real := linuxBootBlockMarker, nftWithOutput
	t.Cleanup(func() { linuxBootBlockMarker, nftWithOutput = marker, real })
	linuxBootBlockMarker = filepath.Join(t.TempDir(), "elarni-boot-block")
	if err := os.Mkdir(linuxBootBlockMarker, 0o755); err != nil {
		t.Fatal(err)
	}
	nftWithOutput = func(string) (string, error) { return "Error: Operation not permitted", errors.New("exit status 1") }
	if liftBootBlock() == nil || !bootBlocks() {
		t.Fatal("a failed lift reads as done")
	}
	// Another program emptied the ruleset: the block is gone already.
	nftWithOutput = func(string) (string, error) {
		return "Error: No such file or directory", errors.New("exit status 1")
	}
	if err := liftBootBlock(); err != nil || bootBlocks() {
		t.Fatalf("lifting a table that is gone: %v, blocks %t", err, bootBlocks())
	}
}

func TestLinuxBootBlockRulesInANamespace(t *testing.T) {
	runtime.LockOSThread()
	peer := newNetworkNamespace(t)
	linkUp(t, "lo")
	host := newNetworkNamespace(t)
	linkUp(t, "lo")
	tool := linuxTool("nft")
	if tool == "" {
		t.Skip("nftables is not installed")
	}
	attrs := netlink.NewLinkAttrs()
	attrs.Name = "wan0"
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: attrs, PeerName: "peer0", PeerNamespace: netlink.NsFd(peer)}); err != nil {
		t.Fatal(err)
	}
	wan := linkUp(t, "wan0", "203.0.113.2/24", "192.168.77.2/24", "2001:db8:5::2/64")
	for _, gateway := range []string{"203.0.113.1", "2001:db8:5::1"} {
		if err := netlink.RouteAdd(&netlink.Route{LinkIndex: wan.Attrs().Index, Gw: net.ParseIP(gateway)}); err != nil {
			t.Fatal(err)
		}
	}
	enterNetworkNamespace(t, peer)
	linkUp(t, "peer0", "203.0.113.1/24", "192.168.77.1/24", "2001:db8:5::1/64")
	enterNetworkNamespace(t, host)

	// As systemd runs it, twice: a second start must not double the rules.
	for range 2 {
		if output, err := exec.Command(tool, linuxBootBlockRules()).CombinedOutput(); err != nil {
			t.Fatalf("nft refused the rules: %v\n%s", err, output)
		}
	}
	listing, err := exec.Command(tool, "list", "table", "inet", linuxBootBlockTable).Output()
	if err != nil || strings.Count(string(listing), "ct direction reply return") != 2 {
		t.Fatalf("the table is not there once: %v\n%s", err, listing)
	}
	leaves := func(remote string, mark uint32) bool {
		t.Helper()
		dialer := net.Dialer{}
		if mark != 0 {
			dialer.Control = linuxMarkControl(mark)
		}
		connection, err := dialer.Dial("udp", remote)
		if err != nil {
			t.Fatal(remote, err)
		}
		defer connection.Close()
		_, err = connection.Write([]byte("x"))
		if err != nil && !errors.Is(err, unix.EPERM) {
			t.Fatal(remote, err)
		}
		return err == nil
	}
	check := func(blocked bool) {
		t.Helper()
		for _, test := range []struct {
			remote string
			mark   uint32
			out    bool
		}{
			{"198.51.100.7:443", 0, false},
			{"[2001:db8:9::7]:443", 0, false},
			{"198.51.100.7:443", linuxNetworkMarks | 12345, true},
			{"[2001:db8:9::7]:443", linuxNetworkMarks | 12345, true},
			{"192.168.77.1:53", linuxNetworkMarks | 12345, true},
			{"198.51.100.7:443", 0x12340000 | 12345, false},
			{"192.168.77.1:443", 0, true},
			{"192.168.77.1:53", 0, false},
			{"127.0.0.53:53", 0, true},
			{"[::1]:443", 0, true},
		} {
			if got := leaves(test.remote, test.mark); got != (test.out || !blocked) {
				t.Errorf("blocked %t: %s with mark %#x leaves: %t", blocked, test.remote, test.mark, got)
			}
		}
	}
	check(true)

	// A connection from outside, as an administrator's SSH, is answered.
	listener, err := net.Listen("tcp", "203.0.113.2:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		if connection, err := listener.Accept(); err == nil {
			_, _ = connection.Write([]byte("x"))
			connection.Close()
		}
	}()
	answered := make(chan error, 1)
	go func() {
		// Not unlocked: the thread ends with its namespace.
		runtime.LockOSThread()
		if err := unix.Setns(peer, unix.CLONE_NEWNET); err != nil {
			answered <- err
			return
		}
		connection, err := net.DialTimeout("tcp", netip.MustParseAddrPort(listener.Addr().String()).String(), 3*time.Second)
		if err == nil {
			defer connection.Close()
			_ = connection.SetDeadline(time.Now().Add(3 * time.Second))
			_, err = connection.Read(make([]byte, 1))
		}
		answered <- err
	}()
	if err := <-answered; err != nil {
		t.Error("a connection from outside got no answer:", err)
	}

	marker := linuxBootBlockMarker
	t.Cleanup(func() { linuxBootBlockMarker = marker })
	linuxBootBlockMarker = filepath.Join(t.TempDir(), "elarni-boot-block")
	if err := os.Mkdir(linuxBootBlockMarker, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := liftBootBlock(); err != nil || bootBlocks() {
		t.Fatalf("lift: %v, blocks %t", err, bootBlocks())
	}
	check(false)
}
