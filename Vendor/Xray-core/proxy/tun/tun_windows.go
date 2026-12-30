//go:build windows

package tun

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/binary"
	go_errors "errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/flightrecorder"
	"github.com/xtls/xray-core/common/probe"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.zx2c4.com/wintun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

//go:linkname procyield runtime.procyield
func procyield(cycles uint32)

// WindowsTun is an object that handles tun network interface on Windows
// current version is heavily stripped to do nothing more,
// then create a network interface, whose packets are read and written through a Wintun session
type WindowsTun struct {
	readMu  sync.Mutex
	_       [56]byte // separate reader and writer cache lines
	writeMu sync.RWMutex
	closing atomic.Bool
	// interrupted ends the reads for a hold, which keeps the session (Elarni: hold.go)
	interrupted atomic.Bool

	options  *Config
	adapter  *wintun.Adapter
	session  wintun.Session
	readWait windows.Handle
	luid     winipcfg.LUID
	cbr      winipcfg.ChangeCallback
	cbi      winipcfg.ChangeCallback
	cbd      winipcfg.ChangeCallback // demotes discovery routes Windows sets on the adapter again (Elarni)
	guard    outboundGuard
	wfp      windows.Handle
	resolver *savedResolver
	skipStop chan struct{}
	skipDone chan struct{}
	closed   bool
	started  bool // a failed start gets a fresh adapter next time (Elarni)

	beforeStartDone   bool // beforeStart hook ran for this adapter start (Elarni)
	beforeStartFailed bool // beforeStart hook rejected start before routes/DNS ran (Elarni)

	diagnosticID                                         uint64
	diagnosticStop                                       chan struct{}
	packetsRead, packetsWritten, bytesRead, bytesWritten atomic.Int64
}

// WindowsTun implements Tun, windowSizer, and partsWriter
var (
	_ Tun         = (*WindowsTun)(nil)
	_ windowSizer = (*WindowsTun)(nil)
	_ partsWriter = (*WindowsTun)(nil)
)

const (
	wintunRingCapacity = 0x800000 // 8 MiB ring
	wintunTCPWindow    = 2 << 20  // 2 MiB per-connection TCP window for Wintun
)

// ErrAdapter wraps every NewTun failure: Wintun could not open or create the adapter (a device
// installation policy or antivirus refusing it), or start its session. An embedder tells it from
// the core's other start failures by it (Elarni).
var ErrAdapter = go_errors.New("wintun adapter failed")

var beforeStartHook struct {
	sync.Mutex
	fn func(luid uint64) error
}

// SetBeforeStart registers a hook called once by WindowsTun.Start with the adapter LUID
// before any routes, IP addresses, DNS settings, or DNS cache flushes take effect (Elarni).
func SetBeforeStart(fn func(luid uint64) error) {
	beforeStartHook.Lock()
	beforeStartHook.fn = fn
	beforeStartHook.Unlock()
}

// BeforeStart returns the currently registered pre-start hook, if any (Elarni).
func BeforeStart() func(luid uint64) error {
	beforeStartHook.Lock()
	defer beforeStartHook.Unlock()
	return beforeStartHook.fn
}

// NewTun creates a Wintun interface with the given name. Should a Wintun
// interface with the same name exist, it tried to be reused.
func NewTun(options *Config) (Tun, error) {
	adapter, session, err := startAdapter(options)
	// A device that was disabled when its helper exited comes back disabled under
	// the same GUID; closing the failed attempt removes it, so the next one starts clean (Elarni).
	if go_errors.Is(err, windows.ERROR_DEVICE_NOT_AVAILABLE) {
		adapter, session, err = startAdapter(options)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAdapter, err)
	}

	tun := &WindowsTun{
		options:  options,
		adapter:  adapter,
		session:  session,
		readWait: session.ReadWaitEvent(),
		luid:     winipcfg.LUID(adapter.LUID()),
	}
	if flightrecorder.Enabled() {
		tun.diagnosticID = flightrecorder.NextID()
		tun.diagnosticStop = make(chan struct{})
		flightrecorder.Record(flightrecorder.Event{Name: "tun_open", Connection: tun.diagnosticID})
		go func() {
			ticker := time.NewTicker(time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ticker.C:
					tun.recordPackets()
				case <-tun.diagnosticStop:
					return
				}
			}
		}()
	}

	return tun, nil
}

func startAdapter(options *Config) (*wintun.Adapter, wintun.Session, error) {
	adapter, reused, err := unpark(options.Name, options.Desc, options.GUID)
	if err != nil {
		return nil, wintun.Session{}, err
	}
	session, err := adapter.StartSession(wintunRingCapacity)
	if err != nil && reused {
		// Elarni: a parked adapter that was disabled (by the user, or with its tunnel's loss) cannot
		// start a session; closing removes it, so a new one replaces it.
		_ = adapter.Close()
		if adapter, err = open(options.Name, options.Desc, options.GUID); err != nil {
			return nil, wintun.Session{}, err
		}
		session, err = adapter.StartSession(wintunRingCapacity)
	}
	if err != nil {
		_ = adapter.Close()
		return nil, wintun.Session{}, err
	}
	return adapter, session, nil
}

// AdapterGUID is the deterministic GUID requested for the named adapter. Windows
// NLA keys a network profile on it, so one name keeps one profile.
func AdapterGUID(name string) *windows.GUID {
	id := md5.Sum([]byte(name))
	return (*windows.GUID)(unsafe.Pointer(&id[0]))
}

// windowsDNSFlusher keeps Windows' DNS cache flush off the TUN startup path
// while Close flushes synchronously so FakeDNS answers do not linger (Elarni).
var windowsDNSFlusher = &dnsCacheFlusher{
	flush: flushDNSCache,
	onError: func(err error) {
		errors.LogInfoInner(context.Background(), err, "[tun] unable to flush DNS cache")
	},
}

// parked keeps one closed runtime's adapter for the next runtime in this
// process, saving Wintun's ~1 s create and ~1 s remove per reconnect (Elarni).
// Wintun removes it when the process exits, crash included.
var parked struct {
	sync.Mutex
	name    string
	adapter *wintun.Adapter
	err     error // why PrepareAdapter opened none, for the NewTun it was opened for
	unused  bool  // PrepareAdapter's, and no NewTun has taken it yet
}

// openAdapter and closeAdapter are Wintun's unless a test replaces them.
var openAdapter, closeAdapter = open, (*wintun.Adapter).Close

// PrepareAdapter starts opening the adapter that the next NewTun asks for by name, unless one is
// parked, and returns at once. Wintun takes about 0.3 s to create one, and an embedder has other work
// to do until its core gets there. NewTun waits for the rest and reports a failure. takeBack is for the
// embedder's end: it waits too, and closes the adapter if no NewTun took it (Elarni).
func PrepareAdapter(name, desc string) (takeBack func()) {
	parked.Lock()
	if parked.adapter != nil {
		parked.Unlock()
		return func() {}
	}
	go func() {
		defer parked.Unlock()
		parked.name, parked.unused = name, true
		parked.adapter, parked.err = openAdapter(name, desc, "")
	}()
	return func() {
		parked.Lock()
		defer parked.Unlock()
		if !parked.unused {
			return
		}
		if parked.adapter != nil {
			_ = closeAdapter(parked.adapter)
		}
		parked.adapter, parked.err, parked.unused = nil, nil, false
	}
}

// unpark takes the adapter parked under name, or opens one; reused reports the parked one.
func unpark(name, desc, id string) (adapter *wintun.Adapter, reused bool, err error) {
	parked.Lock()
	adapter, same := parked.adapter, parked.name == name
	failed := parked.err
	parked.adapter, parked.err, parked.unused = nil, nil, false
	parked.Unlock()
	if adapter != nil {
		if same {
			return adapter, true, nil
		}
		_ = adapter.Close()
	}
	if failed != nil && same {
		return nil, false, failed
	}
	adapter, err = openAdapter(name, desc, id)
	return adapter, false, err
}

// park keeps the adapter for the next runtime; it fails when one is parked already.
func (t *WindowsTun) park() error {
	parked.Lock()
	defer parked.Unlock()
	if parked.adapter != nil {
		return errors.New("an adapter is already parked")
	}
	parked.name, parked.adapter = t.options.Name, t.adapter
	return nil
}

// flushRoutes removes the adapter's routes of family. Deleting a prefix route also removes
// the broadcast route Windows derived from it, so that row of the same table read is already
// gone; winipcfg's FlushRoutes fails a parked adapter's reconnect on it (Elarni).
func (t *WindowsTun) flushRoutes(family winipcfg.AddressFamily) error {
	rows, err := winipcfg.GetIPForwardTable2(family)
	if err != nil {
		return err
	}
	for i := range rows {
		if rows[i].InterfaceLUID == t.luid {
			if err := rows[i].Delete(); err != nil && !go_errors.Is(err, windows.ERROR_NOT_FOUND) {
				return err
			}
		}
	}
	return nil
}

// discoveryMetric is the route metric the TUN's own discovery routes get: other interfaces'
// routes to them have 256 plus an interface metric well below this (Elarni).
const discoveryMetric = 9000

// demoteRoutesTo gives the adapter's routes to exactly these prefixes discoveryMetric (Elarni).
func (t *WindowsTun) demoteRoutesTo(prefixes []netip.Prefix) error {
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
	if err != nil {
		return err
	}
	for i := range rows {
		if rows[i].InterfaceLUID == t.luid && slices.Contains(prefixes, rows[i].DestinationPrefix.Prefix()) {
			if err := demoteRoute(&rows[i]); err != nil {
				return err
			}
		}
	}
	return nil
}

func demoteRoute(row *winipcfg.MibIPforwardRow2) error {
	if row.Metric >= discoveryMetric {
		return nil
	}
	row.Metric = discoveryMetric
	if err := row.Set(); err != nil && !go_errors.Is(err, windows.ERROR_NOT_FOUND) {
		return err
	}
	return nil
}

// addRoutes adds the routes of family, the second half of winipcfg's SetRoutesForFamily after
// flushRoutes; Start sets the adapter's addresses in between.
func (t *WindowsTun) addRoutes(family winipcfg.AddressFamily, routes []*winipcfg.RouteData) error {
	for _, route := range routes {
		if route.Destination.Addr().Is4() == (family == windows.AF_INET) {
			err := t.luid.AddRoute(route.Destination, route.NextHop, route.Metric)
			if go_errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
				// Windows may set its own discovery routes on the TUN again between the flush
				// and this (Elarni): take it over with this route's metric.
				var row *winipcfg.MibIPforwardRow2
				if row, err = t.luid.Route(route.Destination, route.NextHop); err == nil {
					row.Metric = route.Metric
					err = row.Set()
				}
			}
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func (t *WindowsTun) recordPackets() {
	flightrecorder.Record(flightrecorder.Event{Name: "tun_packets", Connection: t.diagnosticID, Values: map[string]int64{"packets_in": t.packetsRead.Load(), "packets_out": t.packetsWritten.Load(), "bytes_in": t.bytesRead.Load(), "bytes_out": t.bytesWritten.Load()}})
}

var locateDevNode = windows.NewLazySystemDLL("cfgmgr32.dll").NewProc("CM_Locate_DevNodeW")

// adapterInstance is the device instance of the adapter with guid: Wintun derives it from the GUID.
func adapterInstance(guid *windows.GUID) string {
	return `SWD\WINTUN\` + guid.String()
}

// orphaned tells whether Windows knows the device only as one that is gone, which is what an
// adapter becomes when its process is ended.
func orphaned(instance string) bool {
	id, err := windows.UTF16PtrFromString(instance)
	if err != nil {
		return false
	}
	located := func(flags uintptr) bool {
		var node uint32
		failed, _, _ := locateDevNode.Call(uintptr(unsafe.Pointer(&node)), uintptr(unsafe.Pointer(id)), flags)
		return failed == 0
	}
	const present, gone = 0, 1 // CM_LOCATE_DEVNODE_NORMAL, CM_LOCATE_DEVNODE_PHANTOM
	return !located(present) && located(gone)
}

// awaitRemoval waits until leftover reports false, for limit at most; it reports whether it did.
func awaitRemoval(leftover func() bool, limit time.Duration) bool {
	for deadline := time.Now().Add(limit); leftover(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			return false
		}
	}
	return true
}

func open(name, desc, id string) (*wintun.Adapter, error) {
	guid, err := adapterGUID(name, id)
	if err != nil {
		return nil, err
	}
	// try to open existing adapter by name
	adapter, err := wintun.OpenAdapter(name)
	if err == nil {
		return adapter, nil
	}
	// Elarni: an adapter whose process was ended (a crash, an uninstall, the app's exit) stays as
	// a device that is gone. The failed OpenAdapter has just queued Wintun's removal of such
	// devices on another thread, and CreateAdapter takes the same lock: when it gets there first
	// on Windows 10, it creates the adapter over the leftover, waits 15 s for an interface that
	// never comes and fails with ERROR_ALREADY_EXISTS. So the first Connect of a new helper failed
	// after about 20 s. The removal takes a fraction of a second; let it finish.
	awaitRemoval(func() bool { return orphaned(adapterInstance(guid)) }, 3*time.Second)
	// try to create adapter anew
	adapter, err = wintun.CreateAdapter(name, desc, guid)
	if err == nil {
		return adapter, nil
	}
	return nil, err
}

// adapterGUID returns the GUID that an adapter created with the given name is
// to have: the configured one, if there is one, or else one derived from the name.
func adapterGUID(name, id string) (*windows.GUID, error) {
	if id == "" {
		return AdapterGUID(name), nil
	}
	raw, err := ParseGUID(id)
	if err != nil {
		return nil, err
	}
	// the groups are the field values, big-endian in the canonical bytes; Windows
	// holds them little-endian in memory, which the fields take care of
	return &windows.GUID{
		Data1: binary.BigEndian.Uint32(raw[0:4]),
		Data2: binary.BigEndian.Uint16(raw[4:6]),
		Data3: binary.BigEndian.Uint16(raw[6:8]),
		Data4: [8]byte(raw[8:16]),
	}, nil
}

// ipv6Off tells whether DisabledComponents turns IPv6 off on the non-tunnel
// interfaces (0x10, as 0xFF does), the TUN among them. Windows applies it at
// boot only.
func ipv6Off() bool {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer key.Close()
	value, _, err := key.GetIntegerValue("DisabledComponents")
	return err == nil && value&0x10 != 0
}

func (t *WindowsTun) Start() (err error) {
	defer func() { t.started = err == nil }()
	var address4, address6 bool
	addresses := make([]netip.Prefix, 0, len(t.options.Gateway))
	for _, cidr := range t.options.Gateway {
		prefix := netip.MustParsePrefix(cidr)
		if prefix.Addr().Is4() {
			address4 = true
		} else {
			address6 = true
		}
		addresses = append(addresses, prefix)
	}

	dns := make([]netip.Addr, 0, len(t.options.DNS))
	for _, ip := range t.options.DNS {
		dns = append(dns, netip.MustParseAddr(ip))
	}

	var route4, route6 bool
	routesMap := make(map[winipcfg.RouteData]struct{})
	for _, cidr := range t.options.AutoSystemRoutingTable {
		prefix := netip.MustParsePrefix(cidr)
		route := winipcfg.RouteData{
			Destination: prefix.Masked(),
			Metric:      0,
		}
		if prefix.Addr().Is4() {
			route4 = true
		} else {
			route6 = true
		}
		// Elarni: a gateway route where it can be one; see routeNextHop.
		route.NextHop = routeNextHop(addresses, route.Destination)
		routesMap[route] = struct{}{}
	}
	// Elarni: discovery the routes take gets the TUN's own routes, and the TUN's routes to discovery
	// they leave out are demoted below; see splitDiscovery.
	captured := make([]netip.Prefix, 0, len(routesMap))
	for route := range routesMap {
		captured = append(captured, route.Destination)
	}
	discoveryLeft, discoveryTaken := splitDiscovery(captured)
	for _, prefix := range discoveryTaken {
		// The same rule as the routes above, so one destination never gets two rows.
		routesMap[winipcfg.RouteData{Destination: prefix, NextHop: routeNextHop(addresses, prefix)}] = struct{}{}
	}
	routesData := make([]*winipcfg.RouteData, 0, len(routesMap))
	for route := range routesMap {
		r := route
		routesData = append(routesData, &r)
	}

	// With IPv6 off by DisabledComponents, setting it up may fail, clearing
	// its DNS servers too, which is then only logged.
	off6 := ipv6Off()
	ignored := func(family winipcfg.AddressFamily, err error) bool {
		if family != windows.AF_INET6 || !off6 {
			return false
		}
		errors.LogErrorInner(context.Background(), err, "[tun] ignored, as DisabledComponents turns IPv6 off")
		return true
	}

	if !t.beforeStartDone {
		if fn := BeforeStart(); fn != nil {
			if err = fn(uint64(t.luid)); err != nil {
				t.beforeStartFailed = true
				return err
			}
		}
		t.beforeStartFailed = false
		t.beforeStartDone = true
	}

	var retryTimes int
	var firstErr error
startOver:
	if retryTimes > 0 {
		if retryTimes > 15 {
			return windows.ERROR_NOT_FOUND
		}
		errors.LogErrorInner(context.Background(), firstErr, "Interface configuration failed, retrying attempt ", retryTimes, "/15")
		time.Sleep(time.Second)
	}
	retryTimes++
	for _, family := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		routed := family == windows.AF_INET && route4 || family == windows.AF_INET6 && route6
		// Elarni: the old routes go first and the new ones after the addresses. A route through a
		// next hop in the adapter's subnet (routeNextHop) then finds that subnet in place, and no
		// address flush follows that could take it away; flushing after the addresses would delete
		// the routes Windows derives from them.
		if routed {
			err = t.flushRoutes(family)
			if err != nil {
				firstErr = errors.New("unable to set routes").Base(err)
				if ignored(family, firstErr) {
					continue
				}
				if err == windows.ERROR_NOT_FOUND {
					goto startOver
				}
				return firstErr
			}
		}
		if family == windows.AF_INET && address4 || family == windows.AF_INET6 && address6 {
			err = t.luid.SetIPAddressesForFamily(family, addresses)
			if err != nil {
				firstErr = errors.New("unable to set ips").Base(err)
				if ignored(family, firstErr) {
					continue
				}
				if err == windows.ERROR_NOT_FOUND {
					goto startOver
				}
				return firstErr
			}
		}
		if routed {
			err = t.addRoutes(family, routesData)
			if err != nil {
				firstErr = errors.New("unable to set routes").Base(err)
				if ignored(family, firstErr) {
					continue
				}
				if err == windows.ERROR_NOT_FOUND {
					goto startOver
				}
				return firstErr
			}
		}
		ipif, err := t.luid.IPInterface(family)
		if err != nil {
			if ignored(family, errors.New("unable to get the interface").Base(err)) {
				continue
			}
			return err
		}
		ipif.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
		ipif.DadTransmits = 0
		ipif.ManagedAddressConfigurationSupported = false
		ipif.OtherStatefulConfigurationSupported = false
		if family == windows.AF_INET && (address4 || route4) || family == windows.AF_INET6 && (address6 || route6) {
			ipif.NLMTU = t.options.MTU
		}
		if family == windows.AF_INET && route4 || family == windows.AF_INET6 && route6 {
			ipif.UseAutomaticMetric = false
			ipif.Metric = 0
		}
		err = ipif.Set()
		if err != nil {
			firstErr = errors.New("unable to set metric and MTU").Base(err)
			if ignored(family, firstErr) {
				continue
			}
			if err == windows.ERROR_NOT_FOUND {
				goto startOver
			}
			return firstErr
		}
		err = t.luid.SetDNS(family, dns, nil)
		if err != nil {
			firstErr = errors.New("unable to set DNS").Base(err)
			if ignored(family, firstErr) {
				continue
			}
			if err == windows.ERROR_NOT_FOUND {
				goto startOver
			}
			return firstErr
		}
	}

	// Elarni: every interface has its own routes to multicast and the limited broadcast, and the
	// TUN's metric 0 makes its own win, so LAN discovery that an app sends without choosing an
	// interface went into the TUN, where it reaches no device. When the routes leave discovery out,
	// those of the TUN get a metric that any other interface beats, now and whenever Windows sets
	// them again, so it stays on the physical network. They are not deleted, as the TUN's own
	// multicast (IPv6 neighbor discovery) names the interface and still needs one. Routes that
	// take everything (Block traffic without VPN) add their own to it instead, above.
	if len(routesData) > 0 {
		if discovery := discoveryLeft; len(discovery) > 0 {
			cbd, err := winipcfg.RegisterRouteChangeCallback(func(notificationType winipcfg.MibNotificationType, route *winipcfg.MibIPforwardRow2) {
				if notificationType != winipcfg.MibDeleteInstance && route != nil && route.InterfaceLUID == t.luid &&
					route.Metric < discoveryMetric && slices.Contains(discovery, route.DestinationPrefix.Prefix()) {
					// Not from within the notification itself, which Windows delivers on its own thread.
					go func(row winipcfg.MibIPforwardRow2) { _ = demoteRoute(&row) }(*route)
				}
			})
			if err != nil {
				return err
			}
			t.cbd = cbd
			if err := t.demoteRoutesTo(discovery); err != nil {
				return errors.New("unable to leave LAN discovery to the physical network").Base(err)
			}
		}
	}

	// Windows lists the TUN's DNS servers among the system's ones, which Go's
	// resolver queries for Xray's own lookups past the TUN, where they lead
	// nowhere or back into Xray. Not skipped are those another interface uses
	// as well, as that could leave no server at all. As those can change at
	// any time, they are looked at again as often as Go rereads its servers.
	if len(dns) > 0 {
		skipped, err := tunOnlyDNS(t.luid, dns)
		if err != nil {
			skipped = dns
		}
		internet.SkipDNSServers(skipped)
		t.skipStop, t.skipDone = make(chan struct{}), make(chan struct{})
		go func() {
			defer close(t.skipDone)
			ticker := time.NewTicker(5 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ticker.C:
					if skipped, err := tunOnlyDNS(t.luid, dns); err == nil {
						internet.SkipDNSServers(skipped)
					}
				case <-t.skipStop:
					return
				}
			}
		}()
	}

	// Keep Windows from registering the TUN's addresses, and the host name
	// with them, through dynamic DNS updates. Best effort.
	if address4 || address6 {
		if err := disableDNSRegistration(t.luid, dns); err != nil {
			errors.LogDebugInner(context.Background(), err, "[tun] unable to disable DNS registration")
		}
	}

	// With autoSystemWfpBlockLeak, once the system routes lead to the TUN,
	// keep the protocols and ports given ("dns" stands for those of DNS),
	// Windows' DNS Client service, an IP version no route of which leads to
	// the TUN ("misconfigtun"), or everything ("all", or "allexceptlan" but
	// for the local network), to the addresses of a CIDR or to all, from
	// leaving through the other interfaces. The TUN's own addresses do not
	// matter: without one of a version in gateway, Windows gives it a
	// link-local one.
	leaks, err := ExpandWfpBlockLeak(t.options.AutoSystemWfpBlockLeak)
	if err != nil {
		return err
	}
	// With IPv6 off by DisabledComponents, IPv6 setup failures are only logged,
	// and IPv6 still works until the reboot that applies it. So "misconfigtun"
	// then blocks IPv6 outside the TUN whatever the routes.
	block := newLeakFilters(leaks, route4, route6 && !off6)
	if route4 || route6 {
		dnsClient := func(l leak) bool { return l.name == "windnsclient" }
		if slices.ContainsFunc(block, dnsClient) && !dnsClientUsesAnyPort() {
			block = slices.DeleteFunc(block, dnsClient)
			errors.LogInfo(context.Background(), "[tun] windnsclient skipped: before Windows 11 and Server 2022, the DNS Client service only queries port 53")
		}
		if block.systemDNS() && len(dns) == 0 {
			return errors.New("keeping the system's DNS inside the TUN needs dns to be set")
		}
	}
	if blocked := block.String(); (route4 || route6) && blocked != "" {
		if t.wfp, err = blockLeaks(t.luid, block); err != nil {
			// Rather no TUN than a leaking one.
			return errors.New("unable to block ", blocked, " outside the TUN (remove autoSystemWfpBlockLeak to run without)").Base(err)
		}
		errors.LogInfo(context.Background(), "[tun] blocked outside the TUN: ", blocked)
		covered := slices.Clone(addresses)
		for _, route := range routesData {
			covered = append(covered, route.Destination)
		}
		for _, server := range dnsOutsideTUN(dns, covered, block) {
			errors.LogWarning(context.Background(), "[tun] DNS server ", server, " is in neither gateway nor autoSystemRoutingTable, so queries to it cannot go through the TUN and are blocked")
		}
		// With updater, the dialer controllers bind Xray's own sockets to the
		// physical interface.
		if block.systemDNS() && updater != nil {
			t.resolver = resolveOnOwn()
		}
	}

	if updater != nil {
		// Xray's own connections have to stay out of the IP versions routed
		// to the TUN, which needs Windows to honor the binding to updater's
		// interface.
		if route4 {
			t.guard.families = append(t.guard.families, windows.AF_INET)
		}
		if route6 {
			t.guard.families = append(t.guard.families, windows.AF_INET6)
		}
		t.guard.check()
		// Only a registered callback goes into the fields: a nil pointer in
		// them would not compare equal to nil in Close.
		cbr, err := winipcfg.RegisterRouteChangeCallback(func(notificationType winipcfg.MibNotificationType, route *winipcfg.MibIPforwardRow2) {
			updater.Update()
			t.guard.check()
		})
		if err != nil {
			return err
		}
		t.cbr = cbr
		cbi, err := winipcfg.RegisterInterfaceChangeCallback(func(notificationType winipcfg.MibNotificationType, iface *winipcfg.MibIPInterfaceRow) {
			updater.Update()
			t.guard.check()
		})
		if err != nil {
			return err
		}
		t.cbi = cbi
	}
	// Elarni: flush Windows' DNS resolver cache in the background on connect.
	// Right after adapter setup, DnsFlushResolverCache stalls ~0.6-1.2 s behind
	// Dnscache's interface-change work, delaying the connected state while IP
	// traffic already flows. Close keeps the flush synchronous.
	if len(dns) > 0 || route4 || route6 {
		windowsDNSFlusher.trigger()
	}
	return nil
}

// sessionLost reports whether Wintun's driver has ended the session, or may be ending it (Elarni). The driver closes
// the handle, takes the adapter down and marks the end of the ring last, and the adapter being down is what ends a
// connection. So only an adapter that is up has its session for sure; one whose session just began gets wait for it.
func sessionLost(receive func() error, status func() (winipcfg.IfOperStatus, error), wait time.Duration) bool {
	for deadline := time.Now().Add(wait); ; time.Sleep(time.Millisecond) {
		if go_errors.Is(receive(), windows.ERROR_HANDLE_EOF) {
			return true
		}
		oper, err := status()
		if err == nil && oper == winipcfg.IfOperStatusUp {
			return false
		}
		if time.Now().After(deadline) {
			return true
		}
	}
}

func (t *WindowsTun) Close() error {
	t.closing.Store(true)
	t.readMu.Lock()
	defer t.readMu.Unlock()
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	if t.closed {
		return nil
	}
	t.closed = true
	if t.diagnosticStop != nil {
		close(t.diagnosticStop)
	}

	if t.cbr != nil {
		t.cbr.Unregister()
	}
	if t.cbi != nil {
		t.cbi.Unregister()
	}
	if t.cbd != nil {
		t.cbd.Unregister()
	}
	t.guard.restore()
	// Ending the session first takes the adapter media-down, so Windows stops
	// routing into it before its routes, addresses and DNS are removed (Elarni).
	var lost bool
	if t.session != (wintun.Session{}) {
		// ReadPacket may be waiting for a packet
		_ = windows.SetEvent(t.readWait)
		// When the adapter is disabled or removed, Wintun's driver ends the session and closes its handle in this
		// process. End would close that number again, which by then may be another handle's: a thread's of the Go
		// runtime ends the process. What End frees, the 16 MiB of rings, then stays until the process ends (Elarni).
		lost = sessionLost(func() error {
			_, err := t.session.ReceivePacket()
			return err
		}, func() (winipcfg.IfOperStatus, error) {
			row, err := t.luid.Interface()
			if err != nil {
				return 0, err
			}
			return row.OperStatus, nil
		}, time.Second)
		if !lost {
			t.session.End()
		}
	}
	// Only an adapter that captures nothing (no session, routes, addresses or DNS servers) is parked.
	var flushed error
	if t.luid != 0 {
		flushed = errors.Combine(t.flushRoutes(windows.AF_UNSPEC), t.luid.FlushIPAddresses(windows.AF_UNSPEC),
			t.luid.FlushDNS(windows.AF_INET), t.luid.FlushDNS(windows.AF_INET6))
	}
	if t.wfp != 0 {
		closeWFPEngine(t.wfp)
	}
	if t.resolver != nil {
		t.resolver.restore()
	}
	if t.skipStop != nil {
		close(t.skipStop)
		<-t.skipDone
	}
	internet.SkipDNSServers(nil)
	if !t.beforeStartFailed && (len(t.options.DNS) > 0 || len(t.options.AutoSystemRoutingTable) > 0) {
		_ = windowsDNSFlusher.flushSync()
	}
	// Closing the adapter of a session that was not ended here has the driver end it.
	if t.adapter != nil && (lost || !t.started || flushed != nil || t.park() != nil) {
		t.adapter.Close()
	}
	if t.diagnosticStop != nil {
		t.recordPackets()
		flightrecorder.Record(flightrecorder.Event{Name: "tun_closed", Connection: t.diagnosticID})
	}
	return nil
}

type savedResolver struct {
	preferGo bool
	dial     func(ctx context.Context, network, address string) (net.Conn, error)
}

// resolveOnOwn has Go resolve the names Xray would otherwise ask Windows for,
// on Xray's own sockets, which the dialer controllers bind to the physical
// interface, and skipping the TUN's DNS servers, as localdns does. Windows'
// resolver runs in the DNS Client service, whose queries the DNS filter lets
// through the TUN only, so Xray's own lookups, like of an outbound's server
// domain, would go into Xray again and could end up waiting on themselves.
//
// It changes net.DefaultResolver for the whole process, which covers every
// lookup that would reach Windows' resolver; restore undoes it.
func resolveOnOwn() *savedResolver {
	saved := &savedResolver{net.DefaultResolver.PreferGo, net.DefaultResolver.Dial}
	dialer := &net.Dialer{Control: func(network, address string, c syscall.RawConn) error {
		for _, ctl := range internet.Controllers {
			if err := ctl(network, address, c); err != nil {
				return err
			}
		}
		return nil
	}}
	// Go's resolver moves on to the next server right away when a dial fails.
	net.DefaultResolver.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if internet.IsSkippedDNSServer(address) {
			return nil, errors.New("skipped DNS server ", address)
		}
		// A socket of the server's IP version only needs that version bound
		// to the interface, which a dual-stack one would need both of.
		if ap, err := netip.ParseAddrPort(address); err == nil && (network == "udp" || network == "tcp") {
			if ap.Addr().Unmap().Is4() {
				network += "4"
			} else {
				network += "6"
			}
		}
		return dialer.DialContext(ctx, network, address)
	}
	net.DefaultResolver.PreferGo = true
	return saved
}

func (s *savedResolver) restore() {
	net.DefaultResolver.PreferGo = s.preferGo
	net.DefaultResolver.Dial = s.dial
}

// tunOnlyDNS returns those of servers, the TUN's DNS servers, that Go's
// resolver does not also get from another interface: one that is up and has
// a gateway, as it reads them.
func tunOnlyDNS(tun winipcfg.LUID, servers []netip.Addr) ([]netip.Addr, error) {
	adapters, err := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, winipcfg.GAAFlagIncludeGateways)
	if err != nil {
		return nil, err
	}
	var others []netip.Addr
	for _, adapter := range adapters {
		if adapter.LUID == tun || adapter.OperStatus != winipcfg.IfOperStatusUp || adapter.FirstGatewayAddress == nil {
			continue
		}
		for server := adapter.FirstDNSServerAddress; server != nil; server = server.Next {
			if addr, ok := netip.AddrFromSlice(server.Address.IP()); ok {
				others = append(others, addr.Unmap())
			}
		}
	}
	return slices.DeleteFunc(slices.Clone(servers), func(server netip.Addr) bool {
		return slices.Contains(others, server.Unmap())
	}), nil
}

// disableDNSRegistration turns off the dynamic DNS registration of the
// interface's addresses. dns are its DNS servers.
func disableDNSRegistration(luid winipcfg.LUID, dns []netip.Addr) error {
	guid, err := luid.GUID()
	if err != nil {
		return err
	}
	err = winipcfg.SetInterfaceDnsSettings(*guid, &winipcfg.DnsInterfaceSettings{
		Version: winipcfg.DnsInterfaceSettingsVersion1,
		Flags:   winipcfg.DnsInterfaceSettingsFlagRegistrationEnabled,
	})
	if err == nil || !go_errors.Is(err, windows.ERROR_PROC_NOT_FOUND) {
		return err
	}
	return disableDNSRegistrationByNetsh(luid, dns)
}

// disableDNSRegistrationByNetsh does it for Windows before 10 1809, which
// lacks SetInterfaceDnsSettings. The setting is the interface's, not the
// address family's, but netsh only applies it along with a DNS server, which
// replaces the IPv4 ones, so they are set again afterwards.
func disableDNSRegistrationByNetsh(luid winipcfg.LUID, dns []netip.Addr) error {
	row, err := luid.Interface()
	if err != nil {
		return err
	}
	server := "127.0.0.1" // any will do when there is no IPv4 one
	if i := slices.IndexFunc(dns, netip.Addr.Is4); i >= 0 {
		server = dns[i].String()
	}
	err = runNetsh("interface", "ipv4", "set", "dnsservers", "name="+strconv.FormatUint(uint64(row.InterfaceIndex), 10), "source=static", "address="+server, "register=none", "validate=no")
	return errors.Combine(err, luid.SetDNS(windows.AF_INET, dns, nil))
}

// runNetsh runs netsh.exe from the system directory. netsh reports some
// failures, like a syntax error, only in its output, even with exit code 0,
// so any output counts as a failure.
func runNetsh(args ...string) error {
	system32, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	cmd := exec.Command(filepath.Join(system32, "netsh.exe"), args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	output, err := cmd.CombinedOutput()
	if output = bytes.TrimSpace(output); err != nil || len(output) > 0 {
		return errors.New("netsh ", strings.Join(args, " "), ": ", string(output)).Base(err)
	}
	return nil
}

func (t *WindowsTun) Name() (string, error) {
	row, err := t.luid.Interface()
	if err != nil {
		return "", err
	}
	return row.Alias(), nil
}

func (t *WindowsTun) Index() (int, error) {
	row, err := t.luid.Interface()
	if err != nil {
		return 0, err
	}
	return int(row.InterfaceIndex), nil
}

// Window implements windowSizer: Wintun's ring holds far more than a 256 KiB TCP window.
func (t *WindowsTun) Window() int32 {
	return wintunTCPWindow
}

func (t *WindowsTun) allocateSendPacket(size int) ([]byte, error) {
	const maxOverflowRetries = 32
	for attempt := 0; ; attempt++ {
		t.writeMu.RLock()
		if t.closed || t.closing.Load() {
			t.writeMu.RUnlock()
			return nil, windows.ERROR_HANDLE_EOF
		}
		packet, err := t.session.AllocateSendPacket(size)
		if err == nil {
			return packet, nil
		}
		t.writeMu.RUnlock()
		if !go_errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) || attempt >= maxOverflowRetries {
			if t.diagnosticStop != nil {
				flightrecorder.Record(flightrecorder.Event{Name: "tun_write_error", Code: probe.Code(err), Connection: t.diagnosticID})
			}
			return nil, err
		}
		if attempt < 8 {
			procyield(30)
		} else {
			runtime.Gosched()
		}
	}
}

// WritePacket implements Tun: the two parts are copied into the ring of Wintun
func (t *WindowsTun) WritePacket(header, payload []byte) error {
	return t.WritePacketParts(header, [][]byte{payload})
}

// WritePacketParts implements partsWriter: header and payload slices are copied directly into the Wintun ring.
func (t *WindowsTun) WritePacketParts(header []byte, parts [][]byte) error {
	size := len(header)
	for _, p := range parts {
		size += len(p)
	}
	packet, err := t.allocateSendPacket(size)
	if err != nil {
		return err
	}
	off := copy(packet, header)
	for _, p := range parts {
		off += copy(packet[off:], p)
	}
	t.session.SendPacket(packet)
	t.writeMu.RUnlock()
	if t.diagnosticStop != nil {
		t.packetsWritten.Add(1)
		t.bytesWritten.Add(int64(size))
	}
	return nil
}

// ReadPacket implements Tun: it waits until Wintun has a packet and copies it out of the ring
func (t *WindowsTun) ReadPacket(b []byte) ([]byte, error) {
	for {
		t.readMu.Lock()
		if t.closed || t.closing.Load() {
			t.readMu.Unlock()
			// Elarni: the stack reads on after an error that does not say the tun is closed
			return nil, fmt.Errorf("%w: %w", os.ErrClosed, windows.ERROR_HANDLE_EOF)
		}
		if t.interrupted.Load() {
			t.readMu.Unlock()
			return nil, os.ErrDeadlineExceeded
		}
		packet, err := t.session.ReceivePacket()
		if err == nil {
			n := copy(b, packet)
			t.session.ReleaseReceivePacket(packet)
			t.readMu.Unlock()
			if t.diagnosticStop != nil {
				t.packetsRead.Add(1)
				t.bytesRead.Add(int64(n))
			}
			clampGuestMSS(b[:n])
			return b[:n], nil
		}
		t.readMu.Unlock()
		if !go_errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			if t.diagnosticStop != nil {
				flightrecorder.Record(flightrecorder.Event{Name: "tun_read_error", Code: probe.Code(err), Connection: t.diagnosticID})
			}
			if go_errors.Is(err, windows.ERROR_HANDLE_EOF) {
				// the session or its adapter has ended, for good: wireguard-go takes it as closed too
				err = fmt.Errorf("%w: %w", os.ErrClosed, err)
			}
			return nil, err
		}
		if t.closing.Load() {
			return nil, fmt.Errorf("%w: %w", os.ErrClosed, windows.ERROR_HANDLE_EOF)
		}
		if t.interrupted.Load() {
			return nil, os.ErrDeadlineExceeded
		}
		procyield(1)
		_, _ = windows.WaitForSingleObject(t.readWait, windows.INFINITE)
	}
}

// interruptReads ends ReadPacket for a hold (hold.go) without ending the session: one that waits for a packet is
// woken by the session's read event, which stays signaled for the next reader if none waits, and what Wintun
// queues meanwhile waits in its ring. The DNS cache is flushed as Close does (Elarni).
func (t *WindowsTun) interruptReads() error {
	t.interrupted.Store(true)
	_ = windows.SetEvent(t.readWait)
	if !t.beforeStartFailed && (len(t.options.DNS) > 0 || len(t.options.AutoSystemRoutingTable) > 0) {
		_ = windowsDNSFlusher.flushSync()
	}
	return nil
}

// resumeReads lets ReadPacket reach the session again (Elarni).
func (t *WindowsTun) resumeReads() error {
	t.interrupted.Store(false)
	return nil
}

const (
	IP_UNICAST_IF   = 31
	IPV6_UNICAST_IF = 31
)

func setinterface(network, address string, fd uintptr, iface *net.Interface) error {
	var index [4]byte
	binary.BigEndian.PutUint32(index[:], uint32(iface.Index))

	var err1, err2, err3, err4 error

	switch network {
	case "tcp6", "udp6", "ip6":
		dualStack := false
		if network == "udp6" {
			ipv6Only, err := windows.GetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, windows.IPV6_V6ONLY)
			if err != nil {
				return internet.NewBindError(err)
			}
			dualStack = ipv6Only == 0
		}
		err1 = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, IPV6_UNICAST_IF, iface.Index)
		if network == "udp6" {
			err2 = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, windows.IPV6_MULTICAST_IF, iface.Index)
		}
		// Only dual-stack UDP can send to both IPv4 and IPv6 destinations.
		if !dualStack {
			break
		}
		fallthrough
	case "tcp4", "udp4", "ip4":
		err3 = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, IP_UNICAST_IF, *(*int)(unsafe.Pointer(&index[0])))
		if network == "udp4" || network == "udp6" {
			err4 = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, windows.IP_MULTICAST_IF, *(*int)(unsafe.Pointer(&index[0])))
		}
	default:
		panic(network + " " + address)
	}

	if err := errors.Combine(err1, err2, err3, err4); err != nil {
		return internet.NewBindError(err)
	}
	return nil
}

func findOutboundInterface(tunIndex int, fixedName string) (*net.Interface, error) {
	if fixedName != "" {
		return net.InterfaceByName(fixedName)
	}

	r, err := winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
	if err != nil {
		return nil, err
	}
	lowestMetric := ^uint32(0)
	index := uint32(0)
	lowestMetricWifi := ^uint32(0)
	indexWifi := uint32(0)
	for i := range r {
		if r[i].DestinationPrefix.PrefixLength != 0 || r[i].InterfaceIndex == uint32(tunIndex) {
			continue
		}
		ifrow, err := r[i].InterfaceLUID.Interface()
		if err != nil || ifrow.OperStatus != winipcfg.IfOperStatusUp {
			continue
		}

		iface, err := r[i].InterfaceLUID.IPInterface(windows.AF_INET)
		if err != nil {
			iface, err = r[i].InterfaceLUID.IPInterface(windows.AF_INET6)
			if err != nil {
				continue
			}
		}

		if ifrow.Type == windows.IF_TYPE_IEEE80211 {
			if r[i].Metric+iface.Metric < lowestMetricWifi {
				lowestMetricWifi = r[i].Metric + iface.Metric
				indexWifi = r[i].InterfaceIndex
			}
			continue
		}
		if r[i].Metric+iface.Metric < lowestMetric {
			lowestMetric = r[i].Metric + iface.Metric
			index = r[i].InterfaceIndex
		}
	}
	if indexWifi != 0 {
		index = indexWifi
	}
	return net.InterfaceByIndex(int(index))
}

// outboundGuard keeps Windows to the binding of autoOutboundsInterface, which
// keeps Xray's own connections out of the TUN. With weak host send or
// forwarding on for an IP version on the bound interface, Windows sends them
// where the routes lead, into the TUN, from that interface's address, and
// drops what comes back to that address through the TUN, so they stall.
//
// For the IP versions routed to the TUN, weak host send is turned off on the
// bound interface while the TUN runs, and turned on again when the TUN stops
// or another interface takes over. Forwarding is what Mobile Hotspot and
// Internet Connection Sharing need, so it is only reported.
type outboundGuard struct {
	sync.Mutex
	families   []winipcfg.AddressFamily
	luid       winipcfg.LUID            // of the interface last checked
	name       string                   // of that interface
	turnedOff  []winipcfg.AddressFamily // where weak host send was turned off on it
	forwarding bool                     // whether forwarding was on there
	stopped    bool
}

// check turns weak host send off on the bound interface, and warns when
// forwarding comes on there, but not again while it stays on.
func (g *outboundGuard) check() {
	g.Lock()
	defer g.Unlock()
	if g.stopped {
		return
	}
	var luid winipcfg.LUID
	var name string
	if iface := updater.Get(); iface != nil {
		luid, _ = winipcfg.LUIDFromIndex(uint32(iface.Index))
		name = iface.Name
	}
	if luid != g.luid {
		g.restoreLocked()
		g.luid, g.name = luid, name
		g.forwarding = false // to warn about the new interface as well
	}
	if luid == 0 {
		return
	}
	var forwarding []string
	for _, family := range g.families {
		row, err := luid.IPInterface(family)
		if err != nil {
			continue // the interface lacks that IP version
		}
		if row.ForwardingEnabled {
			forwarding = append(forwarding, familyName(family))
		}
		if !row.WeakHostSend {
			continue
		}
		if err := setWeakHostSend(row, false); err != nil {
			errors.LogWarningInner(context.Background(), err, "[tun] unable to turn weak host send off for ", familyName(family), " on ", name)
			continue
		}
		if !slices.Contains(g.turnedOff, family) {
			g.turnedOff = append(g.turnedOff, family)
			errors.LogInfo(context.Background(), "[tun] weak host send turned off for ", familyName(family), " on ", name, " while the TUN runs, as Windows would ignore autoOutboundsInterface")
		}
	}
	wasOn := g.forwarding
	g.forwarding = len(forwarding) > 0
	if g.forwarding && !wasOn {
		errors.LogWarning(context.Background(), "[tun] forwarding is on for ", strings.Join(forwarding, " and "), " on ", name, " (Mobile Hotspot and Internet Connection Sharing turn it on), so Windows ignores autoOutboundsInterface there, and Xray's own connections go into the TUN and stall: turn the hotspot off, or have it share the TUN instead of ", name)
	}
}

// restore turns weak host send on again where check turned it off, for good.
func (g *outboundGuard) restore() {
	g.Lock()
	defer g.Unlock()
	g.restoreLocked()
	g.stopped = true
}

func (g *outboundGuard) restoreLocked() {
	for _, family := range g.turnedOff {
		row, err := g.luid.IPInterface(family)
		if err == nil {
			err = setWeakHostSend(row, true)
		}
		if err != nil {
			errors.LogWarningInner(context.Background(), err, "[tun] unable to turn weak host send on again for ", familyName(family), " on ", g.name)
		}
	}
	g.turnedOff = nil
}

func setWeakHostSend(row *winipcfg.MibIPInterfaceRow, on bool) error {
	row.WeakHostSend = on
	if row.Family == windows.AF_INET {
		row.SitePrefixLength = 0 // as SetIpInterfaceEntry requires for IPv4
	}
	return row.Set()
}

func familyName(family winipcfg.AddressFamily) string {
	if family == windows.AF_INET {
		return "IPv4"
	}
	return "IPv6"
}
