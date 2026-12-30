package wireguard

import (
	"context"
	"encoding/hex"
	"fmt"
	gonet "net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	awg "github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/policy"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xctx "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/dice"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/flightrecorder"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

type Handler struct {
	ctx           context.Context // the outbound's: the device's sockets and lookups end with it
	parent        *proxyman.Handler
	conf          *DeviceConfig
	policyManager *policy.Instance
	dns           dns.Client

	streamSettings  *internet.MemoryStreamConfig
	uplinkCounter   stats.Counter
	downlinkCounter stats.Counter

	tun          tun.Device
	tnet         *Net
	dev          tunnelDevice
	bind         *bind         // dev's
	configured   bool          // dev accepted the config; until then each dial retries IpcSet
	pathDown     bool          // Elarni: a network change or a socket closing under the bind took dev down
	pathChanges  atomic.Uint64 // Elarni: the network changes pathChanged took, counted under mu
	rebinding    atomic.Bool   // Elarni: true while pathChanged runs dev.BindUpdate outside h.mu
	restored     uint64        // Elarni: the closed socket generation after which socketClosed last tried to bring dev up
	sleep        *sleepWatch   // expires dev's keys after a sleep (sleep.go)
	stopWatchers func()        // ends the rebind and sleep watchers of dev
	mu           sync.Mutex    // short bookkeeping lock; never held across BindUpdate/Up/Down
	pathMu       sync.Mutex    // serializes pathChanged, socketClosed, init-up, and Close's dev.Close
	diagnosticID uint64

	replacement internet.CarrierReplacement // Elarni: spaces the sockets that unanswered opens
}

func NewClient(ctx context.Context, conf *DeviceConfig) (*Handler, error) {
	parent := proxyman.FromContext(ctx)
	instance := runtime.MustFromContext(ctx)

	if len(conf.Peers) == 0 {
		return nil, errors.New("empty peers")
	}
	for _, peer := range conf.Peers {
		if peer.PublicKey == "" {
			return nil, errors.New("peer without publickey")
		}
		if peer.Endpoint == "" {
			return nil, errors.New("peer without endpoint")
		}
	}

	localAddresses := make([]netip.Addr, 0, len(conf.Endpoint))
	for _, localaddress := range conf.Endpoint {
		addr, err := netip.ParseAddr(localaddress)
		if err == nil {
			localAddresses = append(localAddresses, addr)
			continue
		}
		prefix, err := netip.ParsePrefix(localaddress)
		if err == nil {
			localAddresses = append(localAddresses, prefix.Addr())
			continue
		}
		return nil, err
	}

	kernelTunSupported, err := KernelTunSupported()
	if err != nil {
		errors.LogWarningInner(context.Background(), err, "Failed to check kernel TUN support")
	}
	var tun tun.Device
	var tnet *Net
	dnsServers := []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("1.0.0.1"), netip.MustParseAddr("2606:4700:4700::1111"), netip.MustParseAddr("2606:4700:4700::1001")}
	if len(conf.DnsServers) > 0 {
		dnsServers = nil
		for _, server := range conf.DnsServers {
			address, err := netip.ParseAddr(server)
			if err != nil {
				return nil, errors.New("invalid WireGuard DNS server")
			}
			dnsServers = append(dnsServers, address)
		}
	}
	if !conf.NoKernelTun && kernelTunSupported {
		errors.LogWarning(context.Background(), "Using kernel TUN")
		tun, tnet, err = createKernelTun(localAddresses, dnsServers, tunnelMTU(conf.Mtu, conf.Amnezia))
	} else {
		errors.LogWarning(context.Background(), "Using gVisor TUN")
		tun, tnet, _, err = CreateNetTUN(localAddresses, dnsServers, tunnelMTU(conf.Mtu, conf.Amnezia), true)
	}
	if err != nil {
		return nil, err
	}

	return &Handler{
		ctx:           ctx,
		parent:        parent,
		conf:          conf,
		policyManager: instance.Policy,
		dns:           instance.DNS,

		streamSettings:  parent.StreamSettings,
		uplinkCounter:   parent.UplinkCounter,
		downlinkCounter: parent.DownlinkCounter,

		tun:          tun,
		tnet:         tnet,
		diagnosticID: flightrecorder.NextID(),
	}, nil
}

var _ proxy.LargePacketCarrier = (*Handler)(nil)

// CarriesLargePackets implements proxy.LargePacketCarrier.
func (h *Handler) CarriesLargePackets() {}

// Process implements proxy.Outbound.Process.
func (h *Handler) Process(ctx context.Context, link *buf.Link) (processErr error) {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return errors.New("target not specified")
	}
	ob.Name = "wireguard"
	ob.CanSpliceCopy = 3
	diagnosticCtx := ctx
	if flightrecorder.Enabled() {
		diagnosticCtx = flightrecorder.WithConnection(ctx, flightrecorder.NextID())
		started := time.Now()
		h.diagnosticEvent(diagnosticCtx, "wg_flow_start", nil, map[string]int64{"network": int64(ob.Target.Network)})
		defer func() {
			h.diagnosticEvent(diagnosticCtx, "wg_flow_done", processErr, map[string]int64{"elapsed_ms": time.Since(started).Milliseconds()})
		}()
	}

	if err := h.init(ctx); err != nil {
		return err
	}

	var addr netip.Addr
	if ob.Target.Address.Family().IsDomain() {
		var ip net.IP
		// The name is asked, and a TCP connection opened, through the tunnel.
		err := h.parent.WatchDial(diagnosticCtx, false, func(ctx context.Context) (err error) {
			ip, err = h.resolveRemote(ctx, ob.Target.Address.String())
			return err
		})
		if err != nil {
			return errors.New("failed to resolve domain").Base(err)
		}
		addr, _ = netip.AddrFromSlice(ip)
	} else {
		addr, _ = netip.AddrFromSlice(ob.Target.Address.IP())
	}

	addrPort := netip.AddrPortFrom(addr, ob.Target.Port.Value())
	if !addrPort.IsValid() {
		return errors.New("invalid target ", ob.Target)
	}

	sessionPolicy := h.policyManager.ForLevel(0)
	connection := ctx // Elarni: ends when the connection is cut; ctx below also when it is idle
	ctx, cancel := context.WithCancel(ctx)
	timer := signal.CancelAfterInactivity(ctx, cancel, sessionPolicy.Timeouts.ConnectionIdle)
	exchange := proxy.NewExchange(ctx, timer, sessionPolicy.Timeouts, ob.Target)

	var reader buf.Reader
	var writer buf.Writer

	switch ob.Target.Network {
	case net.Network_TCP:
		var conn net.Conn
		var err error
		var started time.Time
		if flightrecorder.Enabled() {
			started = time.Now()
			h.diagnosticEvent(diagnosticCtx, "wg_tcp_dial_start", nil, map[string]int64{"family": diagnosticFamily(addr)})
		}
		err = h.parent.WatchDial(ctx, false, func(ctx context.Context) (err error) {
			if sessionPolicy.Timeouts.Handshake != 0 {
				timeoutCtx, timeoutCancel := context.WithTimeout(ctx, sessionPolicy.Timeouts.Handshake)
				defer timeoutCancel()
				ctx = timeoutCtx
			}
			conn, err = h.tnet.DialContextTCPAddrPort(ctx, addrPort)
			return err
		})
		if flightrecorder.Enabled() {
			h.diagnosticEvent(diagnosticCtx, "wg_tcp_dial_done", err, map[string]int64{"family": diagnosticFamily(addr), "elapsed_ms": time.Since(started).Milliseconds()})
		}
		if err != nil {
			if conn != nil {
				conn.Close()
			}
			return errors.New("failed to create TCP connection").Base(err)
		}
		session.ProbeHeard(ctx) // the site took the connection through the tunnel
		if flightrecorder.Enabled() {
			conn = flightrecorder.TrackConn(conn, flightrecorder.Connection(diagnosticCtx), uint32(xctx.IDFromContext(diagnosticCtx)), "wg_tcp")
		}
		defer conn.Close()
		// The bind has the traffic counters: here the account of the server counts alone.
		heard, asked, closed := h.parent.WatchFlow(ctx, conn, nil, nil)
		defer closed()
		conn = &stat.CounterConnection{Connection: conn, ReadCounter: heard, WriteCounter: asked}
		reader = buf.NewReader(conn)
		writer = buf.NewWriter(conn)
	case net.Network_UDP:
		conn, err := h.tnet.DialUDPAddrPort(netip.AddrPort{}, addrPort)
		if err != nil {
			return errors.New("failed to create UDP connection").Base(err)
		}
		packetConn := conn.(*net.PacketConnWrapper).PacketConn
		if flightrecorder.Enabled() {
			packetConn = flightrecorder.TrackPacketConn(packetConn, flightrecorder.Connection(diagnosticCtx), uint32(xctx.IDFromContext(diagnosticCtx)), "wg_udp")
		}
		defer packetConn.Close()
		heard, asked, closed := h.parent.WatchFlow(ctx, packetConn, nil, nil)
		defer closed()
		c := &udpConnClient{
			PacketConn:  &PacketCounterConnection{PacketConn: packetConn, ReadCounter: heard, WriteCounter: asked},
			resolveFunc: func(host string) (net.IP, error) { return h.resolveRemote(diagnosticCtx, host) },
			dest:        gonet.UDPAddrFromAddrPort(addrPort),
		}
		reader = c
		writer = c
	default:
		panic(ob.Target.Network)
	}

	requestFunc := func() error {
		return buf.Copy(link.Reader, writer, buf.UpdateActivity(timer))
	}

	responseFunc := func() error {
		return buf.Copy(reader, link.Writer, buf.UpdateActivity(timer))
	}

	if err := exchange.Run(ctx, link.Writer, requestFunc, responseFunc); err != nil {
		common.Interrupt(link.Reader)
		pipe.FailReply(connection, link.Writer)
		return errors.New("connection ends").Base(err)
	}

	return nil
}

func (h *Handler) Close() (err error) {
	h.mu.Lock()
	stopWatchers := h.stopWatchers
	h.stopWatchers = nil
	dev, tunDev := h.dev, h.tun
	h.dev = nil
	h.tun = nil
	h.mu.Unlock()
	if stopWatchers != nil {
		stopWatchers()
	}
	h.pathMu.Lock()
	defer h.pathMu.Unlock()
	if dev != nil {
		dev.Close()
	} else if tunDev != nil {
		tunDev.Close()
	}
	return nil
}

// A device closes h.tun when it closes, so h keeps one device until Close and a
// failed start leaves it for the next dial to retry.
func (h *Handler) newDevice(ctx context.Context) tunnelDevice {
	resolveFunc := h.resolveLocal
	listenFunc := func() (_ net.PacketConn, tracked bool, listenErr error) {
		if flightrecorder.Enabled() {
			started := time.Now()
			h.diagnosticEvent(context.Background(), "wg_bind_start", nil, nil)
			defer func() {
				h.diagnosticEvent(context.Background(), "wg_bind_done", listenErr, map[string]int64{"elapsed_ms": time.Since(started).Milliseconds()})
			}()
		}
		dest, err := net.ParseDestination("udp:" + h.conf.Peers[0].Endpoint)
		if err != nil {
			return nil, false, err
		}
		// Elarni: WireGuard carries on from another interface: after a network change the socket may move there.
		socketCtx := internet.ContextWithMovableSocket(ctx)
		// Elarni: a UDP mask returns its own PacketConn (e.g. udphop) rather than the inner system
		// UDP socket, so closing an inner socket may not surface as net.ErrClosed to the bind.
		// Treat masked binds as untracked so pathChanged rebinds them on a network change.
		masked := len(h.streamSettings.FinalMask.UDPMasks()) > 0
		var moves atomic.Bool
		if !masked {
			socketCtx = internet.ContextWithTrackedSocket(socketCtx, func() { moves.Store(true) })
		}
		conn, err := h.streamSettings.FinalMask.DialUDP(socketCtx, dest)
		if err != nil {
			return nil, false, err
		}
		pktConn, _ := internet.PacketConnFromConn(conn)
		// through another outbound it is not a socket of the bind's own
		if _, isUDP := pktConn.(*gonet.UDPConn); isUDP && !masked {
			tracked = moves.Load()
		}
		if h.uplinkCounter != nil || h.downlinkCounter != nil {
			pktConn = &PacketCounterConnection{
				PacketConn:   pktConn,
				ReadCounter:  h.downlinkCounter,
				WriteCounter: h.uplinkCounter,
			}
		}
		if flightrecorder.Enabled() {
			pktConn = flightrecorder.TrackPacketConn(pktConn, h.diagnosticID, 0, "wg_transport")
		}
		return pktConn, tracked, nil
	}
	bind := &bind{resolveFunc: resolveFunc, listenFunc: listenFunc, reserved: h.conf.Reserved, preserveHeader: h.conf.Amnezia, pathChanges: &h.pathChanges}
	logger := &device.Logger{
		Verbosef: func(format string, args ...any) {
			log.Record(&log.GeneralMessage{
				Severity: log.Severity_Debug,
				Content:  fmt.Sprintf(format, args...),
			})
		},
		Errorf: func(format string, args ...any) {
			log.Record(&log.GeneralMessage{
				Severity: log.Severity_Error,
				Content:  fmt.Sprintf(format, args...),
			})
		},
	}
	var dev tunnelDevice
	if h.conf.Amnezia {
		dev = amneziaDevice{awg.NewDevice(adaptAmneziaTUN(h.tun), &amneziaBind{bind}, &awg.Logger{Verbosef: logger.Verbosef, Errorf: logger.Errorf})}
	} else {
		dev = wireguardDevice{device.NewDevice(h.tun, bind, logger)}
	}
	bind.downFunc = h.socketClosed
	bind.unanswered, bind.keepalive = h.unanswered, [2]int{device.MessageKeepaliveSize, device.MessageKeepaliveSize}
	if h.conf.Amnezia {
		bind.keepalive = amneziaKeepaliveSizes(h.conf.AmneziaSettings)
	}
	h.bind = bind
	// Elarni: after a sleep the server may have dropped the keys the engine still thinks fresh.
	var peers [][32]byte
	for _, peer := range h.conf.Peers {
		var key [32]byte
		if n, err := hex.Decode(key[:], []byte(peer.PublicKey)); err == nil && n == len(key) {
			peers = append(peers, key)
		}
	}
	watch := newSleepWatch(readClocks, dev.IpcGet, dev.ExpireKeys, peers)
	bind.sleep, h.sleep = watch, watch
	// The socket keeps the interface it was bound to; reopen it on the new one.
	stopPathWatch := internet.WatchSocketPath(rebindGap, h.pathChanged)
	h.stopWatchers = func() { stopPathWatch(); watch.stop() }
	return dev
}

// amneziaKeepaliveSizes are the least and the largest size of a keepalive the engine sends with settings: it pads a
// keepalive as it pads data, by content_padding_addition, of which it leaves out what makes a datagram larger than
// DefaultUdpWindow, or else, with random_trailers, up to the size of any datagram.
func amneziaKeepaliveSizes(settings map[string]string) [2]int {
	s4, _ := strconv.Atoi(settings["s4"])
	var padding awg.UintRange
	_ = padding.FromString(settings["content_padding_addition"])
	trailers, _ := strconv.ParseBool(settings["random_trailers"])
	bare := awg.MessageKeepaliveSize + s4
	if padding.IsZero() && trailers {
		return [2]int{bare, awg.MaxMessageSize}
	}
	return [2]int{max(bare, min(bare+int(min(padding.Lo(), awg.MaxMessageSize)), awg.DefaultUdpWindow)), bare + int(min(padding.Hi(), awg.MaxMessageSize))}
}

// pathChanged reopens dev's socket after a network change. Elarni: a device that a change or a
// socket closing under the bind took down comes back up here, not only at the next dial, so that flows
// held through the tunnel recover without a new one. Up opens the socket itself; a rebind right after
// it would close the socket the first handshake initiation left from. A rebind that fails takes the
// device down until the next change or dial. Where the platform moves UDP sockets itself
// (internet.MovePacketSocket, Windows), an up device keeps a socket the platform moves: see below.
func (h *Handler) pathChanged() {
	h.pathMu.Lock()
	defer h.pathMu.Unlock()
	h.mu.Lock()
	// Elarni: counted before any return, so that a socket closing under the bind, whose report may come
	// after this change, finds that the change came: see socketClosed. Under pathMu: a change still waiting
	// for it brings the device up itself, and a report that counted it would bring it up twice.
	h.pathChanges.Add(1)
	dev, b, down := h.dev, h.bind, h.pathDown
	h.mu.Unlock()
	if dev == nil {
		return // closed
	}
	if down {
		if dev.Up() == nil {
			h.setPathDown(dev, false)
		}
		return
	}
	// Elarni: the platform keeps the socket on its adapter while that adapter still routes the peer, and
	// moves it to the adapter that does once it no longer does; a socket that closes under the bind takes
	// the device down for the branch above. A rebind would close a socket that still works and open one on
	// the adapter preferred now, which may drop the peer's UDP while the old one carries it. A socket the
	// platform does not move (pinned to an interface or a source, through another outbound, or wrapped in
	// a FinalMask) is reopened as everywhere else: an interface that came back under its name may have a
	// new index.
	if b.socketMoves() {
		return
	}
	h.rebind(dev)
}

// unanswered has the socket reopened, on another port, when the peer has answered nothing for frozenAfter. Elarni: a
// censor that freezes a flow, or a NAT that lost it, drops the datagrams of that port only, and both engines send
// every further handshake from it: the tunnel stayed dead until the network changed. The keys stay, so the next datagram
// carries on, and its flows with it. A server that is gone sees the reopened sockets further and further apart.
func (h *Handler) unanswered() {
	if !h.replacement.Allow() {
		return
	}
	go func() {
		h.pathMu.Lock()
		defer h.pathMu.Unlock()
		h.mu.Lock()
		dev, down := h.dev, h.pathDown
		h.mu.Unlock()
		if dev != nil && !down {
			errors.LogInfo(context.Background(), "WireGuard: no answer from the server for ", frozenAfter, ", sending from another port")
			h.rebind(dev)
		}
	}()
}

// rebind reopens the socket of dev, which is up. The caller holds pathMu.
func (h *Handler) rebind(dev tunnelDevice) {
	h.rebinding.Store(true)
	err := dev.BindUpdate()
	h.rebinding.Store(false)
	if err != nil {
		dev.Down()
		h.setPathDown(dev, true)
	}
}

// socketClosed takes dev down after the bind's socket of this generation closed under it. Elarni: the
// bind reports from a goroutine of its own, so the report can come after a change replaced that socket
// and brought the device back; it then does nothing. It can also come after the only change that would
// bring the device back, which found it up on a socket the platform moves and left it: when a change came
// after the socket opened, the device comes back up here at once, as that change would have brought it,
// once per closed socket. An Up that fails leaves the device down for the next change.
func (h *Handler) socketClosed(generation uint64) error {
	h.pathMu.Lock()
	defer h.pathMu.Unlock()
	h.mu.Lock()
	dev, b := h.dev, h.bind
	h.mu.Unlock()
	if dev == nil {
		return nil
	}
	opened, changes := b.opened()
	if opened != generation {
		return nil
	}
	h.mu.Lock()
	if h.dev != dev {
		h.mu.Unlock()
		return nil
	}
	h.pathDown = true
	h.mu.Unlock()
	if err := dev.Down(); err != nil {
		return err
	}
	h.mu.Lock()
	retryUp := h.dev == dev && h.pathChanges.Load() != changes && h.restored != generation
	if retryUp {
		h.restored = generation
	}
	h.mu.Unlock()
	if retryUp {
		if dev.Up() == nil {
			h.setPathDown(dev, false)
		}
	}
	return nil
}

// rebindGap is the shortest time between two rebinds; each loses the datagrams in flight.
const rebindGap = time.Second

// setPathDown records whether dev is down, unless Close took it meanwhile. The caller holds pathMu and not mu.
func (h *Handler) setPathDown(dev tunnelDevice, down bool) {
	h.mu.Lock()
	if h.dev == dev {
		h.pathDown = down
	}
	h.mu.Unlock()
}

func (h *Handler) init(ctx context.Context) error {
	h.mu.Lock()
	if h.tun == nil {
		h.mu.Unlock()
		return errors.New("closed")
	}
	if h.configured && !h.pathDown && (h.bind.isOpen() || h.rebinding.Load()) {
		sleep := h.sleep
		h.mu.Unlock()
		// Fast path: the device is already up (or rebinding in place), so new flows do not block
		// behind an in-flight pathChanged BindUpdate.
		sleep.dialing()
		return nil
	}
	h.mu.Unlock()

	h.pathMu.Lock()
	defer h.pathMu.Unlock()
	h.mu.Lock()
	if h.tun == nil {
		h.mu.Unlock()
		return errors.New("closed")
	}
	if h.configured {
		dev, sleep := h.dev, h.sleep
		h.mu.Unlock()
		if err := dev.Up(); err != nil {
			return err
		}
		h.setPathDown(dev, false)
		// Elarni: a dial after a long sleep waits for a new handshake instead of sending with keys
		// the server may have dropped.
		sleep.dialing()
		return nil
	}
	if h.dev == nil {
		// The device outlives the dial that starts it, but not the outbound.
		deviceCtx, _ := xctx.ContextWithParents(context.WithoutCancel(ctx), h.ctx)
		h.dev = h.newDevice(deviceCtx)
	}
	dev := h.dev
	h.mu.Unlock()
	var cfg strings.Builder
	cfg.WriteString("private_key=" + h.conf.SecretKey + "\n")
	keys := make([]string, 0, len(h.conf.AmneziaSettings))
	for key := range h.conf.AmneziaSettings {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		cfg.WriteString(key + "=" + h.conf.AmneziaSettings[key] + "\n")
	}
	for _, peer := range h.conf.Peers {
		cfg.WriteString("public_key=" + peer.PublicKey + "\n")
		if peer.PreSharedKey != "" {
			cfg.WriteString("preshared_key=" + peer.PreSharedKey + "\n")
		}
		cfg.WriteString("endpoint=" + peer.Endpoint + "\n")
		for _, ip := range peer.AllowedIps {
			cfg.WriteString("allowed_ip=" + ip + "\n")
		}
		if peer.KeepAlive != "" {
			cfg.WriteString("persistent_keepalive_interval=" + peer.KeepAlive + "\n")
		}
	}
	if err := dev.IpcSet(cfg.String()); err != nil {
		return err
	}
	h.mu.Lock()
	if h.dev != dev {
		h.mu.Unlock()
		return errors.New("closed")
	}
	h.configured = true
	h.mu.Unlock()
	return dev.Up()
}

// resolveLocal looks up the server's name for the device. Elarni: under the outbound's own context, not the dial's
// that starts the device: a flow's context asks the DNS by the outbound the flow goes to, which is this one and
// waits for the answer to start.
func (h *Handler) resolveLocal(host string) (net.IP, error) {
	return resolveDomain(host, h.conf.DomainStrategy, func(host string) ([]net.IP, error) {
		ips, _, err := h.dns.LookupIP(h.ctx, host, dns.IPOption{IPv4Enable: true, IPv6Enable: true})
		return ips, err
	})
}

func (h *Handler) resolveRemote(ctx context.Context, host string) (ip net.IP, resolveErr error) {
	if flightrecorder.Enabled() {
		started := time.Now()
		h.diagnosticEvent(ctx, "wg_dns_start", nil, nil)
		defer func() {
			addr, _ := netip.AddrFromSlice(ip)
			h.diagnosticEvent(ctx, "wg_dns_done", resolveErr, map[string]int64{"elapsed_ms": time.Since(started).Milliseconds(), "family": diagnosticFamily(addr)})
		}()
	}
	return resolveDomain(host, h.conf.DomainStrategy, func(host string) ([]net.IP, error) {
		addrs, err := h.tnet.LookupContextHost(ctx, host)
		if err != nil {
			return nil, err
		}
		ips := make([]net.IP, 0, len(addrs))
		for _, addr := range addrs {
			ips = append(ips, net.ParseIP(addr))
		}
		return ips, nil
	})
}

func resolveDomain(host string, strategy DeviceConfig_DomainStrategy, lookupIP func(host string) ([]net.IP, error)) (net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return ip, nil
	}
	ips, err := lookupIP(host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, dns.ErrEmptyResponse
	}
	var got4, got6 []net.IP
	for _, ip := range ips {
		if ip.To4() != nil {
			got4 = append(got4, ip)
		} else {
			got6 = append(got6, ip)
		}
	}
	var got []net.IP
	switch strategy {
	case DeviceConfig_FORCE_IP:
		got = ips
		return ips[dice.Roll(len(ips))], nil
	case DeviceConfig_FORCE_IP4:
		got = got4
	case DeviceConfig_FORCE_IP6:
		got = got6
	case DeviceConfig_FORCE_IP46:
		got = got4
		if len(got) == 0 {
			got = got6
		}
	case DeviceConfig_FORCE_IP64:
		got = got6
		if len(got) == 0 {
			got = got4
		}
	default:
		panic(strategy)
	}
	if len(got) == 0 {
		return nil, dns.ErrEmptyResponse
	}
	return got[dice.Roll(len(got))], nil
}

type udpConnClient struct {
	net.PacketConn
	resolveFunc func(host string) (net.IP, error)
	dest        *net.UDPAddr
	scratch     []byte
}

func (c *udpConnClient) ReadMultiBuffer() (buf.MultiBuffer, error) {
	// Read the whole datagram, then size its buffer to the data, as freedom does.
	if c.scratch == nil {
		c.scratch = make([]byte, buf.UDPSize)
	}
	n, addr, err := c.PacketConn.ReadFrom(c.scratch)
	if err != nil {
		return nil, err
	}
	b := buf.NewWithSize(int32(n))
	b.Write(c.scratch[:n])

	b.UDP = &net.Destination{
		Address: net.IPAddress(addr.(*net.UDPAddr).IP),
		Port:    net.Port(addr.(*net.UDPAddr).Port),
		Network: net.Network_UDP,
	}

	return buf.MultiBuffer{b}, nil
}

func (c *udpConnClient) WriteMultiBuffer(mb buf.MultiBuffer) error {
	for i, b := range mb {
		dst := c.dest
		if b.UDP != nil {
			if b.UDP.Address.Family().IsDomain() {
				ip, err := c.resolveFunc(b.UDP.Address.String())
				if err != nil {
					errors.LogErrorInner(context.Background(), err, "drop packet to ", b.UDP, " with size ", len(b.Bytes()))
					b.Release()
					continue
				}
				dst = &net.UDPAddr{
					IP:   ip,
					Port: int(b.UDP.Port),
				}
			} else {
				dst = b.UDP.RawNetAddr().(*net.UDPAddr)
			}
		}
		_, err := c.PacketConn.WriteTo(b.Bytes(), dst)
		if err != nil {
			buf.ReleaseMulti(mb[i:])
			return err
		}
		b.Release()
	}
	return nil
}

type PacketCounterConnection struct {
	net.PacketConn
	ReadCounter  stats.Counter
	WriteCounter stats.Counter
}

func (c *PacketCounterConnection) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	n, addr, err = c.PacketConn.ReadFrom(p)
	if err == nil && c.ReadCounter != nil {
		c.ReadCounter.Add(int64(n))
	}
	return
}

func (c *PacketCounterConnection) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	seq := stat.BeginWrite(c.WriteCounter)
	n, err = c.PacketConn.WriteTo(p, addr)
	if err == nil {
		stat.EndWrite(c.WriteCounter, seq, n)
	}
	return
}

// tunnelMTU keeps tunnel packets within the standard engine's message buffers, which the
// Elarni wireguard-go fork sizes for one packet; AmneziaWG keeps 64 KiB buffers for its padding.
func tunnelMTU(mtu int32, amnezia bool) int {
	if amnezia {
		return int(mtu)
	}
	return min(int(mtu), device.MaxContentSize)
}
