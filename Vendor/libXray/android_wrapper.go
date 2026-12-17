//go:build android

package libXray

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"syscall"

	c "github.com/xtls/libxray/controller"
	"github.com/xtls/libxray/dns"
	"github.com/xtls/libxray/xray"
	"github.com/xtls/xray-core/proxy/shadowquic"
	"github.com/xtls/xray-core/proxy/tun"
	xinternet "github.com/xtls/xray-core/transport/internet"
)

type DialerController interface {
	ProtectFd(int) bool
}

// SetTunFD duplicates the descriptor owned by VpnService. Pass -1 after startup
// or cancellation to release any duplicate that the core did not consume.
func SetTunFD(fd int) error { return tun.SetAndroidTunFD(fd) }

func SetAndroidSessionLimits(tcp, udp int) error {
	if tcp < 1 || tcp > 4096 || udp < 1 || udp > 4096 {
		return errors.New("invalid session limits")
	}
	tun.SetSessionLimits(tcp, udp)
	return nil
}

var requiredAndroidController struct {
	sync.RWMutex
	once  sync.Once
	value DialerController
}

// SetAndroidSocketController installs one required hook. Unlike the legacy
// advisory controllers, protection denial aborts TCP and UDP dialing. Updating
// the delegate does not append callbacks or retain obsolete service instances.
func SetAndroidSocketController(controller DialerController) {
	requiredAndroidController.Lock()
	requiredAndroidController.value = controller
	requiredAndroidController.Unlock()
	requiredAndroidController.once.Do(func() {
		xinternet.RequiredSocketController = func(network, address string, socket syscall.RawConn) error {
			requiredAndroidController.RLock()
			delegate := requiredAndroidController.value
			requiredAndroidController.RUnlock()
			if delegate == nil {
				return errors.New("Android socket protector unavailable")
			}
			protected := false
			if err := socket.Control(func(fd uintptr) { protected = delegate.ProtectFd(int(fd)) }); err != nil {
				return err
			}
			if !protected {
				return errors.New("Android socket protection denied")
			}
			return nil
		}
	})
}

// SetAndroidProtectDirectory names a directory private to the app where the ShadowQUIC client asks the
// core to protect its own sockets, as SetAndroidSocketController does for the core's (Elarni). Call it
// before the core starts.
func SetAndroidProtectDirectory(directory string) {
	shadowquic.SetProtectDirectory(directory)
}

// SetDNS installs or updates the Android VPN-aware process resolver. server
// lists comma-separated numeric IPv4 or bracketed IPv6 endpoints with ports.
func SetDNS(controller DialerController, server string) error {
	if controller == nil {
		return errors.New("dns dialer controller is nil")
	}
	return dns.SetDNS(server, func(fd uintptr) bool {
		return controller.ProtectFd(int(fd))
	})
}

// ResetDNS restores the resolver that was active before SetDNS, and leaves System DNS without one.
func ResetDNS() {
	dns.ResetDNS()
}

// SystemDNSNetwork is the physical network's own resolver as the app reaches it (Elarni): Android's
// DnsResolver.rawQuery on that Network, which applies the network's Private DNS, strict or
// opportunistic, itself. Ask sends a whole DNS message and returns at once; the app answers through
// SystemDNSAnswer or SystemDNSFailed with the same id. Cancel ends a question nothing waits for.
type SystemDNSNetwork interface {
	Ask(id int64, query []byte)
	Cancel(id int64)
}

// SetSystemDNSNetwork makes network what System DNS asks for the names a profile lists for it; nil
// leaves System DNS without one, so those names go to the profile's resolvers. Each call ends the
// questions of the network it replaces, and the core takes none of their answers.
func SetSystemDNSNetwork(network SystemDNSNetwork) {
	if network == nil {
		dns.SetSystemDNSNetwork(nil)
		return
	}
	dns.SetSystemDNSNetwork(network)
}

// SystemDNSAnswer gives the network's reply to the question id; an answer nothing waits for is dropped.
func SystemDNSAnswer(id int64, reply []byte) { dns.SystemDNSAnswer(id, reply) }

// SystemDNSFailed ends the question id without an answer, so the name goes to the profile's resolvers.
func SystemDNSFailed(id int64) { dns.SystemDNSFailed(id) }

// ProcessFinder -> implemented by apps to resolve UID from connection details.
// See RegisterProcessFinder.
type ProcessFinder interface {
	// FindProcessByConnection -> returns UID owning the connection, or -1.
	FindProcessByConnection(network, srcIP string, srcPort int, destIP string, destPort int) int
}

// CoreListener -> implemented by the app to hear that the running core changed by itself.
// See SetCoreListener.
type CoreListener interface {
	// OnCoreChanged -> the core stopped carrying traffic or its selector moved; ask getXrayState and readFailover.
	OnCoreChanged()
}

// SetCoreListener -> tells the app when the running core stopped by itself or its selector changed
// servers, so that it need not ask every 2 s (xray.SetCoreListener). Pass nil to unregister.
func SetCoreListener(listener CoreListener) {
	if listener == nil {
		xray.SetCoreListener(nil)
		return
	}
	xray.SetCoreListener(listener.OnCoreChanged)
}

// PolicyListener -> implemented by the app to hear that installed policy group state changed
// independently of CoreListener / global Recovery.
type PolicyListener interface {
	OnPolicyChanged()
}

// SetPolicyListener -> tells the app when installed policy group state changed (xray.SetPolicyListener).
// Pass nil to unregister.
func SetPolicyListener(listener PolicyListener) {
	if listener == nil {
		xray.SetPolicyListener(nil)
		return
	}
	xray.SetPolicyListener(listener.OnPolicyChanged)
}

// ActiveCoreSessionID returns the running core's session identifier, or empty when stopped.
func ActiveCoreSessionID() string { return xray.ActiveCoreSessionID() }

// SocketPathGeneration returns the monotonic physical network path generation counter.
func SocketPathGeneration() int64 { return int64(xinternet.PathGeneration()) }

// ReloadRouting reloads routing rules and outbounds for a legacy non-policy session.
// Policy-managed sessions and configs with policy markers fail closed.
func ReloadRouting(configJSON string) error { return xray.ReloadRouting(configJSON) }

// ReloadRoutingWithPolicy atomically reloads routing rules, outbounds, and the paired
// PolicyManifest for the active policy session, returning the updated PolicyGroupsSnapshot JSON.
func ReloadRoutingWithPolicy(configJSON, manifestJSON, session string, expectedRevision int64) (string, error) {
	if expectedRevision < 0 {
		return "", fmt.Errorf("%w: expectedRevision must be non-negative", xray.ErrPolicyInvalid)
	}
	if len(manifestJSON) > xray.MaxPolicyManifestBytes {
		return "", fmt.Errorf("%w: %w: manifest exceeds %d bytes", xray.ErrPolicyInvalid, xray.ErrPolicyManifestOversized, xray.MaxPolicyManifestBytes)
	}
	snap, err := xray.ReloadRoutingWithPolicy(configJSON, json.RawMessage(manifestJSON), session, uint64(expectedRevision))
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(&snap)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// CheckPolicyGroup requests a coalesced check of one installed fallback or url-test
// policy group for the expected session and revision. No caller-supplied URL is accepted.
func CheckPolicyGroup(session string, expectedRevision int64, groupSlot int) (string, error) {
	if CurrentReleasePolicyCapabilities().Selection < 1 {
		return "", fmt.Errorf("%w: policy group check disabled in this release stage", xray.ErrPolicyRuntimeUnsupported)
	}
	if session == "" {
		return "", fmt.Errorf("%w: invalid session", xray.ErrPolicyInvalid)
	}
	if expectedRevision < 0 {
		return "", fmt.Errorf("%w: expectedRevision must be non-negative", xray.ErrPolicyInvalid)
	}
	snap, err := xray.ReadPolicyGroups()
	if err != nil {
		return "", err
	}
	if snap.Session != session {
		return "", fmt.Errorf("%w: active policy session does not match", xray.ErrPolicySessionChanged)
	}
	if snap.Revision != uint64(expectedRevision) {
		return "", fmt.Errorf("%w: manifest revision mismatch", xray.ErrPolicyRevisionConflict)
	}
	if groupSlot < 0 || groupSlot >= len(snap.Groups) {
		return "", fmt.Errorf("%w: group slot %d out of bounds", xray.ErrPolicyInvalid, groupSlot)
	}
	switch snap.Groups[groupSlot].Strategy {
	case xray.PolicyStrategyFallback:
		if err := xray.CheckPolicyFallbackGroup(groupSlot); err != nil {
			return "", err
		}
	case xray.PolicyStrategyURLTest:
		if err := xray.CheckPolicyLatencyGroup(groupSlot); err != nil {
			return "", err
		}
	default:
		return "", fmt.Errorf("%w: group %d strategy %s does not support live checks", xray.ErrPolicyStrategyUnsupported, groupSlot, snap.Groups[groupSlot].Strategy)
	}
	updated, err := xray.ReadPolicyGroups()
	if err != nil {
		return "", err
	}
	if updated.Session != session {
		return "", fmt.Errorf("%w: active policy session does not match", xray.ErrPolicySessionChanged)
	}
	raw, err := json.Marshal(&updated)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// SocketPathChanged reports that the default network moved: new sockets now
// leave through another network, so the core moves its long-lived ones there.
func SocketPathChanged() { xinternet.SocketPathChanged() }

// RegisterProcessFinder -> registers process finder for per-app routing.
// Pass nil to unregister.
// sdkVersion = Build.VERSION.SDK_INT (unused: minSdk 30 always asks the callback).
func RegisterProcessFinder(finder ProcessFinder, sdkVersion int) {
	if finder == nil {
		c.RegisterProcessFinder(nil, 0)
		return
	}

	c.RegisterProcessFinder(func(network, srcIP string, srcPort int, destIP string, destPort int) int {
		return finder.FindProcessByConnection(network, srcIP, srcPort, destIP, destPort)
	}, sdkVersion)
}
