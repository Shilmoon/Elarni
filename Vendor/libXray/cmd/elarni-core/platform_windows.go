//go:build windows

package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
	"unsafe"

	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/windows"
)

type catalogEnvelope struct {
	Version  int             `json:"version"`
	Revision string          `json:"revision"`
	Catalog  json.RawMessage `json:"catalog"`
}

var catalogLease *os.File

func deviceVersion() string {
	version := windows.RtlGetVersion()
	return fmt.Sprintf("%d.%d.%d", version.MajorVersion, version.MinorVersion, version.BuildNumber)
}

// The VPN child records apart from this profile (recording_windows.go), so export reads both.
func recordingDirectories() []string { return windowsRecordingDirectories() }

func processElevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

var localProxyPath sync.Once

// watchLocalProxyPath tells the core in this process, a local proxy, that the network it dials
// through moved or the PC woke: no tunnel's owner watches it, and the core's failover would go on
// counting failures of a network that is gone. Its sockets stay as they are, on the system's
// routes; only a tunnel's are bound to the physical network (bindPhysicalRoutes).
func watchLocalProxyPath() {
	localProxyPath.Do(func() {
		watchPhysicalRoutes()
		go func() {
			sleep := newResumeClock(windowsSuspended)
			for range time.Tick(time.Second) {
				if sleep.resumed() {
					physicalNetwork.resume()
				}
			}
		}()
	})
}

func windowsAssetRoot() (string, error) {
	root, err := os.UserCacheDir()
	if err != nil {
		return "", errors.New("assets_unavailable")
	}
	return filepath.Join(root, "Elarni", "assets"), nil
}

func windowsCatalogRoot() (string, error) {
	root, err := os.UserCacheDir()
	if err != nil {
		return "", errors.New("storage_unavailable")
	}
	return filepath.Join(root, "Elarni"), nil
}

func windowsPingEndpoint(payload json.RawMessage) (any, error) {
	request, err := parsePingEndpointRequest(payload)
	if err != nil {
		return nil, err
	}
	if bindPhysicalRoutes() != nil {
		return nil, errors.New("ping_failed")
	}
	dialer := net.Dialer{Timeout: request.timeout, Control: internet.RequiredSocketController}
	started := time.Now()
	conn, err := dialer.Dial("tcp", net.JoinHostPort(request.address.String(), strconv.Itoa(request.port)))
	if err != nil {
		return nil, errors.New("ping_failed")
	}
	delay := time.Since(started).Milliseconds()
	conn.Close()
	return map[string]any{"delay": delay}, nil
}

func windowsOnPingLoaded(_ json.RawMessage, packetPath bool, _ map[string][]byte) (any, error, bool) {
	if !packetPath && bindPhysicalRoutes() != nil {
		return nil, errors.New("ping_failed"), true
	}
	return nil, nil, false
}

var windowsPlatform = desktopPlatform{
	assetRoot:        windowsAssetRoot,
	catalogRoot:      windowsCatalogRoot,
	runVPN:           runVPN,
	reloadVPN:        reloadVPN,
	stopVPN:          stopVPN,
	otherVPNNames:    otherVPNNames,
	otherVPNs:        otherVPNs,
	staleVPNGuard:    staleGuard,
	clearVPNGuard:    clearVPNGuard,
	vpnServiceStatus: vpnServiceStatus,
	setVPNService:    setVPNService,
	pingEndpoint:     windowsPingEndpoint,
	onPingLoaded:     windowsOnPingLoaded,
	acquireCatalog: func(root string) error {
		var err error
		catalogLease, err = acquireCatalog(root)
		return err
	},
	catalogOperation: catalogOperation,
}

func platformRequest(method string, payload json.RawMessage) (any, error, bool) {
	return dispatchDesktopRequest(windowsPlatform, method, payload)
}

func acquireCatalog(root string) (*os.File, error) {
	if os.MkdirAll(root, 0700) != nil {
		return nil, errors.New("storage_unavailable")
	}
	file, err := os.OpenFile(filepath.Join(root, "session.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, errors.New("storage_unavailable")
	}
	var overlap windows.Overlapped
	if windows.LockFileEx(windows.Handle(file.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &overlap) != nil {
		file.Close()
		return nil, errors.New("storage_busy")
	}
	// The OS releases this lock after parent EOF or any helper termination.
	return file, nil
}

func protectCatalog(data []byte, decrypt bool) ([]byte, error) {
	if len(data) == 0 || len(data) > maxMessage+4096 {
		return nil, errors.New("storage_corrupt")
	}
	in := windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}
	var out windows.DataBlob
	var err error
	if decrypt {
		err = windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	} else {
		err = windows.CryptProtectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	}
	if err != nil {
		return nil, errors.New("storage_corrupt")
	}
	buffer := unsafe.Slice(out.Data, int(out.Size))
	result := bytes.Clone(buffer)
	clear(buffer)
	_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return result, nil
}

func readCatalog(path string) (catalogEnvelope, error) {
	var envelope catalogEnvelope
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return catalogEnvelope{Version: 1}, nil
	}
	if err != nil {
		return envelope, errors.New("storage_unavailable")
	}
	defer file.Close()
	encrypted, err := io.ReadAll(io.LimitReader(file, maxMessage+4097))
	if err != nil {
		return envelope, errors.New("storage_unavailable")
	}
	plain, err := protectCatalog(encrypted, true)
	if err != nil {
		return envelope, err
	}
	defer clear(plain)
	if json.Unmarshal(plain, &envelope) != nil || envelope.Version != 1 || len(envelope.Revision) != 64 ||
		!json.Valid(envelope.Catalog) || len(envelope.Catalog) == 0 || envelope.Catalog[0] != '{' {
		return catalogEnvelope{}, errors.New("storage_corrupt")
	}
	return envelope, nil
}

// The lock and revision comparison cover other app instances and sessions.
// Only ciphertext reaches the temporary file and atomic replacement.
func catalogOperation(root, method string, payload json.RawMessage) (any, error) {
	if err := os.MkdirAll(root, 0700); err != nil {
		return nil, errors.New("storage_unavailable")
	}
	lock, err := os.OpenFile(filepath.Join(root, "catalog.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, errors.New("storage_unavailable")
	}
	defer lock.Close()
	var overlap windows.Overlapped
	if windows.LockFileEx(windows.Handle(lock.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &overlap) != nil {
		return nil, errors.New("storage_busy")
	}
	defer windows.UnlockFileEx(windows.Handle(lock.Fd()), 0, 1, 0, &overlap)
	path := filepath.Join(root, "catalog.dpapi")
	if method == "setAsideCatalog" {
		return setAsideCatalog(root, path, payload)
	}
	current, err := readCatalog(path)
	if err != nil {
		return nil, err // Never replace an unreadable catalog.
	}
	if method == "loadCatalog" {
		return current, nil
	}
	var incoming struct {
		Revision string          `json:"revision"`
		Catalog  json.RawMessage `json:"catalog"`
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&incoming) != nil || len(incoming.Catalog) > 12*1024*1024 ||
		len(incoming.Catalog) == 0 || incoming.Catalog[0] != '{' || !json.Valid(incoming.Catalog) {
		return nil, errors.New("invalid_catalog")
	}
	if incoming.Revision != current.Revision {
		return nil, errors.New("storage_conflict")
	}
	var revision [32]byte
	if _, err := rand.Read(revision[:]); err != nil {
		return nil, errors.New("storage_unavailable")
	}
	current = catalogEnvelope{Version: 1, Revision: hex.EncodeToString(revision[:]), Catalog: incoming.Catalog}
	plain, err := json.Marshal(current)
	if err != nil {
		return nil, errors.New("invalid_catalog")
	}
	defer clear(plain)
	encrypted, err := protectCatalog(plain, false)
	if err != nil {
		return nil, err
	}
	file, err := os.CreateTemp(root, ".catalog-")
	if err != nil {
		return nil, errors.New("storage_unavailable")
	}
	defer os.Remove(file.Name())
	_, writeErr := file.Write(encrypted)
	syncErr := file.Sync()
	closeErr := file.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil {
		return nil, errors.New("storage_unavailable")
	}
	from, e1 := windows.UTF16PtrFromString(file.Name())
	to, e2 := windows.UTF16PtrFromString(path)
	if e1 != nil || e2 != nil || windows.MoveFileEx(from, to, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH) != nil {
		return nil, errors.New("storage_unavailable")
	}
	return map[string]any{"revision": current.Revision}, nil
}

// setAsideCatalog moves a catalog that cannot be used to a new name in its
// folder, so the next load starts empty; nothing deletes it. The caller holds
// catalog.lock.
func setAsideCatalog(root, path string, payload json.RawMessage) (any, error) {
	rejected, err := setAsideRevision(payload)
	if err != nil {
		return nil, err
	}
	current, err := readCatalog(path)
	unusable, err := catalogUnusable(err, current, rejected)
	if err != nil {
		return nil, err
	}
	if !unusable {
		return map[string]any{"setAside": false}, nil
	}
	target, err := unreadableCatalogPath(root, ".dpapi")
	if err != nil {
		return nil, err
	}
	from, e1 := windows.UTF16PtrFromString(path)
	to, e2 := windows.UTF16PtrFromString(target)
	// Without MOVEFILE_REPLACE_EXISTING the move never replaces another file.
	if e1 != nil || e2 != nil || windows.MoveFileEx(from, to, windows.MOVEFILE_WRITE_THROUGH) != nil {
		return nil, errors.New("storage_unavailable")
	}
	return map[string]any{"setAside": true, "name": filepath.Base(target)}, nil
}
