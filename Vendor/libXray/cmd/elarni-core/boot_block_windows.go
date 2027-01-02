//go:build windows

package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// On Windows the block is a set of persistent WFP filters, which every start of the computer brings
// back by itself, and its lift is a permit above them in a dynamic session. The demand-start service
// bootBlockService holds that session: where the service exists the option is on, and while it runs
// the block is lifted. So nothing is left to undo at a shutdown, or after a power cut.
//
// The service ends with the last signed-in user. Windows' fast startup signs the users out and
// hibernates the rest, the filtering service included: a lift that stayed would still be there at
// the next start.
const bootBlockService = "ElarniBootBlock"

const (
	fwpmFlagPersistent = 1 // FWPM_FILTER_FLAG_PERSISTENT and FWPM_SUBLAYER_FLAG_PERSISTENT
	fwpmFlagBootTime   = 2 // FWPM_FILTER_FLAG_BOOTTIME
)

// bootBlockPlace is where the filters live; tests use a place of their own.
type bootBlockPlace struct {
	sublayer windows.GUID
	key      windows.GUID // the first filter's; the others count on in its last four bytes
	earlyKey windows.GUID // the same for the filters of the time before the filtering service runs (earlyKeys)
	passing  bool         // a test's: nothing of it outlives a restart
}

func (place bootBlockPlace) flags(flag uint32) uint32 {
	if place.passing {
		return 0
	}
	return flag
}

var bootBlockFiltersPlace = bootBlockPlace{
	sublayer: wfpGUID("77613300-0b54-4297-808b-9e541e43cdc9"),
	key:      wfpGUID("e6e960c0-64ca-4b1b-aff9-3cfd00000000"),
	earlyKey: wfpGUID("e6e960c0-64ca-4b1b-aff9-3cfe00000000"),
}

func numberedKey(key windows.GUID) func(uint32) windows.GUID {
	return func(index uint32) windows.GUID {
		numbered := key
		binary.BigEndian.PutUint32(numbered.Data4[4:], index)
		return numbered
	}
}

// earlyKeys are the keys of a generation of bootTimeFilters, which is never above earlyGenerations.
func (place bootBlockPlace) earlyKeys(generation uint32) func(uint32) windows.GUID {
	return func(index uint32) windows.GUID { return numberedKey(place.earlyKey)(generation<<16 | index) }
}

const earlyGenerations = 16

// inTransaction runs change in one transaction of a session: all of it takes effect, or nothing.
func inTransaction(engine uintptr, change func() error) error {
	if code, _, _ := wfpBegin.Call(engine, 0); code != 0 {
		return syscall.Errno(code)
	}
	if err := change(); err != nil {
		wfpAbort.Call(engine)
		return err
	}
	if code, _, _ := wfpCommit.Call(engine); code != 0 {
		return syscall.Errno(code)
	}
	return nil
}

func (place bootBlockPlace) change(change func(engine uintptr) error) error {
	engine, err := openWFP()
	if err != nil {
		return err
	}
	defer wfpClose.Call(engine)
	return inTransaction(engine, func() error { return change(engine) })
}

// prepare makes the sublayer, which the lift needs before the first filter is there.
func (place bootBlockPlace) prepare() error {
	return place.change(func(engine uintptr) error {
		name, _ := windows.UTF16PtrFromString("Elarni: block internet until connected")
		sublayer := wfpSublayer{Key: place.sublayer, Display: wfpDisplay{Name: name, Description: name}, Flags: place.flags(fwpmFlagPersistent), Weight: 65535}
		code, _, _ := wfpAddSublayer.Call(engine, uintptr(unsafe.Pointer(&sublayer)), 0)
		if code != 0 && uint32(code) != uint32(windows.FWP_E_ALREADY_EXISTS) {
			return syscall.Errno(code)
		}
		return nil
	})
}

func (place bootBlockPlace) clear(engine uintptr) error {
	return errors.Join(clearFilters(engine, numberedKey(place.key)), place.clearEarly(engine, 0))
}

// clearEarly deletes the filters of the time before the filtering service runs, but those of keep.
func (place bootBlockPlace) clearEarly(engine uintptr, keep uint32) error {
	for generation := uint32(1); generation <= earlyGenerations; generation++ {
		if generation == keep {
			continue
		}
		if err := clearFilters(engine, place.earlyKeys(generation)); err != nil {
			return err
		}
	}
	return nil
}

// write replaces the filters with those that let executable's folder out.
func (place bootBlockPlace) write(executable string) error {
	outside, free, err := outsidePrograms(executable)
	if err != nil {
		return err
	}
	defer free()
	if err := place.change(func(engine uintptr) error {
		if err := clearFilters(engine, numberedKey(place.key)); err != nil {
			return err
		}
		return addGuardFilters(engine, numberedKey(place.key), place.sublayer, place.flags(fwpmFlagPersistent), bootBlockFilters(len(outside)), 0, nil, outside)
	}); err != nil {
		return err
	}
	return place.writeEarly(bootTimeGeneration, bootTimeFilters())
}

// writeEarly puts the filters of the time before the filtering service runs in place and then takes
// out those of other generations, so that an interruption never leaves the next start without any.
// A generation that is there stays as it is: it names no program that could have moved.
func (place bootBlockPlace) writeEarly(generation uint32, filters []guardFilter) error {
	if err := place.addEarly(generation, filters); err != nil {
		return err
	}
	return place.change(func(engine uintptr) error { return place.clearEarly(engine, generation) })
}

func (place bootBlockPlace) addEarly(generation uint32, filters []guardFilter) error {
	err := place.change(func(engine uintptr) error {
		return addGuardFilters(engine, place.earlyKeys(generation), place.sublayer, place.flags(fwpmFlagBootTime), filters, 0, nil, nil)
	})
	var code syscall.Errno
	if errors.As(err, &code) && uint32(code) == uint32(windows.FWP_E_ALREADY_EXISTS) {
		return nil // All of them: they were added in one transaction.
	}
	return err
}

// lift lets everything out until the returned function is called or this process ends.
func (place bootBlockPlace) lift() (func(), error) {
	engine, err := openWFPSession(fwpmSessionFlagDynamic)
	if err != nil {
		return nil, err
	}
	end := func() { wfpClose.Call(engine) }
	if err := inTransaction(engine, func() error {
		return addGuardFilters(engine, func(uint32) windows.GUID { return windows.GUID{} }, place.sublayer, 0, bootLiftFilters(), 0, nil, nil)
	}); err != nil {
		end()
		return nil, err
	}
	return end, nil
}

// bootBlockState says, for any account, whether the option is on and whether it blocks now.
func bootBlockState() (on, blocks bool) {
	service, closeService, err := openVPNService(bootBlockService, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return false, false
	}
	defer closeService()
	status, err := service.Query()
	return true, err != nil || status.State != svc.Running
}

func bootBlocks() bool {
	_, blocks := bootBlockState()
	return blocks
}

// setBootBlock turns the option on or off behind one consent prompt.
func setBootBlock(payload json.RawMessage) (any, error) {
	var request struct {
		Enabled bool `json:"enabled"`
	}
	if decodeStrictJSON(payload, &request) != nil {
		return nil, errors.New("invalid_vpn_request")
	}
	change := "off"
	if request.Enabled {
		change = "on"
	}
	helper, err := windowsHelper()
	if err != nil {
		return nil, err
	}
	if err := runElevated(helper, "--boot-block "+change); err != nil {
		return nil, err
	}
	return vpnServiceStatus(), nil
}

// changeBootBlock is the elevated side: on and off of setBootBlock, and the lift.
func changeBootBlock(change string) error {
	switch change {
	case "on":
		err := armBootBlock()
		if err != nil {
			err = errors.Join(err, removeBootBlock())
		}
		return err
	case "off":
		return removeBootBlock()
	case "lift":
		return errors.Join(clearStaleGuard(releaseGuard), liftBootBlock())
	}
	return errors.New("invalid_arguments")
}

// armBootBlock lifts the block before it makes it: this session goes on as it is.
func armBootBlock() error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	if err := bootBlockFiltersPlace.prepare(); err != nil {
		return err
	}
	if err := pointBootBlockService(executable); err != nil {
		return err
	}
	if err := liftBootBlock(); err != nil {
		return err
	}
	return bootBlockFiltersPlace.write(executable)
}

// pointBootBlockService has the service run from executable, and makes it if there is none.
func pointBootBlockService(executable string) error {
	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer manager.Disconnect()
	service, err := manager.OpenService(bootBlockService)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		service, err = manager.CreateService(bootBlockService, executable, mgr.Config{
			DisplayName:  "Elarni: internet unblocked",
			Description:  "While it runs, Block internet until connected is lifted. It starts with the VPN and ends when the last user signs out.",
			Dependencies: []string{"BFE"},
		}, "--boot-block", "service")
	} else if err == nil {
		var config mgr.Config
		if config, err = service.Config(); err == nil {
			config.BinaryPathName = windows.ComposeCommandLine([]string{executable, "--boot-block", "service"})
			err = service.UpdateConfig(config)
		}
	}
	if service != nil {
		defer service.Close()
	}
	if err != nil {
		return err
	}
	// A crash would block the internet of a user who is connected.
	return service.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart}}, 24*60*60)
}

// liftBootBlock starts the service and returns once the internet is open. Without the option
// there is nothing to lift.
func liftBootBlock() error {
	service, closeService, err := openVPNService(bootBlockService, windows.SERVICE_START|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		if on, _ := bootBlockState(); !on {
			return nil
		}
		return err
	}
	defer closeService()
	if err := service.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return err
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		status, err := service.Query()
		if err != nil {
			return err
		}
		if status.State == svc.Running {
			return nil
		}
		if status.State == svc.Stopped || time.Now().After(deadline) {
			return errors.New("boot_block_failed")
		}
	}
}

// renewBootBlock writes the filters again while they block, before a tunnel starts behind them. They
// know the helper by its path, whose volume number Windows may give to another disk.
func renewBootBlock() error {
	if !bootBlocks() {
		return nil
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	return bootBlockFiltersPlace.write(executable)
}

// stopBootBlock ends the lift for an update, which replaces the folder the service runs from.
// The returned function has the option use helper, the new copy, or the one it had when the update
// failed and helper is "", and lifts it again if it was.
func stopBootBlock() (resume func(helper string) error) {
	on, blocks := bootBlockState()
	if !on {
		return func(string) error { return nil }
	}
	if service, closeService, err := openVPNService(bootBlockService, windows.SERVICE_STOP|windows.SERVICE_QUERY_STATUS); err == nil {
		stopVPNService(service)
		closeService()
	}
	return func(helper string) error {
		var err error
		if helper != "" {
			err = errors.Join(pointBootBlockService(helper), bootBlockFiltersPlace.write(helper))
		}
		if !blocks {
			err = errors.Join(err, liftBootBlock())
		}
		return err
	}
}

// removeBootBlock takes the filters out before the lift, so that nothing is blocked in between.
func removeBootBlock() error {
	if err := bootBlockFiltersPlace.change(bootBlockFiltersPlace.clear); err != nil {
		return err
	}
	if service, closeService, err := openVPNService(bootBlockService, windows.SERVICE_STOP|windows.SERVICE_QUERY_STATUS|windows.DELETE); err == nil {
		stopVPNService(service)
		err := service.Delete()
		closeService()
		if err != nil && !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
			return err
		}
	} else if on, _ := bootBlockState(); on {
		return err
	}
	return bootBlockFiltersPlace.change(func(engine uintptr) error {
		return clearSublayer(engine, &bootBlockFiltersPlace.sublayer)
	})
}

// bootLiftService is bootBlockService. It takes no requests.
type bootLiftService struct {
	lift     func() (end func(), err error)
	signedIn func() bool
}

func (service bootLiftService) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	end, err := service.lift()
	if err != nil {
		return false, 1
	}
	defer end()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown | svc.AcceptSessionChange}
	// Windows can still know a user for a while after it announced the sign-out. Which session it
	// was is no help: the request's data is gone by the time it arrives here. So this looks until
	// nobody is signed in, less often after ten seconds: somebody else may stay for hours.
	var look <-chan time.Time
	looks := 0
	for {
		select {
		case request := <-requests:
			switch request.Cmd {
			case svc.Interrogate:
				status <- request.CurrentStatus
			case svc.SessionChange:
				if request.EventType == windows.WTS_SESSION_LOGOFF {
					look, looks = time.After(0), 0
				}
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				return false, 0
			}
		case <-look:
			if !service.signedIn() {
				status <- svc.Status{State: svc.StopPending}
				return false, 0
			}
			every := 100 * time.Millisecond
			if looks++; looks > 100 {
				every = 5 * time.Second
			}
			look = time.After(every)
		}
	}
}

// userSignedIn says whether any session has a user, whether at the screen or not. Only
// LocalSystem may ask.
func userSignedIn() bool {
	var first *windows.WTS_SESSION_INFO
	var count uint32
	if windows.WTSEnumerateSessions(0, 0, 1, &first, &count) != nil {
		return false
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(first)))
	for _, session := range unsafe.Slice(first, count) {
		var user windows.Token
		if windows.WTSQueryUserToken(session.SessionID, &user) == nil {
			user.Close()
			return true
		}
	}
	return false
}

func runBootBlockService() int {
	if service, err := svc.IsWindowsService(); err != nil || !service {
		return 1
	}
	if svc.Run(bootBlockService, bootLiftService{lift: bootBlockFiltersPlace.lift, signedIn: userSignedIn}) != nil {
		return 1
	}
	return 0
}
