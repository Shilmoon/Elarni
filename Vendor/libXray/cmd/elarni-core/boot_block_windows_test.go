//go:build windows

package main

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
)

// The filters themselves, under keys of their own and gone with a restart: a test that is killed
// must not block this computer for good.
func TestBootBlockFiltersHoldAndLift(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an elevated token")
	}
	place := bootBlockPlace{
		sublayer: wfpGUID("5d0e6a0e-27d3-4a86-8e6d-2f3f7c1d9a10"),
		key:      wfpGUID("5d0e6a0e-27d3-4a86-8e6d-2f4000000000"),
		earlyKey: wfpGUID("5d0e6a0e-27d3-4a86-8e6d-2f4100000000"),
		passing:  true,
	}
	remove := func() error {
		return place.change(func(engine uintptr) error {
			return errors.Join(place.clear(engine), clearSublayer(engine, &place.sublayer))
		})
	}
	if err := errors.Join(remove(), place.prepare(), place.prepare()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := remove(); err != nil {
			t.Error("the test's filters are left:", err)
		}
	})
	// A connection that is refused, or not answered in time, got past the filters. Windows tells
	// nobody of a UDP packet it drops, so this asks over TCP.
	blocked := func(address string) bool {
		t.Helper()
		connection, err := net.DialTimeout("tcp", address, 300*time.Millisecond)
		if err == nil {
			connection.Close()
		}
		return errors.Is(err, windows.WSAEACCES)
	}
	const internet, router, loopback = "198.51.100.7:443", "192.168.177.1:53", "127.0.0.1:53"

	end, err := place.lift()
	if err != nil {
		t.Fatal(err)
	}
	// Another program's path: this process is then one of those held back.
	stranger := `C:\Windows\System32\svchost.exe`
	if err := errors.Join(place.write(stranger), place.write(stranger)); err != nil {
		t.Fatal(err)
	}
	if blocked(internet) || blocked(router) {
		t.Error("the filters block although they are lifted")
	}
	end()
	internetBlocked, routerBlocked, loopbackBlocked := blocked(internet), blocked(router), blocked(loopback)
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	err = place.write(executable)
	helperBlocked := blocked(internet)
	if removed := remove(); removed != nil {
		t.Fatal(removed)
	}
	if !internetBlocked || !routerBlocked || loopbackBlocked {
		t.Errorf("blocked: internet %t, the router's resolver %t, loopback %t; want true, true, false", internetBlocked, routerBlocked, loopbackBlocked)
	}
	if err != nil || helperBlocked {
		t.Errorf("the helper's own connection is blocked: %t (%v)", helperBlocked, err)
	}
	if blocked(internet) {
		t.Error("blocked after the filters were removed")
	}
}

// Windows reads the boot-time filters from its store before the filtering service runs, and a power cut may come at
// any moment: some generation of them is always stored as a whole. These stay in it if the test is killed, so they
// block an address that nobody has (RFC 5737).
func TestBootTimeFiltersAreAlwaysStored(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an elevated token")
	}
	place := bootBlockPlace{
		sublayer: wfpGUID("5d0e6a0e-27d3-4a86-8e6d-2f3f7c1d9a11"),
		key:      wfpGUID("5d0e6a0e-27d3-4a86-8e6d-2f4200000000"),
		earlyKey: wfpGUID("5d0e6a0e-27d3-4a86-8e6d-2f4300000000"),
	}
	remove := func() error {
		return place.change(func(engine uintptr) error {
			return errors.Join(place.clear(engine), clearSublayer(engine, &place.sublayer))
		})
	}
	if err := errors.Join(remove(), place.prepare()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := remove(); err != nil {
			t.Error("the test's filters are left:", err)
		}
	})
	store, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\BFE\Parameters\Policy\BootTime\Filter`, registry.QUERY_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	filters := func(count int) []guardFilter {
		made := make([]guardFilter, count)
		for i := range made {
			made[i] = guardFilter{weight: weightBlock, remote: netip.MustParsePrefix("198.51.100.9/32")}
		}
		return made
	}
	stored := func(when string, generation uint32, want int) {
		t.Helper()
		count := 0
		for index := range uint32(5) {
			if _, _, err := store.GetValue(place.earlyKeys(generation)(index).String(), nil); err == nil {
				count++
			}
		}
		if count != want {
			t.Errorf("%s: %d filters of generation %d are stored, want %d", when, count, generation, want)
		}
	}
	step := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	step(place.writeEarly(1, filters(3)))
	stored("first", 1, 3)
	// As at every start of a tunnel behind the block: what is there is not touched, and not even for a moment gone.
	step(place.writeEarly(1, filters(4)))
	stored("written again", 1, 3)
	step(place.addEarly(2, filters(2)))
	stored("interrupted on the way to the next generation", 1, 3)
	stored("interrupted on the way to the next generation", 2, 2)
	step(place.writeEarly(2, filters(2)))
	stored("the next generation", 1, 0)
	stored("the next generation", 2, 2)
	step(place.change(place.clear))
	stored("turned off", 2, 0)
	step(place.writeEarly(2, filters(2)))
	stored("turned on again", 2, 2)
}

func TestBootLiftServiceEndsWithTheLastUser(t *testing.T) {
	var users, looks atomic.Int32
	users.Store(2)
	ended := false
	service := bootLiftService{
		lift:     func() (func(), error) { return func() { ended = true }, nil },
		signedIn: func() bool { looks.Add(1); return users.Load() > 0 },
	}
	requests, status := make(chan svc.ChangeRequest), make(chan svc.Status, 8)
	done := make(chan uint32, 1)
	go func() { _, code := service.Execute(nil, requests, status); done <- code }()
	if first, second := <-status, <-status; first.State != svc.StartPending || second.State != svc.Running || second.Accepts&svc.AcceptSessionChange == 0 {
		t.Fatalf("started as %+v, %+v", first, second)
	}
	stays := func(why string) {
		t.Helper()
		requests <- svc.ChangeRequest{Cmd: svc.Interrogate, CurrentStatus: svc.Status{State: svc.Running}}
		if got := <-status; got.State != svc.Running {
			t.Fatalf("the lift ended %s: %+v", why, got)
		}
	}
	requests <- svc.ChangeRequest{Cmd: svc.SessionChange, EventType: windows.WTS_SESSION_LOCK}
	stays("when the screen was locked")
	if looks.Load() != 0 {
		t.Fatal("a locked screen is taken for a sign-out")
	}
	// The data Windows sends along is freed once it is delivered: reading this address would crash.
	requests <- svc.ChangeRequest{Cmd: svc.SessionChange, EventType: windows.WTS_SESSION_LOGOFF, EventData: 1}
	for looks.Load() < 2 {
		time.Sleep(time.Millisecond)
	}
	stays("with a user signed in")
	// Windows forgets the last user a moment after it announced the sign-out.
	users.Store(0)
	select {
	case code := <-done:
		if code != 0 || !ended {
			t.Fatalf("code %d, lift ended %t", code, ended)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the lift outlives the last user")
	}
}

func TestBootLiftServiceStopsWithoutALift(t *testing.T) {
	service := bootLiftService{lift: func() (func(), error) { return nil, windows.ERROR_ACCESS_DENIED }}
	status := make(chan svc.Status, 8)
	if _, code := service.Execute(nil, nil, status); code == 0 || len(status) != 1 {
		t.Fatalf("code %d after %d states: it must not say that it runs", code, len(status))
	}
}
