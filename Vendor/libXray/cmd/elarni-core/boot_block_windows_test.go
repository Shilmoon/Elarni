//go:build windows

package main

import (
	"errors"
	"net"
	"os"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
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

func TestBootLiftServiceEndsWithTheLastUser(t *testing.T) {
	notification := windows.WTSSESSION_NOTIFICATION{SessionID: 3}
	notification.Size = uint32(unsafe.Sizeof(notification))
	change := func(event uint32) svc.ChangeRequest {
		return svc.ChangeRequest{Cmd: svc.SessionChange, EventType: event, EventData: uintptr(unsafe.Pointer(&notification))}
	}
	others := true
	var left []uint32
	ended := false
	service := bootLiftService{
		lift: func() (func(), error) { return func() { ended = true }, nil },
		signedIn: func(except uint32) bool {
			left = append(left, except)
			return others
		},
	}
	requests, status := make(chan svc.ChangeRequest), make(chan svc.Status, 8)
	done := make(chan uint32, 1)
	go func() { _, code := service.Execute(nil, requests, status); done <- code }()
	if first, second := <-status, <-status; first.State != svc.StartPending || second.State != svc.Running || second.Accepts&svc.AcceptSessionChange == 0 {
		t.Fatalf("started as %+v, %+v", first, second)
	}
	requests <- change(windows.WTS_SESSION_LOCK)
	requests <- change(windows.WTS_SESSION_LOGOFF) // another user stays
	requests <- svc.ChangeRequest{Cmd: svc.Interrogate, CurrentStatus: svc.Status{State: svc.Running}}
	if got := <-status; got.State != svc.Running || ended {
		t.Fatalf("the lift ended with a user signed in: %+v", got)
	}
	others = false
	requests <- change(windows.WTS_SESSION_LOGOFF)
	select {
	case code := <-done:
		if code != 0 || !ended || len(left) != 2 || left[1] != 3 {
			t.Fatalf("code %d, lift ended %t, asked about %v", code, ended, left)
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
