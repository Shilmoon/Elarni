package net

import (
	"errors"
	"strconv"
	"testing"
	"time"
)

// androidLike answers as Elarni's Android finder: the UID while the socket exists,
// -1 with no error once it is gone and for an app the VPN leaves out.
type androidLike struct {
	owners map[uint16]int
	asked  chan uint16
}

func newAndroidLike() *androidLike {
	return &androidLike{owners: map[uint16]int{}, asked: make(chan uint16, 8)}
}

func (a *androidLike) find(_, _ string, srcPort uint16, _ string, _ uint16) (int, string, string, error) {
	uid, ok := a.owners[srcPort]
	if !ok {
		uid = -1
	}
	a.asked <- srcPort
	return uid, strconv.Itoa(uid), "", nil
}

// flow is the TUN's prefetch for a new flow from port; its lookup has ended when it returns.
func (a *androidLike) flow(t *testing.T, port Port) *SocketOwner {
	t.Helper()
	owner := prefetchSocketOwner(UDPDestination(ParseAddress("198.51.100.253"), port), UDPDestination(ParseAddress("142.250.1.1"), 443), a.find)
	if owner == nil {
		t.Fatal("no lookup for a new flow while a router has process rules")
	}
	select {
	case <-a.asked:
	case <-time.After(time.Second):
		t.Fatal("the owner was not asked for as the flow arrived")
	}
	return owner
}

func withProcessRules(t *testing.T) {
	HoldSocketOwnerPrefetch(1)
	t.Cleanup(func() { HoldSocketOwnerPrefetch(-1) })
}

func TestSocketOwnerIsTheOneFoundAsTheFlowArrived(t *testing.T) {
	// Vision refused the socket's flow, and the app closed the socket before routing asked.
	withProcessRules(t)
	app := newAndroidLike()
	app.owners[40000] = 10123
	owner := app.flow(t, 40000)
	delete(app.owners, 40000)
	for range 2 {
		if uid, name, _, err := owner.Find(); err != nil || uid != 10123 || name != "10123" {
			t.Fatalf("the flow of a socket closed since gave %d %q %v", uid, name, err)
		}
	}
	if len(app.asked) != 0 {
		t.Fatal("an owner that was found was asked for again")
	}
}

func TestSocketOwnerIsNoOtherFlowsOnThePort(t *testing.T) {
	// An app the VPN leaves out sends from a port that an app in it has just closed: the
	// lookup names nobody, and what the port's last flow was found to be must not stand in.
	withProcessRules(t)
	app := newAndroidLike()
	app.owners[40000] = 10123
	first := app.flow(t, 40000)
	delete(app.owners, 40000)
	second := app.flow(t, 40000)
	if uid, name, _, _ := second.Find(); uid != -1 || name != "-1" {
		t.Fatalf("the port's next flow took its last flow's owner: %d %q", uid, name)
	}
	if first.Same(second) || second.Same(first) {
		t.Fatal("a known owner is the same as an unknown one")
	}
	// Another app in the VPN is told apart as well, and the same one is not.
	app.owners[40000] = 10200
	third, fourth := app.flow(t, 40000), app.flow(t, 40000)
	if third.Same(first) || !third.Same(fourth) || !second.Same(second) {
		t.Fatal("owners told apart wrongly")
	}
}

func TestSocketOwnerNotFoundAtFirstIsAskedForOnceMore(t *testing.T) {
	answers := []error{errors.New("no VPN yet"), nil, nil}
	calls := 0
	owner := NewSocketOwner(func() (int, string, string, error) {
		calls++
		return 10123, "10123", "", answers[calls-1]
	})
	if uid, _, _, err := owner.Find(); uid != 10123 || err != nil || calls != 2 {
		t.Fatalf("%d %v after %d lookups", uid, err, calls)
	}
	calls = 0
	unknown := NewSocketOwner(func() (int, string, string, error) { calls++; return -1, "-1", "", nil })
	for range 3 {
		if uid, _, _, _ := unknown.Find(); uid != -1 {
			t.Fatalf("an unknown owner became %d", uid)
		}
	}
	if calls != 2 {
		t.Fatalf("%d lookups for one flow", calls)
	}
}

func TestSocketOwnerPrefetchWaitsForProcessRules(t *testing.T) {
	app := newAndroidLike()
	source, destination := TCPDestination(ParseAddress("198.51.100.253"), 40000), TCPDestination(ParseAddress("1.1.1.1"), 443)
	if SocketOwnerPrefetchWanted() || prefetchSocketOwner(source, destination, app.find) != nil {
		t.Fatal("prefetch on without process rules")
	}
	HoldSocketOwnerPrefetch(1)
	HoldSocketOwnerPrefetch(1)
	HoldSocketOwnerPrefetch(-1)
	if !SocketOwnerPrefetchWanted() || prefetchSocketOwner(source, destination, app.find) == nil {
		t.Fatal("prefetch off while a router has process rules")
	}
	HoldSocketOwnerPrefetch(-1)
	if SocketOwnerPrefetchWanted() {
		t.Fatal("prefetch on after the last router let go")
	}
}
