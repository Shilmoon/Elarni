//go:build !linux && !darwin && !windows

package internet

import (
	goerrors "errors"
	"syscall"
	"time"
)

// deadPeerSettings: other systems get no dead-peer check, only the cut of a gone address.
type deadPeerSettings struct{}

func isAddressNotAvailable(err error) bool { return goerrors.Is(err, syscall.EADDRNOTAVAIL) }

func isNoRoute(err error) bool {
	return goerrors.Is(err, syscall.ENETUNREACH) || goerrors.Is(err, syscall.EHOSTUNREACH) || goerrors.Is(err, syscall.EADDRNOTAVAIL)
}

const (
	deadPeerMonitored = false
	sameSourceChecked = false
	downAddressSends  = false
)

func armDeadPeer(uintptr, checkKind) (deadPeerSettings, error) {
	return deadPeerSettings{}, goerrors.ErrUnsupported
}

func (deadPeerSettings) restore(uintptr) {}

type peerWatch struct{}

func newPeerWatch(uintptr, checkKind) peerWatch { return peerWatch{} }

func (*peerWatch) renew(uintptr, time.Time) bool { return false }

func (*peerWatch) silent(uintptr, time.Duration, time.Time) bool { return false }

func (*peerWatch) lossContinues() bool { return false }
