package internet

import (
	goerrors "errors"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// deadPeerSettings are a socket's own keepalive and retransmission limit, put back after the check.
// TCP_KEEPIDLE, TCP_KEEPINTVL and TCP_KEEPCNT need Windows 10 1709: before it only TCP_MAXRT is used, and a
// socket that only receives keeps its keepalive (SIO_KEEPALIVE_VALS sets but cannot read it back).
type deadPeerSettings struct {
	kind                                    checkKind // the check that changed them
	keepAlive, idle, interval, count, limit int32
	keepAliveRead, limitSet                 bool
}

func isAddressNotAvailable(err error) bool { return goerrors.Is(err, windows.WSAEADDRNOTAVAIL) }

// isNoRoute reports a probe that found no path to the server.
func isNoRoute(err error) bool {
	for _, no := range []error{windows.WSAENETUNREACH, windows.WSAEHOSTUNREACH, windows.WSAENETDOWN, windows.WSAEADDRNOTAVAIL} {
		if goerrors.Is(err, no) {
			return true
		}
	}
	return false
}

const (
	deadPeerMonitored = false
	// Elarni: a socket on the same source gets checkSameSource: keepalives for an idle receiver,
	// SIO_TCP_INFO for a sender (senderEvidence), never TCP_MAXRT.
	sameSourceChecked = true
	// A socket bound to an address cannot send through another adapter (the strong host model, the default):
	// an address whose adapter is down ends its sockets at once.
	downAddressSends = false
)

type deadPeerOption struct {
	level, name, check int32
	saved              *int32
}

func (saved *deadPeerSettings) keepAliveOptions() []deadPeerOption {
	idle, interval, count := deadPeerIdle, deadPeerIdle, deadPeerCount
	if saved.kind == checkSameSource {
		idle, interval, count = deadPeerSameSourceIdle, deadPeerSameSourceInterval, deadPeerSameSourceCount
	}
	return []deadPeerOption{
		{windows.SOL_SOCKET, windows.SO_KEEPALIVE, 1, &saved.keepAlive},
		{windows.IPPROTO_TCP, windows.TCP_KEEPIDLE, int32(idle.Seconds()), &saved.idle},
		{windows.IPPROTO_TCP, windows.TCP_KEEPINTVL, int32(interval.Seconds()), &saved.interval},
		{windows.IPPROTO_TCP, windows.TCP_KEEPCNT, int32(count), &saved.count},
	}
}

// TCP_MAXRT ends a connection that retransmitted that many seconds (0 = the system's default).
func (saved *deadPeerSettings) limitOption() deadPeerOption {
	return deadPeerOption{windows.IPPROTO_TCP, windows.TCP_MAXRT, int32(deadPeerTimeout.Seconds()), &saved.limit}
}

func getsockopt(fd uintptr, option deadPeerOption) (int32, error) {
	var value int32
	size := int32(unsafe.Sizeof(value))
	err := windows.Getsockopt(windows.Handle(fd), option.level, option.name, (*byte)(unsafe.Pointer(&value)), &size)
	return value, err
}

func setsockopt(fd uintptr, option deadPeerOption, value int32) error {
	return windows.Setsockopt(windows.Handle(fd), option.level, option.name, (*byte)(unsafe.Pointer(&value)), int32(unsafe.Sizeof(value)))
}

// armDeadPeer saves the socket's settings and sets those of the check of kind. checkSameSource never sets
// TCP_MAXRT: it would also end a live peer on a slow path.
func armDeadPeer(fd uintptr, kind checkKind) (deadPeerSettings, error) {
	saved := deadPeerSettings{kind: kind}
	limit := saved.limitOption()
	if kind == checkMoved {
		value, err := getsockopt(fd, limit)
		if err != nil {
			return saved, err
		}
		*limit.saved = value
	}
	saved.keepAliveRead = true
	for _, option := range saved.keepAliveOptions() {
		value, err := getsockopt(fd, option)
		if err != nil {
			saved.keepAliveRead = false
			break
		}
		*option.saved = value
	}
	if kind == checkMoved {
		if err := setsockopt(fd, limit, limit.check); err != nil {
			return saved, err
		}
		saved.limitSet = true
	} else if !saved.keepAliveRead {
		if _, ok := senderState(fd); !ok {
			return saved, goerrors.ErrUnsupported // neither keepalives nor the TCP state to read
		}
	}
	if saved.keepAliveRead {
		for _, option := range saved.keepAliveOptions() {
			if err := setsockopt(fd, option, option.check); err != nil {
				saved.restore(fd)
				return saved, err
			}
		}
	}
	return saved, nil
}

func (saved deadPeerSettings) restore(fd uintptr) {
	if saved.limitSet {
		limit := saved.limitOption()
		setsockopt(fd, limit, *limit.saved)
	}
	if saved.keepAliveRead {
		for _, option := range saved.keepAliveOptions() {
			setsockopt(fd, option, *option.saved)
		}
	}
}

// tcpInfoV0 is TCP_INFO_v0 (mstcpip.h, Windows 10 1703), which SIO_TCP_INFO returns for version 0.
type tcpInfoV0 struct {
	State             uint32
	Mss               uint32
	ConnectionTimeMs  uint64
	TimestampsEnabled bool
	RttUs             uint32
	MinRttUs          uint32
	BytesInFlight     uint32
	Cwnd              uint32
	SndWnd            uint32
	RcvWnd            uint32
	RcvBuf            uint32
	BytesOut          uint64
	BytesIn           uint64
	BytesReordered    uint32
	BytesRetrans      uint32
	FastRetrans       uint32
	DupAcksIn         uint32
	TimeoutEpisodes   uint32
	SynRetrans        uint8
}

const sioTCPInfo = windows.IOC_INOUT | windows.IOC_VENDOR | 39

// senderState reads the socket's sending for senderEvidence.
func senderState(fd uintptr) (senderSample, bool) {
	var version uint32 // TCP_INFO_v0
	var info tcpInfoV0
	var returned uint32
	err := windows.WSAIoctl(windows.Handle(fd), sioTCPInfo, (*byte)(unsafe.Pointer(&version)), uint32(unsafe.Sizeof(version)),
		(*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)), &returned, nil, 0)
	if err != nil || returned < uint32(unsafe.Offsetof(info.SynRetrans)) {
		return senderSample{}, false
	}
	return senderSample{
		bytesIn:  info.BytesIn,
		acked:    int64(info.BytesOut) - int64(info.BytesRetrans) - int64(info.BytesInFlight),
		inFlight: info.BytesInFlight,
		window:   info.SndWnd,
		dupAcks:  info.DupAcksIn,
		timeouts: info.TimeoutEpisodes,
		retrans:  info.BytesRetrans,
	}, true
}

// peerWatch reads the sending of a socket under checkSameSource; checkMoved has TCP_MAXRT instead.
type peerWatch struct {
	read   bool // SIO_TCP_INFO answered when the check began
	sender senderEvidence
}

func newPeerWatch(fd uintptr, kind checkKind) peerWatch {
	if kind != checkSameSource {
		return peerWatch{}
	}
	sample, ok := senderState(fd)
	return peerWatch{read: ok, sender: newSenderEvidence(sample, time.Now())}
}

// lossContinues: the check ends with its window; the system's own retransmission limit ends a sender the
// check missed.
func (*peerWatch) lossContinues() bool { return false }

func (w *peerWatch) renew(fd uintptr, now time.Time) bool {
	if !w.read {
		return false
	}
	sample, ok := senderState(fd)
	return ok && w.sender.renew(sample, now)
}

func (w *peerWatch) silent(fd uintptr, timeout time.Duration, now time.Time) bool {
	if !w.read {
		return false
	}
	sample, ok := senderState(fd)
	return ok && w.sender.stalled(sample, timeout, now)
}
