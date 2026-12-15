package xdns

import (
	"errors"
	"net"
	"time"

	"github.com/xtls/xray-core/transport/internet/finalmask"
)

type Resolver interface {
	Addr() *net.UDPAddr
	Read(p []byte) (int, error)
	// Send sends p, or hands it over to be sent, and returns an error for a query that will not leave: after
	// Close, when the resolver could not send or take it before deadline, or when it failed to send it. The
	// zero time is no deadline. Right before it sends, the resolver calls depart, which waits for the turn
	// of the query to leave at the rate of the account, and sends only if depart returns nil (Elarni)
	Send(p []byte, deadline time.Time, depart func() error) error
	Close()
}

var (
	errSendDeadline = errors.New("xdns: the query did not leave before its deadline")
	errNoSocket     = errors.New("xdns: no socket to the resolver")
)

// expiry is a channel that gets a time at deadline, none for the zero time, and what stops its timer.
func expiry(deadline time.Time) (<-chan time.Time, func() bool) {
	if deadline.IsZero() {
		return nil, func() bool { return false }
	}
	timer := time.NewTimer(time.Until(deadline))
	return timer.C, timer.Stop
}

func NewResolver(config *ResolverProto, dialer *finalmask.Dialer) (Resolver, error) {
	switch config.Type {
	case "tcp":
		return NewTCPResolver(config, dialer)
	case "udp":
		return NewUDPResolver(config, dialer)
	case "https":
		return NewDOHResolver(config, dialer)
	default:
		return nil, errors.New("unknown type")
	}
}

// leave has a query that deadline still allows take its turn to leave, and tells whether it may be sent then.
func leave(deadline time.Time, depart func() error) error {
	passed := func() bool { return !deadline.IsZero() && !time.Now().Before(deadline) }
	if passed() {
		return errSendDeadline
	}
	if err := depart(); err != nil {
		return err
	}
	if passed() {
		return errSendDeadline
	}
	return nil
}
