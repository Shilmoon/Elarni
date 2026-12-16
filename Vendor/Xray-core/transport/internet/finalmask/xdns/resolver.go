package xdns

import (
	"errors"
	"io"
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
	// of the query to leave at the rate of the account, and sends only if depart returns nil. The write of a
	// query that took its turn counts as under way until Send returns: the next turns count from then (Elarni)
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

// query is what Send of a resolver with workers hands to one of them: the worker has it take its turn to
// leave, by its deadline, and tells Send on left whether it leaves (Elarni).
type query struct {
	p        []byte
	deadline time.Time
	depart   func() error
	left     chan error
}

// handOver gives a copy of p to a free worker on sendCh and returns whether the query leaves. With every
// worker busy the query waits until its deadline or closeCh, and is dropped then without its turn.
func handOver(sendCh chan<- *query, closeCh <-chan struct{}, p []byte, deadline time.Time, depart func() error) error {
	q := &query{p: append([]byte(nil), p...), deadline: deadline, depart: depart, left: make(chan error, 1)}
	expired, stop := expiry(deadline)
	defer stop()
	select {
	case <-closeCh:
		return io.ErrClosedPipe
	case <-expired:
		return errSendDeadline
	case sendCh <- q:
		return <-q.left
	}
}

// take has a query that a worker got take its turn to leave, tells Send whether it leaves, and tells the
// worker whether to send it. A worker may get a query as its deadline passes: such a query does not leave.
func (q *query) take() bool {
	err := leave(q.deadline, q.depart)
	q.left <- err
	return err == nil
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
