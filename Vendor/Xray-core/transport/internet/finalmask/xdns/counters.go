package xdns

import (
	"context"
	"errors"
	"sync/atomic"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

// Counters are what became of the questions and replies of the XDNS clients of one stream config since it was
// built (Elarni). They describe the transport only, not whether an application is served, and name no
// resolver, server or question.
type Counters struct {
	// Handlers is the number of stream configs added up, Clients the number of their clients open now
	Handlers uint64 `json:"handlers"`
	Clients  uint64 `json:"clients"`
	// ClientsRefused are the clients the account had no place for, Refused the questions it had no credit for
	ClientsRefused uint64 `json:"clientsRefused"`
	Refused        uint64 `json:"refused"`
	// Delayed are the questions that waited for their turn to leave
	Delayed uint64 `json:"delayed"`
	// Sent are the questions a UDP socket took the write of, HandedOver those a TCP or HTTPS worker took to
	// write later, SendFailed those that took their turn and were not written, and Unsent those dropped before
	// their turn: at their deadline, at Close or without a socket
	Sent       uint64 `json:"sent"`
	HandedOver uint64 `json:"handedOver"`
	SendFailed uint64 `json:"sendFailed"`
	Unsent     uint64 `json:"unsent"`
	// Expired are the questions a UDP socket wrote that got no answer within pendingTTL, each once, whether a
	// sweep, a late answer or Close finds them. A handed-over question does not expire: its worker may drop it
	Expired uint64 `json:"expired"`
	// Answered are the valid answers to questions that waited, those without a packet too, Rejected the other
	// replies: to no question that waits, late, malformed, truncated, with an error code, under another name
	// or with incomplete frames
	Answered uint64 `json:"answered"`
	Rejected uint64 `json:"rejected"`
}

// counts are what the clients of one owner add to as they go.
type counts struct {
	clients                                                                                             atomic.Int64
	clientsRefused, refused, delayed, sent, handedOver, sendFailed, unsent, expired, answered, rejected atomic.Uint64
}

// startError is the error of a client that did not start. Its text says only that, as the error of a
// resolver's dial names its address; errors.Is and errors.As see the error under it (Elarni).
type startError struct{ err error }

func (e startError) Error() string { return "xdns: the client did not start" }
func (e startError) Unwrap() error { return e.err }

func (m *Mask) WrapPacketConnClient(ctx context.Context, _ net.PacketConn, _ *net.Destination, dialer *internet.MaskDialer) (net.PacketConn, error) {
	conn, err := newClientOn(ctx, process, m, dialer, m.counts)
	if err != nil && !errors.Is(err, errTooManyClients) {
		return nil, startError{err}
	}
	return conn, err
}

// AddCounters adds the counts of the XDNS masks among masks to s (Elarni).
func AddCounters(s *Counters, masks []internet.UDPMask) {
	for _, mask := range masks {
		m, ok := mask.(*Mask)
		if !ok {
			continue
		}
		c := m.counts
		s.Handlers++
		s.Clients += uint64(max(c.clients.Load(), 0))
		s.ClientsRefused += c.clientsRefused.Load()
		s.Refused += c.refused.Load()
		s.Delayed += c.delayed.Load()
		s.Sent += c.sent.Load()
		s.HandedOver += c.handedOver.Load()
		s.SendFailed += c.sendFailed.Load()
		s.Unsent += c.unsent.Load()
		s.Expired += c.expired.Load()
		s.Answered += c.answered.Load()
		s.Rejected += c.rejected.Load()
	}
}
