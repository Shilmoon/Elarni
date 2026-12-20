package xdns

import (
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/finalmask"
)

// HandleDial tells FinalMask that XDNS opens its own sockets, to the resolvers. The
// server address of the outbound is logical: FinalMask must not look it up or open
// a socket toward it first (Elarni).
func (c *Config) HandleDial() {}

// LogicalDestination tells mKCP, the outbound and FinalMask that the server address of the stream is logical,
// a name only the resolvers carry questions to: their logs leave it and the resolvers' addresses out (Elarni).
func (c *Config) LogicalDestination() {}

func (c *Config) WrapPacketConnClient(conn net.PacketConn, dest *net.Destination, dialer *finalmask.Dialer) (net.PacketConn, error) {
	return NewClient(c, dialer)
}

func (c *Config) WrapPacketConnServer(conn net.PacketConn, addr net.Addr, lc *finalmask.ListenConfig) (net.PacketConn, error) {
	return NewServer(c, conn)
}

// Mask is the XDNS mask of a stream config as it runs: it shares the outbound's query budget across the
// sockets it opens, and the clients it starts count into its own counts for as long as the config lives
// (Elarni). An outbound handler's config is its own, so these are the handler's.
type Mask struct {
	*Config
	budget queryBudget
	counts *counts
}

// Owned gives each outbound its own query budget and counts. ToMemoryStreamConfig calls it (Elarni).
func (c *Config) Owned() finalmask.UDPMask { return c.newMask() }

func (c *Config) newMask() *Mask {
	m := &Mask{Config: c, counts: new(counts)}
	if c.QueriesPerSecond > 0 {
		m.budget.interval, _ = spacing(float64(c.QueriesPerSecond), 1)
	}
	return m
}

func (m *Mask) queryPace(a *account) *queryBudget {
	if m.QueriesPerSecond == 0 {
		return &a.legacy
	}
	return &m.budget
}
