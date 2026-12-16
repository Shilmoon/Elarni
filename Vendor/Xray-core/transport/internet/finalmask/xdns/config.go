package xdns

import (
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/finalmask"
)

// HandleDial tells FinalMask that XDNS opens its own sockets, to the resolvers. The
// server address of the outbound is logical: FinalMask must not look it up or open
// a socket toward it first (Elarni).
func (c *Config) HandleDial() {}

func (c *Config) WrapPacketConnClient(conn net.PacketConn, dest *net.Destination, dialer *finalmask.Dialer) (net.PacketConn, error) {
	return NewClient(c, dialer)
}

func (c *Config) WrapPacketConnServer(conn net.PacketConn, addr net.Addr, lc *finalmask.ListenConfig) (net.PacketConn, error) {
	return NewServer(c, conn)
}

// Mask shares an outbound's query budget across the sockets it opens (Elarni).
type Mask struct {
	*Config
	budget queryBudget
}

// ToMemoryStreamConfig gives each outbound its own query budget (Elarni).
func (c *Config) Owned() finalmask.UDPMask { return c.newMask() }

func (c *Config) newMask() *Mask {
	m := &Mask{Config: c}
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

func (m *Mask) WrapPacketConnClient(_ net.PacketConn, _ *net.Destination, dialer *finalmask.Dialer) (net.PacketConn, error) {
	return newClientOn(process, m, dialer)
}
