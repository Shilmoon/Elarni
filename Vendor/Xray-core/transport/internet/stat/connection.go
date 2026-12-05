package stat

import (
	"net"

	"github.com/xtls/xray-core/features/stats"
)

type Connection interface {
	net.Conn
}

type CounterConnection struct {
	Connection
	ReadCounter  stats.Counter
	WriteCounter stats.Counter
	// Elarni: called when the connection is closed through this value, each time it is (the
	// outbound's health.go keeps an account of its open connections).
	Closed func()
}

func (c *CounterConnection) Close() error {
	if c.Closed != nil {
		c.Closed()
	}
	return c.Connection.Close()
}

func (c *CounterConnection) Read(b []byte) (int, error) {
	nBytes, err := c.Connection.Read(b)
	if c.ReadCounter != nil {
		c.ReadCounter.Add(int64(nBytes))
	}

	return nBytes, err
}

func (c *CounterConnection) Write(b []byte) (int, error) {
	var span interface {
		BeginWrite() uint64
		AddAfter(seq uint64, bytes int64) int64
	}
	var seq uint64
	if c.WriteCounter != nil {
		if s, ok := c.WriteCounter.(interface {
			BeginWrite() uint64
			AddAfter(seq uint64, bytes int64) int64
		}); ok {
			span, seq = s, s.BeginWrite()
		}
	}
	nBytes, err := c.Connection.Write(b)
	if c.WriteCounter != nil {
		if span != nil {
			span.AddAfter(seq, int64(nBytes))
		} else {
			c.WriteCounter.Add(int64(nBytes))
		}
	}
	return nBytes, err
}

func TryUnwrapStatsConn(conn net.Conn) net.Conn {
	if conn == nil {
		return conn
	}
	if conn, ok := conn.(*CounterConnection); ok {
		return conn.Connection
	}
	return conn
}
