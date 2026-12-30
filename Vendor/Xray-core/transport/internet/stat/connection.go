package stat

import (
	"net"

	"github.com/xtls/xray-core/app/stats"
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
	seq := BeginWrite(c.WriteCounter)
	nBytes, err := c.Connection.Write(b)
	EndWrite(c.WriteCounter, seq, nBytes)
	return nBytes, err
}

// writeSpan is a counter that tells an answer read during a write from one read before it (Elarni: the
// outbound's health.go).
type writeSpan interface {
	BeginWrite() uint64
	AddAfter(seq uint64, bytes int64) int64
}

// BeginWrite is called before a write that counter, which may be nil, counts, and EndWrite after it with the result.
func BeginWrite(counter stats.Counter) uint64 {
	if span, ok := counter.(writeSpan); ok {
		return span.BeginWrite()
	}
	return 0
}

// EndWrite counts the bytes that were sent since BeginWrite returned seq.
func EndWrite(counter stats.Counter, seq uint64, bytes int) {
	if span, ok := counter.(writeSpan); ok {
		span.AddAfter(seq, int64(bytes))
	} else if counter != nil {
		counter.Add(int64(bytes))
	}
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
