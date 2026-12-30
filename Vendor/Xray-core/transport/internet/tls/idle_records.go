package tls

import (
	"bytes"
	"sync/atomic"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/bytespool"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/utils"
)

// recordBuffer holds the largest TLS record, 16,645 bytes, and what else has arrived by then.
const recordBuffer = 32 << 10

// IdleRecords lends a client connection of uTLS or crypto/tls the memory it reads its records into (Elarni).
// They keep a buffer for as many records as came at once, 48 KB after a download, as long as the connection
// is open. This one goes back to the pool while the connection waits for its next record. Only the goroutine
// that reads the connection may use it.
type IdleRecords struct {
	known    bool
	complete *atomic.Bool  // a read makes the handshake first, which starts with a write
	input    *bytes.Reader // decrypted, in the memory of raw
	raw      *bytes.Buffer // as it arrived
	readable *buf.Readable
	ended    atomic.Bool // a read returned an error, which TLS tells again without the socket
}

// Read reads conn, the TLS connection, and notes its end. It may come with the last bytes, where io.ReadFull drops it.
func (r *IdleRecords) Read(conn net.Conn, b []byte) (int, error) {
	n, err := conn.Read(b)
	if err != nil {
		r.ended.Store(true)
	}
	return n, err
}

func (r *IdleRecords) find(conn any) bool {
	if !r.known {
		r.known = true
		r.complete = utils.AccessField[atomic.Bool](conn, "isHandshakeComplete")
		r.input = utils.AccessField[bytes.Reader](conn, "input")
		r.raw = utils.AccessField[bytes.Buffer](conn, "rawInput")
	}
	return r.complete != nil && r.complete.Load() && r.input != nil && r.raw != nil
}

// Wait returns once a read of conn, a TLS connection over the network connection below, would not wait for the
// network, or at once if it cannot tell.
func (r *IdleRecords) Wait(conn any, below net.Conn) {
	if r.ended.Load() {
		return
	}
	if !r.known {
		r.readable = buf.NewReadable(below)
	}
	if !r.find(conn) || r.readable == nil || r.input.Len() > 0 || r.raw.Len() > 0 {
		return
	}
	r.free()
	r.readable.Wait()
	*r.raw = *bytes.NewBuffer(bytespool.Alloc(recordBuffer)[:0])
}

// Release gives back the buffer of conn, whose TLS layer is not read again. What it still held must have been taken.
func (r *IdleRecords) Release(conn any) {
	if r.find(conn) && r.input.Len() == 0 && r.raw.Len() == 0 {
		r.free()
	}
}

func (r *IdleRecords) free() {
	r.input.Reset(nil)
	r.raw.Reset()
	memory := r.raw.AvailableBuffer()
	*r.raw = bytes.Buffer{}
	bytespool.Free(memory)
}
