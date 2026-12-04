package proxy

import (
	"sync/atomic"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

// NewReplyWriter returns the writer of a reply to the client of a stream inbound, SOCKS or an HTTP CONNECT
// tunnel (Elarni). An outbound that fails in the middle of the reply (its socket left on a gone network, its
// mux carrier ended) interrupts it, and the client gets a RST: the packet bridge of macOS and the iPhone
// passes it on to the app, and an app behind the system proxy sees the cut, where a FIN would pass it for
// the end of a reply without a length. A reply that ended keeps its FIN.
func NewReplyWriter(conn net.Conn) buf.Writer {
	return &replyWriter{Writer: buf.NewWriter(conn), conn: conn}
}

type replyWriter struct {
	buf.Writer
	conn  net.Conn
	ended atomic.Bool
}

func (w *replyWriter) Close() error {
	w.ended.Store(true)
	return common.Close(w.Writer)
}

func (w *replyWriter) Interrupt() {
	if w.ended.Load() {
		return
	}
	SuppressOuterCloseNotify(w.conn)
	raw, _, _ := UnwrapRawConn(w.conn)
	for {
		if nc, ok := raw.(interface{ NetConn() net.Conn }); ok && nc.NetConn() != nil {
			raw = nc.NetConn()
			continue
		}
		break
	}
	if tcp, ok := raw.(interface{ SetLinger(int) error }); ok {
		tcp.SetLinger(0)
		// Close the underlying TCP socket first so a TLS wrapper cannot write close_notify before the RST.
		if raw != w.conn {
			raw.Close()
		}
	}
	w.conn.Close()
}
