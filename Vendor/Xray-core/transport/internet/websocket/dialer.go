package websocket

import (
	"context"
	_ "embed"
	"encoding/base64"
	"io"
	"os"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/browser_dialer"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

// handshakeTimeout bounds the dial, TLS and upgrade handshakes; a variable so tests can shorten it.
var handshakeTimeout = 8 * time.Second

// Dial dials a WebSocket connection to the given destination.
func Dial(ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig) (stat.Connection, error) {
	errors.LogInfo(ctx, "creating connection to ", dest)
	var conn net.Conn
	if streamSettings.ProtocolSettings.(*Config).Ed > 0 {
		ctx, cancel := context.WithCancel(ctx)
		conn = &delayDialConn{
			dialed:         make(chan struct{}),
			cancel:         cancel,
			ctx:            ctx,
			dest:           dest,
			streamSettings: streamSettings,
		}
	} else {
		var err error
		if conn, err = dialWebSocket(ctx, dest, streamSettings, nil); err != nil {
			return nil, errors.New("failed to dial WebSocket").Base(err)
		}
	}
	return stat.Connection(conn), nil
}

func init() {
	common.Must(internet.RegisterTransportDialer(protocolName, Dial))
}

func dialWebSocket(ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig, ed []byte) (net.Conn, error) {
	wsSettings := streamSettings.ProtocolSettings.(*Config)

	dialer := &websocket.Dialer{
		// Elarni: gorilla's ctx carries HandshakeTimeout, so it bounds the dial too.
		NetDialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var conn net.Conn
			var err error
			if streamSettings.FinalMask != nil {
				conn, err = streamSettings.FinalMask.DialTCP(ctx, dest)
			} else {
				conn, err = internet.DialSystem(ctx, dest, streamSettings.SocketSettings)
			}
			if err != nil {
				return nil, errors.New("failed to dial to dest").Base(err)
			}
			return conn, err
		},
		ReadBufferSize:   4 * 1024,
		WriteBufferSize:  4 * 1024,
		HandshakeTimeout: handshakeTimeout,
	}

	protocol := "ws"

	tConfig := tls.ConfigFromStreamSettings(streamSettings)
	if tConfig != nil {
		protocol = "wss"
		tlsConfig := tConfig.GetTLSConfig(tls.WithDestination(dest), tls.WithNextProto("http/1.1"))
		dialer.TLSClientConfig = tlsConfig
		if fingerprint := tls.GetFingerprint(tConfig.Fingerprint); fingerprint != nil {
			dialer.NetDialTLSContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
				// Like the NetDial in the dialer
				var pconn net.Conn
				var err error
				if streamSettings.FinalMask != nil {
					pconn, err = streamSettings.FinalMask.DialTCP(ctx, dest)
				} else {
					pconn, err = internet.DialSystem(ctx, dest, streamSettings.SocketSettings)
				}
				if err != nil {
					return nil, errors.New("failed to dial to dest").Base(err)
				}

				// TLS and apply the handshake
				cn := tls.UClient(pconn, tlsConfig, fingerprint).(*tls.UConn)
				if err := cn.WebsocketHandshakeContext(ctx); err != nil {
					cn.Close()
					errors.LogErrorInner(ctx, err, "failed to dial to "+addr)
					return nil, err
				}
				if !tlsConfig.InsecureSkipVerify {
					if err := cn.VerifyHostname(tlsConfig.ServerName); err != nil {
						cn.Close()
						errors.LogErrorInner(ctx, err, "failed to dial to "+addr)
						return nil, err
					}
				}
				return cn, nil
			}
		}
	}

	if browser_dialer.HasBrowserDialer() {
		// For Browser Dialer's optimized IP and non-standard port
		host := wsSettings.Host
		if host == "" && tConfig.ServerName != "" {
			host = tConfig.ServerName
		}
		if host == "" {
			host = dest.Address.String()
		}
		if !(protocol == "ws" && dest.Port == 80) && !(protocol == "wss" && dest.Port == 443) {
			host += ":" + dest.Port.String()
		}
		uri := protocol + "://" + host + wsSettings.GetNormalizedPath()

		conn, err := browser_dialer.DialWS(uri, ed)
		if err != nil {
			return nil, err
		}

		return NewConnection(conn, conn.RemoteAddr(), nil, wsSettings.HeartbeatPeriod), nil
	}

	host := dest.Address.String()
	if !(protocol == "ws" && dest.Port == 80) && !(protocol == "wss" && dest.Port == 443) {
		host += ":" + dest.Port.String()
	}
	uri := protocol + "://" + host + wsSettings.GetNormalizedPath()

	header := wsSettings.GetRequestHeader()
	// See dialer.DialContext()
	header.Set("Host", wsSettings.Host)
	if header.Get("Host") == "" && tConfig != nil {
		header.Set("Host", tConfig.ServerName)
	}
	if header.Get("Host") == "" {
		header.Set("Host", dest.Address.String())
	}
	if ed != nil {
		// RawURLEncoding is support by both V2Ray/V2Fly and XRay.
		header.Set("Sec-WebSocket-Protocol", base64.RawURLEncoding.EncodeToString(ed))
	}

	conn, resp, err := dialer.DialContext(ctx, uri, header)
	if err != nil {
		var reason string
		if resp != nil {
			reason = resp.Status
		}
		return nil, errors.New("failed to dial to (", uri, "): ", reason).Base(err)
	}

	return NewConnection(conn, conn.RemoteAddr(), nil, wsSettings.HeartbeatPeriod), nil
}

type delayDialConn struct {
	mu               sync.Mutex
	writeMu          sync.Mutex
	conn             net.Conn
	closed           bool
	dialed           chan struct{}
	dialedOnce       sync.Once
	readDeadline     time.Time
	hasReadDeadline  bool
	writeDeadline    time.Time
	hasWriteDeadline bool
	readDeadlineCh   chan struct{}
	cancel           context.CancelFunc
	ctx              context.Context
	dest             net.Destination
	streamSettings   *internet.MemoryStreamConfig
	dial             func(context.Context, net.Destination, *internet.MemoryStreamConfig, []byte) (net.Conn, error)
}

func (d *delayDialConn) notifyReadDeadlineLocked() {
	if d.readDeadlineCh != nil {
		close(d.readDeadlineCh)
		d.readDeadlineCh = make(chan struct{})
	}
}

// LocalAddr returns nil until the deferred WebSocket dial has completed.
func (d *delayDialConn) LocalAddr() net.Addr {
	d.mu.Lock()
	c := d.conn
	d.mu.Unlock()
	if c == nil {
		return nil
	}
	return c.LocalAddr()
}

// RemoteAddr returns nil until the deferred WebSocket dial has completed.
func (d *delayDialConn) RemoteAddr() net.Addr {
	d.mu.Lock()
	c := d.conn
	d.mu.Unlock()
	if c == nil {
		return nil
	}
	return c.RemoteAddr()
}

func (d *delayDialConn) SetDeadline(t time.Time) error {
	d.mu.Lock()
	c := d.conn
	if c == nil {
		d.readDeadline = t
		d.hasReadDeadline = !t.IsZero()
		d.writeDeadline = t
		d.hasWriteDeadline = !t.IsZero()
		d.notifyReadDeadlineLocked()
		d.mu.Unlock()
		return nil
	}
	d.mu.Unlock()
	return c.SetDeadline(t)
}

func (d *delayDialConn) SetReadDeadline(t time.Time) error {
	d.mu.Lock()
	c := d.conn
	if c == nil {
		d.readDeadline = t
		d.hasReadDeadline = !t.IsZero()
		d.notifyReadDeadlineLocked()
		d.mu.Unlock()
		return nil
	}
	d.mu.Unlock()
	return c.SetReadDeadline(t)
}

func (d *delayDialConn) SetWriteDeadline(t time.Time) error {
	d.mu.Lock()
	c := d.conn
	if c == nil {
		d.writeDeadline = t
		d.hasWriteDeadline = !t.IsZero()
		d.mu.Unlock()
		return nil
	}
	d.mu.Unlock()
	return c.SetWriteDeadline(t)
}

func (d *delayDialConn) Write(b []byte) (int, error) {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return 0, io.ErrClosedPipe
	}
	c := d.conn
	hasWriteDeadline := d.hasWriteDeadline
	writeDeadline := d.writeDeadline
	d.mu.Unlock()

	if c == nil {
		if hasWriteDeadline && !time.Now().Before(writeDeadline) {
			return 0, os.ErrDeadlineExceeded
		}
		ed := b
		if len(ed) > int(d.streamSettings.ProtocolSettings.(*Config).Ed) {
			ed = nil
		}
		dialFn := d.dial
		if dialFn == nil {
			dialFn = dialWebSocket
		}
		dialCtx := d.ctx
		var dialCancel context.CancelFunc
		if hasWriteDeadline {
			dialCtx, dialCancel = context.WithDeadline(d.ctx, writeDeadline)
			defer dialCancel()
		}
		dialedConn, err := dialFn(dialCtx, d.dest, d.streamSettings, ed)
		if err != nil {
			if hasWriteDeadline && d.ctx.Err() == nil && dialCtx.Err() == context.DeadlineExceeded {
				return 0, os.ErrDeadlineExceeded
			}
			_ = d.Close()
			if errors.Cause(err) == io.EOF { // Elarni: the TLS handshake's; a copy would take it for the end of what it reads
				err = errors.New(err).Base(io.ErrUnexpectedEOF)
			}
			return 0, errors.New("failed to dial WebSocket").Base(err)
		}
		d.mu.Lock()
		if d.closed {
			d.mu.Unlock()
			_ = dialedConn.Close()
			return 0, io.ErrClosedPipe
		}
		if d.hasReadDeadline {
			_ = dialedConn.SetReadDeadline(d.readDeadline)
		}
		if d.hasWriteDeadline {
			_ = dialedConn.SetWriteDeadline(d.writeDeadline)
		}
		d.conn = dialedConn
		c = dialedConn
		d.dialedOnce.Do(func() {
			close(d.dialed)
		})
		d.mu.Unlock()
		if ed != nil {
			return len(ed), nil
		}
	}
	return c.Write(b)
}

func (d *delayDialConn) Read(b []byte) (int, error) {
	for {
		d.mu.Lock()
		if d.closed {
			d.mu.Unlock()
			return 0, io.ErrClosedPipe
		}
		c := d.conn
		if c != nil {
			d.mu.Unlock()
			return c.Read(b)
		}
		hasDeadline := d.hasReadDeadline
		deadline := d.readDeadline
		if d.readDeadlineCh == nil {
			d.readDeadlineCh = make(chan struct{})
		}
		notify := d.readDeadlineCh
		d.mu.Unlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if hasDeadline {
			rem := time.Until(deadline)
			if rem <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(rem)
			timerCh = timer.C
		}

		select {
		case <-d.ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			d.mu.Lock()
			closed := d.closed
			d.mu.Unlock()
			if closed {
				return 0, io.ErrClosedPipe
			}
			return 0, io.ErrUnexpectedEOF
		case <-d.dialed:
			if timer != nil {
				timer.Stop()
			}
		case <-notify:
			if timer != nil {
				timer.Stop()
			}
		case <-timerCh:
			return 0, os.ErrDeadlineExceeded
		}
	}
}

func (d *delayDialConn) Close() error {
	d.mu.Lock()
	d.closed = true
	c := d.conn
	d.conn = nil
	d.mu.Unlock()
	d.cancel()
	if c == nil {
		return nil
	}
	return c.Close()
}
