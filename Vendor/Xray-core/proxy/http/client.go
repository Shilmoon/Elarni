package http

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	stderrors "errors"
	"io"
	"net/http"
	"net/url"
	"sync"
	"text/template"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/bytespool"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/retry"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/utils"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
	"golang.org/x/net/http2"
)

type Client struct {
	server        *protocol.ServerSpec
	policyManager policy.Manager
	header        []*Header

	// Elarni: H2 proxy connections belong to this outbound Client, not a process-wide map, and are
	// partitioned by logical flow owner so owner-scoped reaping never closes another owner's streams.
	cachedH2Mutex sync.Mutex
	cachedH2Conns map[h2CacheKey]h2Conn
	retiredH2     map[*http2.ClientConn]net.Conn
	stopPathWatch func()
	closed        bool
}

type h2CacheKey struct {
	dest  net.Destination
	owner routing.FlowOwnerKey
}

type h2Conn struct {
	rawConn net.Conn
	h2Conn  *http2.ClientConn
}

// Close releases cached and retired HTTP/2 proxy connections and stops path-change notifications (Elarni).
func (c *Client) Close() error {
	c.cachedH2Mutex.Lock()
	c.closed = true
	stop := c.stopPathWatch
	c.stopPathWatch = nil
	conns := c.cachedH2Conns
	c.cachedH2Conns = nil
	retired := c.retiredH2
	c.retiredH2 = nil
	c.cachedH2Mutex.Unlock()

	if stop != nil {
		stop()
	}
	for _, cached := range conns {
		_ = cached.h2Conn.Close()
		_ = cached.rawConn.Close()
	}
	for cc, rc := range retired {
		_ = cc.Close()
		_ = rc.Close()
	}
	return nil
}

func (c *Client) retireCachedH2() {
	c.cachedH2Mutex.Lock()
	conns := c.cachedH2Conns
	c.cachedH2Conns = nil
	if len(conns) > 0 && !c.closed {
		if c.retiredH2 == nil {
			c.retiredH2 = make(map[*http2.ClientConn]net.Conn)
		}
		for _, cached := range conns {
			c.retiredH2[cached.h2Conn] = cached.rawConn
		}
	}
	closed := c.closed
	c.cachedH2Mutex.Unlock()

	for _, cached := range conns {
		if closed {
			_ = cached.h2Conn.Close()
			_ = cached.rawConn.Close()
			continue
		}
		c.shutdownRetiredH2(cached)
	}
}

func (c *Client) shutdownRetiredH2(cached h2Conn) {
	go func() {
		_ = cached.h2Conn.Shutdown(context.Background())
		_ = cached.h2Conn.Close()
		_ = cached.rawConn.Close()
		c.cachedH2Mutex.Lock()
		delete(c.retiredH2, cached.h2Conn)
		c.cachedH2Mutex.Unlock()
	}()
}

func (c *Client) evictH2Conn(key h2CacheKey, cc *http2.ClientConn) {
	c.cachedH2Mutex.Lock()
	cached, ok := c.cachedH2Conns[key]
	if !ok || cached.h2Conn != cc {
		c.cachedH2Mutex.Unlock()
		return
	}
	delete(c.cachedH2Conns, key)
	closed := c.closed
	if !closed {
		if c.retiredH2 == nil {
			c.retiredH2 = make(map[*http2.ClientConn]net.Conn)
		}
		c.retiredH2[cached.h2Conn] = cached.rawConn
	}
	c.cachedH2Mutex.Unlock()

	if closed {
		_ = cached.h2Conn.Close()
		_ = cached.rawConn.Close()
		return
	}
	c.shutdownRetiredH2(cached)
}

func (c *Client) cacheH2Conn(key h2CacheKey, rawConn net.Conn, cc *http2.ClientConn) {
	c.cachedH2Mutex.Lock()
	if c.closed {
		c.cachedH2Mutex.Unlock()
		go func() {
			_ = cc.Shutdown(context.Background())
			_ = cc.Close()
			_ = rawConn.Close()
		}()
		return
	}
	if c.stopPathWatch == nil {
		c.stopPathWatch = internet.OnSocketPathChange(c.retireCachedH2)
	}
	if c.cachedH2Conns == nil {
		c.cachedH2Conns = make(map[h2CacheKey]h2Conn)
	}
	prev, hadPrev := c.cachedH2Conns[key]
	c.cachedH2Conns[key] = h2Conn{
		rawConn: rawConn,
		h2Conn:  cc,
	}
	if hadPrev && prev.h2Conn != cc {
		if c.retiredH2 == nil {
			c.retiredH2 = make(map[*http2.ClientConn]net.Conn)
		}
		c.retiredH2[prev.h2Conn] = prev.rawConn
	}
	c.cachedH2Mutex.Unlock()

	if hadPrev && prev.h2Conn != cc {
		c.shutdownRetiredH2(prev)
	}
}

// NewClient create a new http client based on the given config.
func NewClient(ctx context.Context, config *ClientConfig) (*Client, error) {
	if config.Server == nil {
		return nil, errors.New(`no target server found`)
	}
	server, err := protocol.NewServerSpecFromPB(config.Server)
	if err != nil {
		return nil, errors.New("failed to get server spec").Base(err)
	}

	v := core.MustFromContext(ctx)
	return &Client{
		server:        server,
		policyManager: v.GetFeature(policy.ManagerType()).(policy.Manager),
		header:        config.Header,
	}, nil
}

// LoopbackServer returns the server when it is a loopback address (Elarni): routing does not send
// the program that serves it there.
func (c *Client) LoopbackServer() (net.Destination, bool) {
	server := c.server.Destination
	return server, server.Address.Family().IsIP() && server.Address.IP().IsLoopback()
}

// Process implements proxy.Outbound.Process. We first create a socket tunnel via HTTP CONNECT method, then redirect all inbound traffic to that tunnel.
func (c *Client) Process(ctx context.Context, link *transport.Link, dialer internet.Dialer) error {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return errors.New("target not specified.")
	}
	ob.Name = "http"
	ob.CanSpliceCopy = 2
	target := ob.Target
	targetAddr := target.NetAddr()

	if target.Network == net.Network_UDP {
		return errors.New("UDP is not supported by HTTP outbound")
	}

	server := c.server
	dest := server.Destination
	user := server.User
	var conn stat.Connection

	var mbuf buf.MultiBuffer
	reader, timed := link.Reader.(buf.TimeoutReader)
	switch {
	case session.SkipFirstPayloadWait(ctx, target): // Elarni: its client sends nothing until the server greets it
	case timed:
		// Don't wait forever: server-first protocols (SMTP, FTP, MySQL...) send nothing until the server greets.
		mbuf, _ = reader.ReadMultiBufferTimeout(time.Millisecond * 500)
	default:
		mbuf, _ = link.Reader.ReadMultiBuffer()
	}
	// Elarni: no more than goes out in one write. The rest follows once the reply is read, too: a server that
	// refuses the upload answers before it has all of this.
	len := min(mbuf.Len(), buf.Size)
	firstPayload := bytespool.Alloc(len)
	mbuf, _ = buf.SplitBytes(mbuf, firstPayload[:len])
	firstPayload = firstPayload[:len]

	defer func() { buf.ReleaseMulti(mbuf) }()
	defer bytespool.Free(firstPayload)

	header, err := fillRequestHeader(ctx, c.header)
	if err != nil {
		return errors.New("failed to fill out header").Base(err)
	}

	if err := retry.ExponentialBackoff(5, 100).OnContext(ctx, func() error {
		netConn, err := c.setUpHTTPTunnel(ctx, dest, targetAddr, user, dialer, header, firstPayload)
		if netConn != nil {
			if _, ok := netConn.(*http2Conn); !ok {
				if _, err := netConn.Write(firstPayload); err != nil {
					netConn.Close()
					return err
				}
			}
			conn = stat.Connection(netConn)
		}
		return err
	}); err != nil {
		return errors.New("failed to find an available destination").Base(err)
	}

	defer func() {
		if err := conn.Close(); err != nil {
			errors.LogInfoInner(ctx, err, "failed to closed connection")
		}
	}()

	p := c.policyManager.ForLevel(0)
	if user != nil {
		p = c.policyManager.ForLevel(user.Level)
	}

	var newCtx context.Context
	var newCancel context.CancelFunc
	if session.TimeoutOnlyFromContext(ctx) {
		newCtx, newCancel = context.WithCancel(context.Background())
	}

	ctx, cancel := context.WithCancel(ctx)
	timer := signal.CancelAfterInactivity(ctx, func() {
		cancel()
		if newCancel != nil {
			newCancel()
		}
	}, p.Timeouts.ConnectionIdle)
	exchange := proxy.NewExchange(ctx, timer, p.Timeouts, target)

	rest := mbuf
	mbuf = nil // requestFunc's now
	requestFunc := func() error {
		writer := buf.NewWriter(conn)
		if !rest.IsEmpty() {
			if err := writer.WriteMultiBuffer(rest); err != nil {
				return buf.WriteError(err)
			}
		}
		return buf.Copy(link.Reader, writer, buf.UpdateActivity(timer))
	}
	responseFunc := func() error {
		ob.CanSpliceCopy = 1
		return buf.Copy(buf.NewReader(conn), link.Writer, buf.UpdateActivity(timer))
	}

	if newCtx != nil {
		ctx = newCtx
	}

	if err := exchange.Run(ctx, link.Writer, requestFunc, responseFunc); err != nil {
		return errors.New("connection ends").Base(err)
	}

	return nil
}

// fillRequestHeader will fill out the template of the headers
func fillRequestHeader(ctx context.Context, header []*Header) ([]*Header, error) {
	if len(header) == 0 {
		return header, nil
	}

	inbound := session.InboundFromContext(ctx)
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]

	var src net.Destination
	if inbound != nil {
		src = inbound.Source
	} else {
		src = net.TCPDestination(net.AnyIP, 0)
	}

	data := struct {
		Source net.Destination
		Target net.Destination
	}{
		Source: src,
		Target: ob.Target,
	}

	filled := make([]*Header, len(header))
	for i, h := range header {
		tmpl, err := template.New(h.Key).Parse(h.Value)
		if err != nil {
			return nil, err
		}
		var buf bytes.Buffer

		if err = tmpl.Execute(&buf, data); err != nil {
			return nil, err
		}
		filled[i] = &Header{Key: h.Key, Value: buf.String()}
	}

	return filled, nil
}

// setUpHTTPTunnel will create a socket tunnel via HTTP CONNECT method
func (c *Client) setUpHTTPTunnel(ctx context.Context, dest net.Destination, target string, user *protocol.MemoryUser, dialer internet.Dialer, header []*Header, firstPayload []byte) (net.Conn, error) {
	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Host: target},
		Header: make(http.Header),
		Host:   target,
	}

	if user != nil && user.Account != nil {
		account := user.Account.(*Account)
		auth := account.GetUsername() + ":" + account.GetPassword()
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(auth)))
	}

	for _, h := range header {
		req.Header.Set(h.Key, h.Value)
	}
	utils.TryDefaultHeadersWith(req.Header, "nav")

	connectHTTP1 := func(rawConn net.Conn) (net.Conn, error) {
		req.Header.Set("Proxy-Connection", "Keep-Alive")

		err := req.Write(rawConn)
		if err != nil {
			rawConn.Close()
			return nil, err
		}

		reader := bufio.NewReader(rawConn)
		resp, err := http.ReadResponse(reader, req)
		if err != nil {
			rawConn.Close()
			return nil, err
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			rawConn.Close()
			return nil, errors.New("Proxy responded with non 200 code: " + resp.Status)
		}
		// Tunneled bytes (e.g. a server-first greeting) may arrive in the same read as the 200 response.
		if n := reader.Buffered(); n > 0 {
			early, _ := reader.Peek(n)
			return &earlyDataConn{Conn: rawConn, early: early}, nil
		}
		return rawConn, nil
	}

	connectHTTP2 := func(rawConn net.Conn, h2clientConn *http2.ClientConn, closeRaw bool) (net.Conn, bool, error) {
		pr, pw := io.Pipe()
		reqWithCtx := req.WithContext(ctx)
		reqWithCtx.Body = pr

		var pErr error
		var wg sync.WaitGroup
		wg.Add(1)

		go func() {
			_, pErr = pw.Write(firstPayload)
			wg.Done()
		}()

		resp, err := h2clientConn.RoundTrip(reqWithCtx)
		if err != nil {
			_ = pr.Close()
			_ = pw.Close()
			wg.Wait()
			if closeRaw {
				rawConn.Close()
			}
			return nil, isH2ConnectionError(err), err
		}

		wg.Wait()
		if pErr != nil {
			_ = resp.Body.Close()
			if closeRaw {
				rawConn.Close()
			}
			return nil, isH2ConnectionError(pErr), pErr
		}

		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			if closeRaw {
				rawConn.Close()
			}
			return nil, false, errors.New("Proxy responded with non 200 code: " + resp.Status)
		}
		return newHTTP2Conn(rawConn, pw, resp.Body, closeRaw), false, nil
	}

	probe := session.IsProbe(ctx)
	owner, _ := routing.FlowOwnerFromContext(ctx)
	cacheKey := h2CacheKey{dest: dest, owner: owner}
	if !probe {
		c.cachedH2Mutex.Lock()
		cachedConn, cachedConnFound := c.cachedH2Conns[cacheKey]
		c.cachedH2Mutex.Unlock()

		if cachedConnFound {
			rc, cc := cachedConn.rawConn, cachedConn.h2Conn
			if cc.CanTakeNewRequest() {
				proxyConn, transportErr, err := connectHTTP2(rc, cc, false)
				if err != nil {
					if (transportErr && ctx.Err() == nil) || !cc.CanTakeNewRequest() {
						c.evictH2Conn(cacheKey, cc)
					}
					return nil, err
				}

				return proxyConn, nil
			}
			c.evictH2Conn(cacheKey, cc)
		}
	}

	rawConn, err := dialer.Dial(ctx, dest)
	if err != nil {
		return nil, err
	}

	iConn := stat.TryUnwrapStatsConn(rawConn)

	nextProto := ""
	if tlsConn, ok := iConn.(*tls.Conn); ok {
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			rawConn.Close()
			return nil, err
		}
		nextProto = tlsConn.ConnectionState().NegotiatedProtocol
	} else if tlsConn, ok := iConn.(*tls.UConn); ok {
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			rawConn.Close()
			return nil, err
		}
		nextProto = tlsConn.ConnectionState().NegotiatedProtocol
	}

	switch nextProto {
	case "", "http/1.1":
		return connectHTTP1(rawConn)
	case "h2":
		t := http2.Transport{
			ReadIdleTimeout: net.ChromeH2KeepAlivePeriod,
		}
		h2clientConn, err := t.NewClientConn(rawConn)
		if err != nil {
			rawConn.Close()
			return nil, err
		}

		proxyConn, _, err := connectHTTP2(rawConn, h2clientConn, probe)
		if err != nil {
			rawConn.Close()
			return nil, err
		}

		// Probes use dedicated, unshared physical connections so probe cancellation never closes
		// a shared HTTP/2 connection carrying application streams.
		if !probe {
			c.cacheH2Conn(cacheKey, rawConn, h2clientConn)
		}

		return proxyConn, err
	default:
		rawConn.Close()
		return nil, errors.New("negotiated unsupported application layer protocol: " + nextProto)
	}
}

// isH2ConnectionError reports whether err indicates a broken HTTP/2 connection that should
// retire the shared cached ClientConn, rather than a per-stream error (such as RST_STREAM /
// REFUSED_STREAM) or caller context cancellation on an otherwise healthy connection.
func isH2ConnectionError(err error) bool {
	if err == nil {
		return false
	}
	if stderrors.Is(err, context.Canceled) || stderrors.Is(err, context.DeadlineExceeded) || stderrors.Is(err, io.ErrClosedPipe) {
		return false
	}
	var streamErr http2.StreamError
	if stderrors.As(err, &streamErr) {
		return false
	}
	return true
}

func newHTTP2Conn(c net.Conn, pipedReqBody *io.PipeWriter, respBody io.ReadCloser, closeRaw bool) net.Conn {
	return &http2Conn{Conn: c, in: pipedReqBody, out: respBody, closeRaw: closeRaw}
}

type http2Conn struct {
	net.Conn
	in       *io.PipeWriter
	out      io.ReadCloser
	closeRaw bool
}

func (h *http2Conn) Read(p []byte) (n int, err error) {
	return h.out.Read(p)
}

func (h *http2Conn) Write(p []byte) (n int, err error) {
	return h.in.Write(p)
}

func (h *http2Conn) Close() error {
	h.in.Close()
	err := h.out.Close()
	if h.closeRaw {
		_ = h.Conn.Close()
	}
	return err
}

// earlyDataConn returns the bytes read ahead together with the CONNECT response before reading from Conn.
type earlyDataConn struct {
	net.Conn
	early []byte
}

func (c *earlyDataConn) Read(p []byte) (int, error) {
	if len(c.early) > 0 {
		n := copy(p, c.early)
		c.early = c.early[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

func init() {
	common.Must(common.RegisterConfig((*ClientConfig)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return NewClient(ctx, config.(*ClientConfig))
	}))
}
