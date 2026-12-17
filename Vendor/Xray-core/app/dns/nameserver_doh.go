package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/crypto"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/common/protocol/dns"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/utils"
	dns_feature "github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/net/http2"
)

// dohSetupTimeout bounds setting up a DoH connection, as the system dialer bounds a TCP dial.
var dohSetupTimeout = 16 * time.Second

// dohClient pairs one isolated HTTP/2 client with active-connection tracking and cancellation so
// retiring or closing a DoH nameserver never leaves stalled connections or handshakes behind (Elarni F5).
type dohClient struct {
	client  *http.Client
	ctx     context.Context
	cancel  context.CancelFunc
	retired atomic.Bool

	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]struct{}
}

type dohTrackedConn struct {
	net.Conn
	parent *dohClient
	closed atomic.Bool
}

func (c *dohTrackedConn) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	c.parent.mu.Lock()
	delete(c.parent.conns, c)
	c.parent.mu.Unlock()
	return c.Conn.Close()
}

func (c *dohClient) track(conn net.Conn) (net.Conn, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = conn.Close()
		return nil, errors.New("doh client closed")
	}
	if c.conns == nil {
		c.conns = make(map[net.Conn]struct{})
	}
	tc := &dohTrackedConn{Conn: conn, parent: c}
	c.conns[tc] = struct{}{}
	c.mu.Unlock()
	return tc, nil
}

func (c *dohClient) closeAll() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	conns := c.conns
	c.conns = nil
	c.mu.Unlock()

	c.cancel()
	c.client.CloseIdleConnections()
	for conn := range conns {
		_ = conn.Close()
	}
}

// DoHNameServer implemented DNS over HTTPS (RFC8484) Wire Format,
// which is compatible with traditional dns over udp(RFC1035),
// thus most of the DOH implementation is copied from udpns.go
type DoHNameServer struct {
	cacheController *CacheController
	httpClient      atomic.Pointer[dohClient]
	retired         retired
	closed          atomic.Bool
	dohURL          string
	clientIP        net.IP
	newHTTPClient   func() *dohClient
}

// NewDoHNameServer creates DOH/DOHL client object for remote/local resolving.
func NewDoHNameServer(url *url.URL, dispatcher routing.Dispatcher, h2c bool, disableCache bool, serveStale bool, serveExpiredTTL uint32, clientIP net.IP) *DoHNameServer {
	url.Scheme = "https"
	mode := "DOH"
	if dispatcher == nil {
		mode = "DOHL"
	}
	errors.LogInfo(context.Background(), "DNS: created ", mode, " client for ", url.String(), ", with h2c ", h2c)
	s := &DoHNameServer{
		cacheController: NewCacheController(mode+"//"+url.Host, disableCache, serveStale, serveExpiredTTL),
		dohURL:          url.String(),
		clientIP:        clientIP,
	}
	s.newHTTPClient = func() *dohClient {
		hcCtx, hcCancel := context.WithCancel(context.Background())
		hc := &dohClient{ctx: hcCtx, cancel: hcCancel}
		hc.client = &http.Client{Transport: &http2.Transport{
			IdleConnTimeout: net.ConnIdleTimeout,
			ReadIdleTimeout: net.ChromeH2KeepAlivePeriod,
			DialTLSContext: func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
				// Elarni: net/http dials apart from the query that asked, without any deadline, and later queries
				// wait for that dial, so a setup stalled on a dead path held every query until the link died.
				ctx, cancel := context.WithTimeout(ctx, dohSetupTimeout)
				defer cancel()
				stopCancel := context.AfterFunc(hc.ctx, cancel)
				defer stopCancel()
				if err := hc.ctx.Err(); err != nil {
					return nil, err
				}
				dest, err := net.ParseDestination(network + ":" + addr)
				if err != nil {
					return nil, err
				}
				var conn net.Conn
				if dispatcher != nil {
					dnsCtx := toDnsContext(ctx, s.dohURL)
					if h2c {
						dnsCtx = session.ContextWithMitmAlpn11(dnsCtx, false) // for insurance
						dnsCtx = session.ContextWithMitmServerName(dnsCtx, url.Hostname())
					}
					// Elarni F6: when resolver egress is pinned directly to a fixed server or
					// policy group member (bypassing elarni-dns-bootstrap-*), honor static
					// bootstrap_ips from dns.hosts while preserving TLS ServerName/SNI below.
					if dest.Address.Family().IsDomain() && session.GetForcedOutboundTagFromContext(dnsCtx) != "" {
						if ips := internet.LookupHostsContext(ctx, dest.Address.Domain()); len(ips) > 0 {
							dest.Address = net.IPAddress(ips[0])
						}
					}
					link, err := dispatcher.Dispatch(dnsCtx, dest)
					select {
					case <-ctx.Done():
						if err == nil {
							common.Close(link.Writer)
							common.Interrupt(link.Reader)
						}
						return nil, ctx.Err()
					default:
					}
					if err != nil {
						return nil, err
					}
					cc := common.ChainedClosable{}
					if cw, ok := link.Writer.(common.Closable); ok {
						cc = append(cc, cw)
					}
					if cr, ok := link.Reader.(common.Closable); ok {
						cc = append(cc, cr)
					}
					conn = cnc.NewConnection(
						cnc.ConnectionInputMulti(link.Writer),
						cnc.ConnectionOutputMulti(link.Reader),
						cnc.ConnectionOnClose(cc),
					)
				} else {
					log.Record(&log.AccessMessage{
						From:   "DNS",
						To:     s.dohURL,
						Status: log.AccessAccepted,
						Detour: "local",
					})
					conn, err = internet.DialSystem(ctx, dest, nil)
					if err != nil {
						return nil, err
					}
				}
				conn, err = hc.track(conn)
				if err != nil {
					return nil, err
				}
				if !h2c {
					conn = utls.UClient(conn, &utls.Config{ServerName: url.Hostname()}, utls.HelloChrome_Auto)
					if err := conn.(*utls.UConn).HandshakeContext(ctx); err != nil {
						conn.Close()
						return nil, err
					}
				}
				return conn, nil
			},
		}}
		return hc
	}
	s.httpClient.Store(s.newHTTPClient())
	return s
}

// retire sends new queries to a fresh connection after a socket path change (contract C1). The old
// connections finish the queries they carry, each bounded by its own deadline, close as soon as
// they become idle, and are forcibly closed once grace elapses.
func (s *DoHNameServer) retire(grace time.Duration) {
	if s.closed.Load() {
		return
	}
	fresh := s.newHTTPClient()
	old := s.httpClient.Swap(fresh)
	old.retired.Store(true)
	old.client.CloseIdleConnections()
	s.retired.after(grace, old.closeAll)
	if s.closed.Load() {
		fresh.closeAll()
	}
}

// Close implements common.Closable.
func (s *DoHNameServer) Close() error {
	s.closed.Store(true)
	s.retired.closeNow()
	if cur := s.httpClient.Load(); cur != nil {
		cur.closeAll()
	}
	return s.cacheController.Close()
}

// Name implements Server.
func (s *DoHNameServer) Name() string {
	return s.cacheController.name
}

// IsDisableCache implements Server.
func (s *DoHNameServer) IsDisableCache() bool {
	return s.cacheController.disableCache
}

func (s *DoHNameServer) newReqID() uint16 {
	return 0
}

// getCacheController implements CachedNameserver.
func (s *DoHNameServer) getCacheController() *CacheController {
	return s.cacheController
}

// sendQuery implements CachedNameserver.
func (s *DoHNameServer) sendQuery(ctx context.Context, noResponseErrCh chan<- error, fqdn string, option dns_feature.IPOption) {
	errors.LogInfo(ctx, s.Name(), " querying: ", fqdn)

	if s.Name()+"." == "DOH//"+fqdn {
		errors.LogError(ctx, s.Name(), " tries to resolve itself! Use IP or set \"hosts\" instead")
		if noResponseErrCh != nil {
			err := errors.New("tries to resolve itself!", s.Name())
			if option.IPv4Enable {
				noResponseErrCh <- err
			}
			if option.IPv6Enable {
				noResponseErrCh <- err
			}
		}
		return
	}

	// As we don't want our traffic pattern looks like DoH, we use Random-Length Padding instead of Block-Length Padding recommended in RFC 8467
	// Although DoH server like 1.1.1.1 will pad the response to Block-Length 468, at least it is better than no padding for response at all
	reqs, err := buildReqMsgs(fqdn, option, s.newReqID, genEDNS0Options(s.clientIP, int(crypto.RandBetween(100, 300))))
	if err != nil {
		errors.LogErrorInner(ctx, err, "failed to build dns query for ", fqdn)
		if noResponseErrCh != nil {
			if option.IPv4Enable {
				noResponseErrCh <- err
			}
			if option.IPv6Enable {
				noResponseErrCh <- err
			}
		}
		return
	}

	var deadline time.Time
	if d, ok := ctx.Deadline(); ok {
		deadline = d
	} else {
		deadline = time.Now().Add(time.Second * 5)
	}

	for _, req := range reqs {
		go func(r *dnsRequest) {
			// generate new context for each req, using same context
			// may cause reqs all aborted if any one encounter an error
			dnsCtx := ctx

			// reserve internal dns server requested Inbound
			if inbound := session.InboundFromContext(ctx); inbound != nil {
				dnsCtx = session.ContextWithInbound(dnsCtx, inbound)
			}

			dnsCtx = session.ContextWithContent(dnsCtx, &session.Content{
				Protocol:       "https",
				SkipDNSResolve: true,
			})

			// forced to use mux for DOH
			// dnsCtx = session.ContextWithMuxPreferred(dnsCtx, true)

			var cancel context.CancelFunc
			dnsCtx, cancel = context.WithDeadline(dnsCtx, deadline)
			defer cancel()

			b, err := dns.PackMessage(r.msg)
			if err != nil {
				errors.LogErrorInner(ctx, err, "failed to pack dns query for ", fqdn)
				if noResponseErrCh != nil {
					noResponseErrCh <- err
				}
				return
			}
			resp, err := s.dohHTTPSContext(dnsCtx, b.Bytes())
			if err != nil {
				errors.LogErrorInner(ctx, err, "failed to retrieve response for ", fqdn)
				if noResponseErrCh != nil {
					noResponseErrCh <- err
				}
				return
			}
			rec, err := parseResponse(resp)
			if err != nil {
				errors.LogErrorInner(ctx, err, "failed to handle DOH response for ", fqdn)
				if noResponseErrCh != nil {
					noResponseErrCh <- err
				}
				return
			}
			s.cacheController.updateRecord(r, rec)
		}(req)
	}
}

func (s *DoHNameServer) dohHTTPSContext(ctx context.Context, b []byte) ([]byte, error) {
	body := bytes.NewBuffer(b)
	req, err := http.NewRequest("POST", s.dohURL, body)
	if err != nil {
		return nil, err
	}

	req.Header.Add("Accept", "application/dns-message")
	req.Header.Add("Content-Type", "application/dns-message")
	utils.TryDefaultHeadersWith(req.Header, "fetch")
	req.Header.Set("X-Padding", utils.H2Base62Pad(crypto.RandBetween(100, 1000)))

	hc := s.httpClient.Load()
	resp, err := hc.client.Do(req.WithContext(ctx))
	if err != nil {
		if hc.retired.Load() {
			hc.client.CloseIdleConnections()
		}
		return nil, err
	}

	defer func() {
		resp.Body.Close()
		if hc.retired.Load() {
			hc.client.CloseIdleConnections()
		}
	}()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, resp.Body) // flush resp.Body so that the conn is reusable
		return nil, fmt.Errorf("DOH server returned code %d", resp.StatusCode)
	}

	return io.ReadAll(resp.Body)
}

// QueryIP implements Server.
func (s *DoHNameServer) QueryIP(ctx context.Context, domain string, option dns_feature.IPOption) ([]net.IP, uint32, error) {
	return queryIP(ctx, s, domain, option)
}
