package dns

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/url"
	"sync"
	"time"

	"github.com/apernet/quic-go"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/dns"
	"github.com/xtls/xray-core/common/session"
	dns_feature "github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/transport/internet/tls"
	"golang.org/x/net/http2"
)

// NextProtoDQ - During connection establishment, DNS/QUIC support is indicated
// by selecting the ALPN token "dq" in the crypto handshake.
const NextProtoDQ = "doq"

const handshakeTimeout = time.Second * 8

// QUICNameServer implemented DNS over QUIC
type QUICNameServer struct {
	sync.RWMutex
	cacheController *CacheController
	destination     *net.Destination
	connection      *quic.Conn
	clientIP        net.IP
	ctx             context.Context
	cancel          context.CancelFunc
	dialCtx         context.Context
	dialCancel      context.CancelFunc
	dialing         chan struct{}
	epoch           uint64
	retired         retired
	closed          bool
}

// NewQUICNameServer creates DNS-over-QUIC client object for local resolving
func NewQUICNameServer(url *url.URL, disableCache bool, serveStale bool, serveExpiredTTL uint32, clientIP net.IP) (*QUICNameServer, error) {
	var err error
	port := net.Port(853)
	if url.Port() != "" {
		port, err = net.PortFromString(url.Port())
		if err != nil {
			return nil, err
		}
	}
	dest := net.UDPDestination(net.ParseAddress(url.Hostname()), port)
	srvCtx, srvCancel := context.WithCancel(context.Background())
	dialCtx, dialCancel := context.WithCancel(srvCtx)

	s := &QUICNameServer{
		cacheController: NewCacheController(url.String(), disableCache, serveStale, serveExpiredTTL),
		destination:     &dest,
		clientIP:        clientIP,
		ctx:             srvCtx,
		cancel:          srvCancel,
		dialCtx:         dialCtx,
		dialCancel:      dialCancel,
	}

	errors.LogInfo(context.Background(), "DNS: created Local DNS-over-QUIC client for ", url.String())
	return s, nil
}

// Name implements Server.
func (s *QUICNameServer) Name() string {
	return s.cacheController.name
}

// retire moves new QUIC queries to a fresh connection and retires any active connection and
// in-flight handshake from the previous generation after grace.
func (s *QUICNameServer) retire(grace time.Duration) {
	s.Lock()
	s.epoch++
	old := s.connection
	s.connection = nil
	oldDialing := s.dialing
	s.dialing = nil
	oldDialCancel := s.dialCancel
	if !s.closed {
		s.dialCtx, s.dialCancel = context.WithCancel(s.ctx)
	} else {
		s.dialCancel = nil
	}
	s.Unlock()
	if oldDialing != nil {
		close(oldDialing)
	}
	if old == nil && oldDialing == nil {
		if oldDialCancel != nil {
			oldDialCancel()
		}
		return
	}
	if old != nil || oldDialCancel != nil {
		s.retired.after(grace, func() {
			if oldDialCancel != nil {
				oldDialCancel()
			}
			if old != nil {
				_ = old.CloseWithError(0, "")
			}
		})
	}
}

// Close implements common.Closable. Never blocks on an in-flight QUIC handshake.
func (s *QUICNameServer) Close() error {
	s.Lock()
	if s.closed {
		s.Unlock()
		return nil
	}
	s.closed = true
	s.epoch++
	old := s.connection
	s.connection = nil
	oldDialing := s.dialing
	s.dialing = nil
	cancel := s.cancel
	dialCancel := s.dialCancel
	s.dialCancel = nil
	s.Unlock()
	if oldDialing != nil {
		close(oldDialing)
	}
	if dialCancel != nil {
		dialCancel()
	}
	if cancel != nil {
		cancel()
	}
	s.retired.closeNow()
	if old != nil {
		_ = old.CloseWithError(0, "")
	}
	return s.cacheController.Close()
}

// IsDisableCache implements Server.
func (s *QUICNameServer) IsDisableCache() bool {
	return s.cacheController.disableCache
}

func (s *QUICNameServer) newReqID() uint16 {
	return 0
}

// getCacheController implements CachedNameServer.
func (s *QUICNameServer) getCacheController() *CacheController { return s.cacheController }

// sendQuery implements CachedNameServer.
func (s *QUICNameServer) sendQuery(ctx context.Context, noResponseErrCh chan<- error, fqdn string, option dns_feature.IPOption) {
	errors.LogInfo(ctx, s.Name(), " querying: ", fqdn)

	reqs, err := buildReqMsgs(fqdn, option, s.newReqID, genEDNS0Options(s.clientIP, 0))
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
				Protocol:       "quic",
				SkipDNSResolve: true,
			})

			var cancel context.CancelFunc
			dnsCtx, cancel = context.WithDeadline(dnsCtx, deadline)
			defer cancel()

			b, err := dns.PackMessage(r.msg)
			if err != nil {
				errors.LogErrorInner(ctx, err, "failed to pack dns query")
				if noResponseErrCh != nil {
					noResponseErrCh <- err
				}
				return
			}

			dnsReqBuf := buf.New()
			defer dnsReqBuf.Release()
			err = binary.Write(dnsReqBuf, binary.BigEndian, uint16(b.Len()))
			if err != nil {
				errors.LogErrorInner(ctx, err, "binary write failed")
				if noResponseErrCh != nil {
					noResponseErrCh <- err
				}
				return
			}
			_, err = dnsReqBuf.Write(b.Bytes())
			if err != nil {
				errors.LogErrorInner(ctx, err, "buffer write failed")
				if noResponseErrCh != nil {
					noResponseErrCh <- err
				}
				return
			}
			b.Release()

			conn, err := s.openStream(dnsCtx)
			if err != nil {
				errors.LogErrorInner(ctx, err, "failed to open quic connection")
				if noResponseErrCh != nil {
					noResponseErrCh <- err
				}
				return
			}
			_ = conn.SetDeadline(deadline)
			stopStream := context.AfterFunc(dnsCtx, func() {
				conn.CancelRead(0)
				conn.CancelWrite(0)
			})
			defer stopStream()

			_, err = conn.Write(dnsReqBuf.Bytes())
			if err != nil {
				errors.LogErrorInner(ctx, err, "failed to send query")
				if noResponseErrCh != nil {
					noResponseErrCh <- err
				}
				return
			}

			_ = conn.Close()

			respBuf := buf.New()
			defer respBuf.Release()
			n, err := respBuf.ReadFullFrom(conn, 2)
			if err != nil && n == 0 {
				errors.LogErrorInner(ctx, err, "failed to read response length")
				if noResponseErrCh != nil {
					noResponseErrCh <- err
				}
				return
			}
			var length uint16
			err = binary.Read(bytes.NewReader(respBuf.Bytes()), binary.BigEndian, &length)
			if err != nil {
				errors.LogErrorInner(ctx, err, "failed to parse response length")
				if noResponseErrCh != nil {
					noResponseErrCh <- err
				}
				return
			}
			respBuf.Clear()
			n, err = respBuf.ReadFullFrom(conn, int32(length))
			if err != nil && n == 0 {
				errors.LogErrorInner(ctx, err, "failed to read response length")
				if noResponseErrCh != nil {
					noResponseErrCh <- err
				}
				return
			}

			rec, err := parseResponse(respBuf.Bytes())
			if err != nil {
				errors.LogErrorInner(ctx, err, "failed to handle response")
				if noResponseErrCh != nil {
					noResponseErrCh <- err
				}
				return
			}
			s.cacheController.updateRecord(r, rec)
		}(req)
	}
}

// QueryIP implements Server.
func (s *QUICNameServer) QueryIP(ctx context.Context, domain string, option dns_feature.IPOption) ([]net.IP, uint32, error) {
	return queryIP(ctx, s, domain, option)
}

func isActive(s *quic.Conn) bool {
	select {
	case <-s.Context().Done():
		return false
	default:
		return true
	}
}

func (s *QUICNameServer) getConnection(ctx context.Context) (*quic.Conn, error) {
	for {
		s.Lock()
		if s.closed {
			s.Unlock()
			return nil, errors.New("quic nameserver closed")
		}
		if s.connection != nil && isActive(s.connection) {
			conn := s.connection
			s.Unlock()
			return conn, nil
		}
		if s.connection != nil {
			old := s.connection
			s.connection = nil
			_ = old.CloseWithError(0, "")
		}
		if wait := s.dialing; wait != nil {
			srvCtx := s.ctx
			s.Unlock()
			select {
			case <-wait:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-srvCtx.Done():
				return nil, errors.New("quic nameserver closed")
			}
		}
		done := make(chan struct{})
		s.dialing = done
		dialCtx := s.dialCtx
		myEpoch := s.epoch
		s.Unlock()

		conn, err := s.dialConnection(ctx, dialCtx)

		s.Lock()
		if s.dialing == done {
			s.dialing = nil
			close(done)
		}
		if err != nil {
			s.Unlock()
			return nil, err
		}
		if s.closed || s.epoch != myEpoch {
			closed := s.closed
			s.Unlock()
			_ = conn.CloseWithError(0, "")
			if closed {
				return nil, errors.New("quic nameserver closed")
			}
			continue
		}
		if s.connection != nil && isActive(s.connection) {
			existing := s.connection
			s.Unlock()
			_ = conn.CloseWithError(0, "")
			return existing, nil
		}
		s.connection = conn
		s.Unlock()
		return conn, nil
	}
}

func (s *QUICNameServer) dialConnection(reqCtx, srvCtx context.Context) (*quic.Conn, error) {
	conn, err := s.openConnection(reqCtx, srvCtx)
	if err != nil {
		if (reqCtx != nil && reqCtx.Err() != nil) || srvCtx.Err() != nil {
			return nil, err
		}
		// This does not look too nice, but QUIC (or maybe quic-go)
		// doesn't seem stable enough.
		// Maybe retransmissions aren't fully implemented in quic-go?
		// Anyways, the simple solution is to make a second try when
		// it fails to open the QUIC connection.
		conn, err = s.openConnection(reqCtx, srvCtx)
		if err != nil {
			return nil, err
		}
	}
	return conn, nil
}

func (s *QUICNameServer) openConnection(reqCtx, srvCtx context.Context) (*quic.Conn, error) {
	dialCtx, cancel := context.WithTimeout(srvCtx, handshakeTimeout)
	defer cancel()
	if reqCtx != nil {
		if deadline, ok := reqCtx.Deadline(); ok {
			var dlCancel context.CancelFunc
			dialCtx, dlCancel = context.WithDeadline(dialCtx, deadline)
			defer dlCancel()
		}
		if reqCtx.Done() != nil {
			stop := context.AfterFunc(reqCtx, cancel)
			defer stop()
		}
	}
	tlsConfig := tls.Config{}
	quicConfig := &quic.Config{
		HandshakeIdleTimeout: handshakeTimeout,
	}
	tlsConfig.ServerName = s.destination.Address.String()
	conn, err := quic.DialAddr(dialCtx, s.destination.NetAddr(), tlsConfig.GetTLSConfig(tls.WithNextProto("http/1.1", http2.NextProtoTLS, NextProtoDQ)), quicConfig)
	log.Record(&log.AccessMessage{
		From:   "DNS",
		To:     s.destination,
		Status: log.AccessAccepted,
		Detour: "local",
	})
	if err != nil {
		return nil, err
	}

	return conn, nil
}

func (s *QUICNameServer) openStream(ctx context.Context) (*quic.Stream, error) {
	conn, err := s.getConnection(ctx)
	if err != nil {
		return nil, err
	}

	// open a new stream
	return conn.OpenStreamSync(ctx)
}
