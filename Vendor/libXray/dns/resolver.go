package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const resolverTimeout = 16 * time.Second

// defaultStagger is how long a server may take over UDP before the next one is asked as well.
const defaultStagger = 1500 * time.Millisecond

var (
	errProtectDNSConnection = errors.New("protect DNS connection failed")
	errRetryableAnswer      = errors.New("DNS server could not answer")
	errUnparsedQuery        = errors.New("unparsed DNS query")
	errForeignReply         = errors.New("DNS reply to another query")
)

type protectSocket func(fd uintptr) bool

func newResolver(server string, protect protectSocket) (*net.Resolver, error) {
	resolver, _, err := newConfigurableResolver(server, protect, defaultStagger)
	return resolver, err
}

type resolverConfig struct {
	current atomic.Pointer[resolverUpstreams]
	dialer  *net.Dialer
	stagger time.Duration
}

// resolverUpstreams is one list of servers (one network's), asked from the one that answered
// last. A newer list retires it: what its exchanges would still answer is dropped.
type resolverUpstreams struct {
	servers   []string
	cache     *answerCache
	preferred atomic.Int32
	retired   context.Context
	retire    context.CancelFunc
}

func (c *resolverConfig) update(addresses string) error {
	servers := strings.Split(addresses, ",")
	for _, server := range servers {
		if err := validateServer(server); err != nil {
			return err
		}
	}
	retired, retire := context.WithCancel(context.Background())
	if old := c.current.Swap(&resolverUpstreams{servers: servers, cache: newAnswerCache(), retired: retired, retire: retire}); old != nil {
		old.retire()
	}
	return nil
}

func newConfigurableResolver(addresses string, protect protectSocket, stagger time.Duration) (*net.Resolver, *resolverConfig, error) {
	config := &resolverConfig{stagger: stagger}
	if err := config.update(addresses); err != nil {
		return nil, nil, err
	}
	// The servers are numeric, so the dialer's resolver never looks anything up. Its own one keeps
	// it from reading net.DefaultResolver, which installing and removing this resolver replaces.
	config.dialer = &net.Dialer{Timeout: resolverTimeout, Resolver: &net.Resolver{}}
	if protect != nil {
		config.dialer.Control = func(_, _ string, connection syscall.RawConn) error {
			var protectErr error
			if err := connection.Control(func(fd uintptr) {
				if !protect(fd) {
					protectErr = errProtectDNSConnection
				}
			}); err != nil {
				return err
			}
			return protectErr
		}
	}

	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			// Android may report a loopback resolver to Go. Always use the DNS
			// endpoints selected by the VPN configuration instead.
			if network == "udp" {
				return &cachedConn{cache: config.current.Load().cache, ctx: ctx, address: address,
					exchange: func(ctx context.Context, query []byte, key question, id uint16) ([]byte, *answerCache, error) {
						return config.exchange(ctx, false, query, key, id)
					}}, nil
			}
			return &streamConn{ctx: ctx, exchange: func(ctx context.Context, query []byte, key question, id uint16) ([]byte, error) {
				reply, _, err := config.exchange(ctx, true, query, key, id)
				return reply, err
			}}, nil
		},
	}, config, nil
}

// exchange asks the current list for the reply to query, over TCP for a stream. A list that a
// newer one replaced meanwhile stops, and the query goes to the newer one: no answer from the
// network that was left is returned once the swap happened. It also returns the cache of the
// list that answered.
func (c *resolverConfig) exchange(ctx context.Context, stream bool, query []byte, key question, id uint16) ([]byte, *answerCache, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, resolverTimeout)
		defer cancel()
	}
	for {
		upstreams := c.current.Load()
		attempt, cancel := context.WithCancel(ctx)
		stop := context.AfterFunc(upstreams.retired, cancel)
		var reply []byte
		var err error
		if stream {
			reply, err = upstreams.exchangeTCP(attempt, c.dialer, query, key, id)
		} else {
			reply, err = upstreams.exchangeUDP(attempt, c.dialer, c.stagger, query, key, id)
		}
		stop()
		cancel()
		if upstreams.retired.Err() == nil {
			return reply, upstreams.cache, err
		}
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
	}
}

// staggerDelay is how long the server just asked may take before the next one is asked too:
// stagger, but no more than an equal share of what is left of the deadline among the servers
// not yet asked and this one, so the last one, often the bootstrap server, still gets its share.
func staggerDelay(stagger, remaining time.Duration, untried int) time.Duration {
	share := remaining / time.Duration(max(untried, 1))
	return max(min(stagger, share), 0)
}

func remaining(ctx context.Context) time.Duration {
	deadline, _ := ctx.Deadline()
	return time.Until(deadline)
}

// retryableAnswer says whether a reply only reports that its server could not answer
// (SERVFAIL, REFUSED, NOTIMP), so that another server may. Other answers, a missing name or
// an empty one too, are answers.
func retryableAnswer(reply []byte) bool {
	var parser dnsmessage.Parser
	header, err := parser.Start(reply)
	if err != nil {
		return false
	}
	switch header.RCode {
	case dnsmessage.RCodeServerFailure, dnsmessage.RCodeRefused, dnsmessage.RCodeNotImplemented:
		return true
	}
	return false
}

// exchangeUDP asks the preferred server, then each next one when the one before failed or took
// its stagger, and returns the first answer, whose server is preferred from then on. A server
// that could not answer is a failed attempt; its reply is returned only when no server answers.
// It returns once every query it started has ended.
func (u *resolverUpstreams) exchangeUDP(ctx context.Context, dialer *net.Dialer, stagger time.Duration, query []byte, key question, id uint16) ([]byte, error) {
	ctx, cancel := context.WithCancel(ctx)
	var queries sync.WaitGroup
	defer queries.Wait()
	defer cancel()
	type result struct {
		index int
		reply []byte
		err   error
	}
	results := make(chan result, len(u.servers))
	first := int(u.preferred.Load())
	launch := func(offset int) {
		index := (first + offset) % len(u.servers)
		queries.Go(func() {
			reply, err := queryUDP(ctx, dialer, u.servers[index], query, key, id)
			results <- result{index, reply, err}
		})
	}
	launch(0)
	started, pending := 1, 1
	timer := time.NewTimer(staggerDelay(stagger, remaining(ctx), len(u.servers)))
	defer timer.Stop()
	var failed []byte
	var lastErr error
	for pending > 0 || started < len(u.servers) {
		select {
		case <-ctx.Done():
			if failed != nil {
				return failed, nil
			}
			return nil, ctx.Err()
		case result := <-results:
			pending--
			switch {
			case result.err != nil:
				lastErr = result.err
			case retryableAnswer(result.reply):
				failed, lastErr = firstOf(failed, result.reply), errRetryableAnswer
			default:
				u.preferred.Store(int32(result.index))
				return result.reply, nil
			}
			if pending > 0 || started == len(u.servers) {
				continue
			}
		case <-timer.C:
			if started == len(u.servers) {
				continue
			}
		}
		launch(started)
		started++
		pending++
		if started < len(u.servers) {
			timer.Reset(staggerDelay(stagger, remaining(ctx), len(u.servers)-started+1))
		}
	}
	if failed != nil {
		return failed, nil
	}
	return nil, lastErr
}

// exchangeTCP asks one server after another, each for at most an equal share of what is left of
// the deadline, so a server that takes the connection and never answers does not hold the
// others back. The server that answered is preferred from then on.
func (u *resolverUpstreams) exchangeTCP(ctx context.Context, dialer *net.Dialer, query []byte, key question, id uint16) ([]byte, error) {
	first := int(u.preferred.Load())
	var failed []byte
	var lastErr error
	for offset := range u.servers {
		index := (first + offset) % len(u.servers)
		attempt, cancel := context.WithTimeout(ctx, remaining(ctx)/time.Duration(len(u.servers)-offset))
		reply, err := queryTCP(attempt, dialer, u.servers[index], query, key, id)
		cancel()
		switch {
		case err != nil:
			lastErr = err
		case retryableAnswer(reply):
			failed, lastErr = firstOf(failed, reply), errRetryableAnswer
		default:
			u.preferred.Store(int32(index))
			return reply, nil
		}
		if ctx.Err() != nil {
			break
		}
	}
	if failed != nil {
		return failed, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return nil, lastErr
}

func firstOf(kept, next []byte) []byte {
	if kept != nil {
		return kept
	}
	return next
}

func queryUDP(ctx context.Context, dialer *net.Dialer, address string, query []byte, key question, id uint16) ([]byte, error) {
	conn, err := dialer.DialContext(ctx, "udp", address)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	// Go's resolver accepts UDP DNS replies up to 1232 bytes.
	reply := make([]byte, 1232)
	for {
		n, err := conn.Read(reply)
		if err != nil {
			return nil, err
		}
		if _, matched := replyTTL(key, id, reply[:n]); matched {
			return reply[:n], nil
		}
	}
}

func queryTCP(ctx context.Context, dialer *net.Dialer, address string, query []byte, key question, id uint16) ([]byte, error) {
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...)); err != nil {
		return nil, err
	}
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return nil, err
	}
	reply := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(conn, reply); err != nil {
		return nil, err
	}
	if _, matched := replyTTL(key, id, reply); !matched {
		return nil, errForeignReply
	}
	return reply, nil
}

// streamConn carries one TCP exchange of Go's resolver: it takes the framed query Go writes, and
// on the first read asks the servers ([resolverConfig.exchange]) and returns the framed reply.
type streamConn struct {
	ctx      context.Context
	exchange func(context.Context, []byte, question, uint16) ([]byte, error)
	deadline time.Time
	written  []byte
	reply    []byte
	asked    bool
}

func (c *streamConn) Write(b []byte) (int, error) {
	c.written = append(c.written, b...)
	return len(b), nil
}

func (c *streamConn) Read(b []byte) (int, error) {
	if !c.asked {
		c.asked = true
		if len(c.written) < 2 || len(c.written)-2 < int(binary.BigEndian.Uint16(c.written)) {
			return 0, errUnparsedQuery
		}
		query := c.written[2 : 2+int(binary.BigEndian.Uint16(c.written))]
		key, id, ok := parseQuery(query)
		if !ok {
			return 0, errUnparsedQuery
		}
		ctx := c.ctx
		if !c.deadline.IsZero() {
			var cancel context.CancelFunc
			ctx, cancel = context.WithDeadline(ctx, c.deadline)
			defer cancel()
		}
		reply, err := c.exchange(ctx, query, key, id)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				return 0, &net.OpError{Op: "read", Net: "tcp", Err: os.ErrDeadlineExceeded}
			}
			return 0, err
		}
		c.reply = append(binary.BigEndian.AppendUint16(nil, uint16(len(reply))), reply...)
	}
	if len(c.reply) == 0 {
		return 0, io.EOF
	}
	n := copy(b, c.reply)
	c.reply = c.reply[n:]
	return n, nil
}

func (c *streamConn) Close() error                      { return nil }
func (c *streamConn) LocalAddr() net.Addr               { return &net.TCPAddr{} }
func (c *streamConn) RemoteAddr() net.Addr              { return &net.TCPAddr{} }
func (c *streamConn) SetDeadline(t time.Time) error     { c.deadline = t; return nil }
func (c *streamConn) SetReadDeadline(t time.Time) error { c.deadline = t; return nil }
func (c *streamConn) SetWriteDeadline(time.Time) error  { return nil }

func validateServer(server string) error {
	host, portText, err := net.SplitHostPort(server)
	if err != nil {
		return fmt.Errorf("invalid DNS server %q: %w", server, err)
	}
	if zoneIndex := strings.LastIndexByte(host, '%'); zoneIndex >= 0 {
		host = host[:zoneIndex]
	}
	if net.ParseIP(host) == nil {
		return fmt.Errorf("invalid DNS server IP %q", host)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid DNS server port %q", portText)
	}
	return nil
}
