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

const (
	resolverTimeout = 16 * time.Second
	// defaultStagger is how long a server may take over UDP before the next one is asked as well.
	defaultStagger = 1500 * time.Millisecond
	// Go's resolver accepts UDP DNS replies up to 1232 bytes (net.maxDNSPacketSize).
	maxUDPReply = 1232
)

var (
	errProtectDNSConnection = errors.New("protect DNS connection failed")
	errRetryableAnswer      = errors.New("DNS server could not answer")
	errUnparsedQuery        = errors.New("unparsed DNS query")
	errForeignReply         = errors.New("DNS reply to another query")
	errResolverClosed       = errors.New("DNS resolver removed")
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
	closed  atomic.Bool
}

// close ends the configuration for good ([resetDNS]): its running exchanges stop, and a lookup
// through a resolver of it that comes later, after the core stopped, fails at once.
func (c *resolverConfig) close() {
	c.closed.Store(true)
	c.current.Load().retire()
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

	return config.newResolver(), config, nil
}

// newResolver gives a resolver that asks this configuration's current list.
func (c *resolverConfig) newResolver() *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial:     c.dial,
	}
}

func (c *resolverConfig) dial(ctx context.Context, network, address string) (net.Conn, error) {
	if c.closed.Load() {
		return nil, errResolverClosed
	}
	// Android may report a loopback resolver to Go. Always use the DNS
	// endpoints selected by the VPN configuration instead.
	if network == "udp" {
		return &cachedConn{config: c, ctx: ctx, address: address}, nil
	}
	return &streamConn{ctx: ctx, exchange: func(ctx context.Context, query []byte, key question, id uint16) ([]byte, error) {
		return c.exchange(ctx, true, "", query, key, id)
	}}, nil
}

// exchange asks the current list for the reply to query, over TCP for a stream. A list that a
// newer one replaced meanwhile stops, and the query goes to the newer one: no answer from the
// network that was left is returned once the swap happened. Over UDP the current list's cache
// answers first, and a query that Go's other nameserver ([cachedConn.address]) just left
// unanswered fails at once with context.DeadlineExceeded, as the timeout it repeats.
func (c *resolverConfig) exchange(ctx context.Context, stream bool, address string, query []byte, key question, id uint16) ([]byte, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, resolverTimeout)
		defer cancel()
	}
	for {
		if c.closed.Load() {
			return nil, errResolverClosed
		}
		upstreams := c.current.Load()
		if upstreams.retired.Err() != nil {
			continue
		}
		if stream {
			if reply := upstreams.cache.lookupTCP(key); reply != nil {
				if upstreams.retired.Err() != nil {
					continue
				}
				binary.BigEndian.PutUint16(reply, id)
				return reply, nil
			}
		} else {
			reply, repeat := upstreams.cache.lookup(key, address)
			if upstreams.retired.Err() != nil {
				continue
			}
			if reply != nil {
				if len(reply) > maxUDPReply {
					if stub := truncatedStub(query, id); stub != nil {
						return stub, nil
					}
				} else {
					binary.BigEndian.PutUint16(reply, id)
					return reply, nil
				}
			}
			if repeat {
				return nil, context.DeadlineExceeded
			}
		}
		attempt, cancel := context.WithCancel(ctx)
		stop := context.AfterFunc(upstreams.retired, cancel)
		if upstreams.retired.Err() != nil {
			stop()
			cancel()
			continue
		}
		var reply []byte
		var err error
		if stream {
			reply, err = upstreams.exchangeTCP(attempt, c.dialer, query, key, id)
		} else {
			reply, err = upstreams.exchangeUDP(attempt, c.dialer, c.stagger, query, key, id)
		}
		stop()
		cancel()
		if upstreams.retired.Err() != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue
		}
		if !stream && errors.Is(err, context.DeadlineExceeded) {
			// Also when a server's failure is returned after the whole budget: Go's next
			// nameserver would only repeat it.
			upstreams.cache.timedOut(key, address)
		} else if reply != nil && !retryableAnswer(reply) {
			upstreams.cache.store(key, id, reply)
		}
		if reply != nil {
			return reply, nil
		}
		return nil, err
	}
}

// staggerDelay is how long the server just asked may take before the next one is asked too:
// stagger, but no more than an equal share of what is left of the deadline among the servers
// not yet asked and this one, so the last one, often the bootstrap server, still gets its share.
// The deadline is Go's per-attempt one (5 s by default): Go runs a lookup without its caller's
// deadline, so a caller that gives up sooner may do so before the last server was asked. A known
// limit, not passed through.
func staggerDelay(stagger, remaining time.Duration, untried int) time.Duration {
	share := remaining / time.Duration(max(untried, 1))
	return max(min(stagger, share), 0)
}

func remaining(ctx context.Context) time.Duration {
	deadline, _ := ctx.Deadline()
	return time.Until(deadline)
}

// retryableAnswer says whether a reply reports an error, so that another server may answer: any
// rcode, an EDNS extended one too, but NOERROR and NXDOMAIN, which are answers, and a lame
// referral as Go's checkHeader tells it (NOERROR, neither authoritative nor recursive, without
// answers and additional records), which Go would reject. An empty answer (NODATA) is an answer.
func retryableAnswer(reply []byte) bool {
	var parser dnsmessage.Parser
	header, err := parser.Start(reply)
	if err != nil || parser.SkipAllQuestions() != nil {
		return false
	}
	_, err = parser.AnswerHeader()
	answers := err != dnsmessage.ErrSectionDone
	rcode, additionals := header.RCode, false
	if !answers || parser.SkipAllAnswers() == nil {
		if parser.SkipAllAuthorities() == nil {
			for {
				additional, err := parser.AdditionalHeader()
				if err != nil {
					break
				}
				additionals = true
				if additional.Type == dnsmessage.TypeOPT {
					rcode = additional.ExtendedRCode(rcode)
					break
				}
				if parser.SkipAdditional() != nil {
					break
				}
			}
		}
	}
	if rcode == dnsmessage.RCodeSuccess && !header.Authoritative && !header.RecursionAvailable && !answers && !additionals {
		return true
	}
	return rcode != dnsmessage.RCodeSuccess && rcode != dnsmessage.RCodeNameError
}

func truncatedReply(reply []byte) bool {
	var parser dnsmessage.Parser
	header, err := parser.Start(reply)
	return err == nil && header.Truncated
}

// truncatedStub builds a minimal truncated response echoing query's question so Go's resolver
// switches to streamConn (which serves the cached oversized TCP reply without another lookup).
func truncatedStub(query []byte, id uint16) []byte {
	var parser dnsmessage.Parser
	if _, err := parser.Start(query); err != nil {
		return nil
	}
	q, err := parser.Question()
	if err != nil {
		return nil
	}
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, Response: true, Truncated: true, RecursionAvailable: true})
	_ = builder.StartQuestions()
	_ = builder.Question(q)
	stub, err := builder.Finish()
	if err != nil {
		return nil
	}
	return stub
}

// exchangeUDP asks the preferred server, then each next one when the one asked last failed or
// took its stagger, and returns the first answer, whose server is preferred from then on. A
// server that could not answer is a failed attempt; its reply is returned only when no server
// answers, with context.DeadlineExceeded when the budget ran out meanwhile. A truncated UDP
// reply does not promote its server or stop the remaining UDP attempts: while other UDP servers
// remain untried or in flight, it starts the next UDP server and runs a bounded TCP retry in
// parallel so a working TCP server still wins without waiting for a silent fallback, while a
// network that blocks TCP/53 still gets another server's full UDP answer. Once every UDP attempt
// has ended, any truncated reply is returned at once without waiting on hanging TCP retries. If
// TCP returns more than maxUDPReply bytes (which Go's UDP read buffer cannot hold), the server
// is promoted, the full reply is stashed in the cache for Go's immediate stream exchange (so it
// makes no second TCP query), and the truncated UDP reply is returned. It returns once every
// query it started has ended.
func (u *resolverUpstreams) exchangeUDP(ctx context.Context, dialer *net.Dialer, stagger time.Duration, query []byte, key question, id uint16) ([]byte, error) {
	ctx, cancel := context.WithCancel(ctx)
	var queries sync.WaitGroup
	defer queries.Wait()
	defer cancel()
	type result struct {
		index, offset int
		reply         []byte
		err           error
		tcp           bool
		truncated     []byte
	}
	// Each server produces at most one UDP result and one TCP retry result.
	results := make(chan result, 2*len(u.servers))
	first := int(u.preferred.Load())
	launch := func(offset int) {
		index := (first + offset) % len(u.servers)
		queries.Go(func() {
			reply, err := queryUDP(ctx, dialer, u.servers[index], query, key, id)
			results <- result{index: index, offset: offset, reply: reply, err: err}
		})
	}
	launch(0)
	started, udpPending := 1, 1
	timer := time.NewTimer(staggerDelay(stagger, remaining(ctx), len(u.servers)))
	defer timer.Stop()
	var failed, truncated []byte
	var lastErr error
	for udpPending > 0 || started < len(u.servers) {
		var next bool
		select {
		case <-ctx.Done():
			return firstOf(truncated, failed), ctx.Err()
		case res := <-results:
			if !res.tcp {
				udpPending--
			}
			switch {
			case res.err != nil:
				lastErr = res.err
			case retryableAnswer(res.reply):
				failed, lastErr = firstOf(failed, res.reply), errRetryableAnswer
			case truncatedReply(res.reply):
				truncated, lastErr = firstOf(truncated, res.reply), errRetryableAnswer
				if !res.tcp && (udpPending > 0 || started < len(u.servers)) {
					idx, trunc := res.index, res.reply
					if tcpBudget := remaining(ctx) / 2; tcpBudget > 0 {
						queries.Go(func() {
							tcpCtx, tcpCancel := context.WithTimeout(ctx, tcpBudget)
							defer tcpCancel()
							reply, err := queryTCP(tcpCtx, dialer, u.servers[idx], query, key, id)
							results <- result{index: idx, offset: -1, reply: reply, err: err, tcp: true, truncated: trunc}
						})
					}
				}
			default:
				u.preferred.Store(int32(res.index))
				if res.tcp && len(res.reply) > maxUDPReply {
					u.cache.stashTCP(key, res.reply)
					u.cache.store(key, id, res.reply)
					return res.truncated, nil
				}
				return res.reply, nil
			}
			// The UDP attempt started last failed: the next server is asked now, not after an older
			// one that has not answered yet.
			next = !res.tcp && (udpPending == 0 || res.offset == started-1)
		case <-timer.C:
			next = true
		}
		if !next || started == len(u.servers) {
			continue
		}
		launch(started)
		started++
		udpPending++
		if started < len(u.servers) {
			timer.Reset(staggerDelay(stagger, remaining(ctx), len(u.servers)-started+1))
		}
	}
	if reply := firstOf(truncated, failed); reply != nil {
		return reply, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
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
	closed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(closed)
		_ = conn.Close()
	})
	defer func() {
		if !stop() {
			<-closed
		}
	}()
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	// One extra byte detects an oversized datagram even when the server omitted TC.
	reply := make([]byte, maxUDPReply+1)
	for {
		n, err := conn.Read(reply)
		if err != nil && datagramTooLong(err) {
			// The buffer holds the datagram's first bytes: enough to match it, and too long.
			n, err = len(reply), nil
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}
		if _, matched := replyTTL(key, id, reply[:n]); matched {
			if n > maxUDPReply {
				return truncatedStub(query, id), nil
			}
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
	closed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(closed)
		_ = conn.Close()
	})
	defer func() {
		if !stop() {
			<-closed
		}
	}()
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
