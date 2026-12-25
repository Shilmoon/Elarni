package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"math"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Xray's localhost name server keeps no cache, so every connection asked again (Elarni). And
// without a resolv.conf, as on Android, Go asks its two default servers twice each; both reach
// the one server here, so an unreachable server cost 4 timeouts (20 s) per name instead of 2.
const (
	cacheEntries   = 256
	maxCacheTTL    = 5 * time.Minute
	maxNegativeTTL = 30 * time.Second
	// Go asks the next server as soon as one times out.
	retryWindow = time.Second
)

var now = time.Now

type question struct {
	name  string // lower case
	qtype dnsmessage.Type
	class dnsmessage.Class
	wire  string // the whole query but its ID, where a reply answers only that query (configExchange)
}

type cachedAnswer struct {
	reply           []byte
	stored, expires time.Time
}

// at returns a copy of the reply with its TTLs lowered by its age at t, but not below 1.
func (a cachedAnswer) at(t time.Time) []byte {
	reply, age := slices.Clone(a.reply), uint32(max(t.Sub(a.stored), 0)/time.Second)
	if age == 0 || len(reply) < 12 {
		return reply
	}
	questions := int(binary.BigEndian.Uint16(reply[4:]))
	records := int(binary.BigEndian.Uint16(reply[6:])) + int(binary.BigEndian.Uint16(reply[8:])) + int(binary.BigEndian.Uint16(reply[10:]))
	offset := 12
	for i := range questions + records {
		for offset < len(reply) && reply[offset] != 0 && reply[offset] < 0xc0 {
			offset += 1 + int(reply[offset])
		}
		if offset < len(reply) && reply[offset] >= 0xc0 {
			offset++ // a pointer ends the name and has two bytes
		}
		offset++
		if i < questions {
			offset += 4
			continue
		}
		if offset+10 > len(reply) {
			break
		}
		ttl := binary.BigEndian.Uint32(reply[offset+4:])
		// An OPT record keeps flags in this field.
		if ttl > 0 && dnsmessage.Type(binary.BigEndian.Uint16(reply[offset:])) != dnsmessage.TypeOPT {
			binary.BigEndian.PutUint32(reply[offset+4:], max(ttl, age+1)-age)
		}
		offset += 10 + int(binary.BigEndian.Uint16(reply[offset+8:]))
	}
	return reply
}

type timeout struct {
	address string
	at      time.Time
}

type answerCache struct {
	mu       sync.Mutex
	answers  map[question]cachedAnswer
	stashed  map[question]cachedAnswer
	timeouts map[question]timeout
	swept    time.Time
}

func newAnswerCache() *answerCache {
	return &answerCache{
		answers:  map[question]cachedAnswer{},
		stashed:  map[question]cachedAnswer{},
		timeouts: map[question]timeout{},
	}
}

// lookup returns a copy of the cached reply, or whether another of Go's servers would only repeat
// the query this server just left unanswered.
func (c *answerCache) lookup(q question, address string) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := now()
	if answer, ok := c.answers[q]; ok {
		if t.Before(answer.expires) {
			return answer.at(t), false
		}
		delete(c.answers, q)
	}
	last, ok := c.timeouts[q]
	return nil, ok && last.address != address && t.Sub(last.at) < retryWindow
}

// stashTCP holds one oversized (>maxUDPReply) TCP reply fetched during a UDP exchange for Go's
// immediate follow-up stream exchange, even when the reply has TTL 0.
func (c *answerCache) stashTCP(q question, reply []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := now()
	if len(c.stashed) >= cacheEntries {
		for key, item := range c.stashed {
			if !t.Before(item.expires) {
				delete(c.stashed, key)
			}
		}
		if len(c.stashed) >= cacheEntries {
			return
		}
	}
	c.stashed[q] = cachedAnswer{reply: slices.Clone(reply), stored: t, expires: t.Add(retryWindow)}
}

// lookupTCP returns a copy of a stashed one-shot TCP reply or a live cached answer for q.
func (c *answerCache) lookupTCP(q question) []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := now()
	if item, ok := c.stashed[q]; ok {
		delete(c.stashed, q)
		if t.Before(item.expires) {
			return item.at(t)
		}
	}
	if answer, ok := c.answers[q]; ok {
		if t.Before(answer.expires) {
			return answer.at(t)
		}
		delete(c.answers, q)
	}
	return nil
}

func (c *answerCache) store(q question, id uint16, reply []byte) {
	ttl, matched := replyTTL(q, id, reply)
	if !matched {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.timeouts, q)
	if ttl <= 0 {
		return
	}
	t := now()
	if len(c.answers) >= cacheEntries {
		// A full cache takes new answers as old ones expire; one sweep a second keeps a miss O(1).
		if t.Sub(c.swept) < time.Second {
			return
		}
		c.swept = t
		for key, answer := range c.answers {
			if !t.Before(answer.expires) {
				delete(c.answers, key)
			}
		}
		if len(c.answers) >= cacheEntries {
			return
		}
	}
	c.answers[q] = cachedAnswer{reply: slices.Clone(reply), stored: t, expires: t.Add(ttl)}
}

func (c *answerCache) timedOut(q question, address string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := now()
	if len(c.timeouts) >= cacheEntries {
		for key, last := range c.timeouts {
			if t.Sub(last.at) >= retryWindow {
				delete(c.timeouts, key)
			}
		}
		if len(c.timeouts) >= cacheEntries {
			return // Go's own retries still run
		}
	}
	c.timeouts[q] = timeout{address: address, at: t}
}

// replyTTL says whether reply answers query id for q, and for how long it may be reused.
func replyTTL(q question, id uint16, reply []byte) (time.Duration, bool) {
	var parser dnsmessage.Parser
	header, err := parser.Start(reply)
	if err != nil || header.ID != id || !header.Response {
		return 0, false
	}
	got, err := parser.Question()
	if err != nil || got.Type != q.qtype || got.Class != q.class || !strings.EqualFold(got.Name.String(), q.name) {
		return 0, false
	}
	if header.Truncated || header.RCode != dnsmessage.RCodeSuccess && header.RCode != dnsmessage.RCodeNameError || parser.SkipAllQuestions() != nil {
		return 0, true
	}
	ttl, answers := uint32(math.MaxUint32), 0
	for {
		answer, err := parser.AnswerHeader()
		if err == dnsmessage.ErrSectionDone {
			break
		}
		if err != nil || parser.SkipAnswer() != nil {
			return 0, true
		}
		ttl, answers = min(ttl, answer.TTL), answers+1
	}
	if header.RCode == dnsmessage.RCodeSuccess && answers > 0 {
		return min(time.Duration(ttl)*time.Second, maxCacheTTL), true
	}
	// RFC 2308: a missing name or record is cached for the SOA's minimum, and only with an SOA.
	for {
		authority, err := parser.AuthorityHeader()
		if err != nil {
			return 0, true
		}
		if authority.Type == dnsmessage.TypeSOA {
			soa, err := parser.SOAResource()
			if err != nil {
				return 0, true
			}
			return min(time.Duration(min(authority.TTL, soa.MinTTL))*time.Second, maxNegativeTTL), true
		}
		if parser.SkipAuthority() != nil {
			return 0, true
		}
	}
}

// cachedConn carries one UDP exchange of Go's resolver: one query, then its reply, which the
// first read asks of the list current then ([resolverConfig.exchange]), its cache first.
type cachedConn struct {
	config   *resolverConfig
	ctx      context.Context
	address  string
	deadline time.Time
	asked    question
	id       uint16
	query    []byte
}

func parseQuery(b []byte) (question, uint16, bool) {
	var parser dnsmessage.Parser
	header, err := parser.Start(b)
	if err != nil || header.Response {
		return question{}, 0, false
	}
	q, err := parser.Question()
	return question{name: strings.ToLower(q.Name.String()), qtype: q.Type, class: q.Class}, header.ID, err == nil
}

func (c *cachedConn) Write(b []byte) (int, error) {
	asked, id, known := parseQuery(b)
	if !known {
		return 0, errUnparsedQuery
	}
	c.asked, c.id, c.query = asked, id, slices.Clone(b)
	return len(b), nil
}

func (c *cachedConn) Read(b []byte) (int, error) {
	if c.query == nil {
		return 0, net.ErrClosed
	}
	query := c.query
	c.query = nil
	ctx := c.ctx
	if !c.deadline.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, c.deadline)
		defer cancel()
	}
	reply, err := c.config.exchange(ctx, false, c.address, query, c.asked, c.id)
	if err == nil {
		return copy(b, reply), nil
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return 0, &net.OpError{Op: "read", Net: "udp", Err: os.ErrDeadlineExceeded}
	}
	return 0, err
}

// ReadFrom and WriteTo make Go's resolver frame queries as datagrams; it calls only Read and Write.
func (c *cachedConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := c.Read(b)
	return n, c.RemoteAddr(), err
}

func (c *cachedConn) WriteTo(b []byte, _ net.Addr) (int, error) { return c.Write(b) }

func (c *cachedConn) Close() error                      { return nil }
func (c *cachedConn) LocalAddr() net.Addr               { return &net.UDPAddr{} }
func (c *cachedConn) RemoteAddr() net.Addr              { return &net.UDPAddr{} }
func (c *cachedConn) SetDeadline(t time.Time) error     { c.deadline = t; return nil }
func (c *cachedConn) SetReadDeadline(t time.Time) error { c.deadline = t; return nil }
func (c *cachedConn) SetWriteDeadline(time.Time) error  { return nil }
