package xdns

import (
	"context"
	"crypto/rand"
	"hash/maphash"
	"io"
	mrand "math/rand"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	xctx "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/net/dns/dnsmessage"
)

const (
	initPollDelay       = 500 * time.Millisecond
	maxPollDelay        = 10 * time.Second
	pollDelayMultiplier = 2.0
	pollLimit           = 16
)

var pool4K = sync.Pool{
	New: func() any {
		return make([]byte, 4096)
	},
}

// Keep the packet and fragment pools at 4 KiB. Only a negotiated large
// DNS response needs the larger buffer (Elarni).
var largeAnswers = sync.Pool{New: func() any { return make([]byte, MaxEDNS0) }}

func answerPool(size int) *sync.Pool {
	if size > 4096 {
		return &largeAnswers
	}
	return &pool4K
}

type packet struct {
	p    []byte
	addr net.Addr
}

type xdnsClient struct {
	clientID  ClientID
	fragID    atomic.Uint32
	domains   []*Domain
	extraPoll int32

	resolvers     []Resolver
	resolverSends []atomic.Uint32
	resolverIndex atomic.Uint32
	// pending has, for each resolver, the questions it is still to answer; an answer to anything else is
	// dropped (Elarni)
	pending []pendingTable
	seed    maphash.Seed
	now     func() time.Time
	// acct gives every question its turn. endpoints has, for each resolver, the name it has there (Elarni)
	acct      *account
	budget    *queryBudget
	endpoints []string
	// queue has, from qhead, the questions that wait for the pacer, in the order they were admitted, under
	// mu. wake tells the pacer that there are new ones (Elarni)
	queue []question
	qhead int
	wake  chan struct{}
	// counts are those of the owner of the client (Elarni)
	counts *counts

	deadline readDeadline

	readCh  chan packet
	poolCh  chan struct{}
	closeCh chan struct{}
	// done is closed when the receive and poll loops, the pacer and the expiry loop have ended (Elarni)
	done chan struct{}
	// unowned forgets the outbound, whose end closes the client (Elarni)
	unowned   context.CancelFunc
	closeOnce sync.Once
	wg        sync.WaitGroup
	mu        sync.Mutex
}

// question is a DNS question that is admitted and waits to leave: data[:n] is what its name encodes.
type question struct {
	ticket
	domain *Domain
	qtype  uint16
	n      uint8
	data   [255]byte
}

func NewClient(ctx context.Context, c *Config, dialer *internet.MaskDialer) (net.PacketConn, error) {
	m := c.newMask()
	return newClientOn(ctx, process, m, dialer, m.counts)
}

// newClientOn makes a client of the account a that adds to counts. It takes the place of a client there before
// it opens a socket; a client that fails to start returns it, as Close does (Elarni).
func newClientOn(ctx context.Context, a *account, mask *Mask, dialer *internet.MaskDialer, counts *counts) (net.PacketConn, error) {
	c := mask.Config
	if c.QueriesPerSecond < 0 || c.QueriesPerSecond > MaxQueriesPerSecond {
		return nil, errors.New("xdns: invalid queriesPerSecond")
	}
	if len(c.Domains) == 0 {
		return nil, errors.New("empty domains")
	}
	if len(c.Resolvers) == 0 {
		return nil, errors.New("empty resolvers")
	}
	if c.ExtraPoll < 0 || c.ExtraPoll > 3 {
		return nil, errors.New("c.ExtraPoll < 0 || c.ExtraPoll > 3")
	}
	domains := make([]*Domain, 0, len(c.Domains))
	for i := range c.Domains {
		if c.Domains[i].Edns0 < 0 || c.Domains[i].Edns0 > MaxEDNS0 {
			return nil, errors.New("xdns: invalid edns0")
		}
		types := make([]uint16, 0, len(c.Domains[i].Types))
		for j := range c.Domains[i].Types {
			types = append(types, uint16(c.Domains[i].Types[j]))
		}
		if len(types) == 0 {
			types = []uint16{16}
		}
		domain, err := NewDomain(c.Domains[i].Name, int(c.Domains[i].LenLimit), int(c.Domains[i].LabelLimit), types, uint16(c.Domains[i].Edns0), c.Domains[i].Alphabet)
		if err != nil {
			return nil, err
		}
		domains = append(domains, domain)
	}
	if !a.admit() {
		counts.clientsRefused.Add(1)
		return nil, errTooManyClients
	}
	resolvers := make([]Resolver, 0, len(c.Resolvers))
	endpoints := make([]string, 0, len(c.Resolvers))
	for i := range c.Resolvers {
		resolver, err := NewResolver(ctx, c.Resolvers[i], dialer)
		if err != nil {
			for _, resolver := range resolvers {
				resolver.Close()
			}
			a.dismiss()
			return nil, err
		}
		resolvers = append(resolvers, resolver)
		// clients of the same resolver share its rate and its cap
		endpoints = append(endpoints, c.Resolvers[i].Type+":"+c.Resolvers[i].Addr)
	}
	client := newClient(a, domains, resolvers, endpoints, c.ExtraPoll, mask.queryPace(a), counts)
	// the client ends with its outbound, as its resolvers do: its reader learns of it and its place returns
	owned, cancel := xctx.ContextWithParents(context.Background(), dialer.Owner())
	client.unowned = cancel
	context.AfterFunc(owned, func() { _ = client.Close() })
	return client, nil
}

// newClient starts a client that has a place in the account a, and returns the place when it is closed. It
// adds to counts while it is open.
func newClient(a *account, domains []*Domain, resolvers []Resolver, endpoints []string, extraPoll int32, budget *queryBudget, counts *counts) *xdnsClient {
	client := &xdnsClient{
		clientID:  NewClientID(),
		domains:   domains,
		extraPoll: extraPoll,

		resolvers:     resolvers,
		resolverSends: make([]atomic.Uint32, len(resolvers)),
		pending:       make([]pendingTable, len(resolvers)),
		seed:          maphash.MakeSeed(),
		now:           a.now,
		acct:          a,
		budget:        budget,
		endpoints:     endpoints,
		wake:          make(chan struct{}, 1),
		counts:        counts,

		readCh:  make(chan packet),
		poolCh:  make(chan struct{}, pollLimit),
		closeCh: make(chan struct{}),
		done:    make(chan struct{}),
	}
	for i := range client.pending {
		client.pending[i].expired = &counts.expired
	}
	counts.clients.Add(1)
	go client.run()
	return client
}

func (c *xdnsClient) closed() bool {
	select {
	case <-c.closeCh:
		return true
	default:
		return false
	}
}

const (
	singleHeader   = 12
	fragmentHeader = 15
)

// MaxKCPPacketSize keeps a full segment admissible on an idle resolver.
// The first question leaves immediately. Every later one has to fit in
// the data window, whichever domain enqueue picks (Elarni).
func (c *xdnsClient) MaxKCPPacketSize() int {
	c.acct.mu.Lock()
	defer c.acct.mu.Unlock()
	lim := c.acct.ceiling
	interval, _ := spacing(lim.EndpointRate, 1)
	if c.budget != nil {
		interval = max(interval, c.budget.interval)
	}
	questions := min(lim.EndpointInFlight, 1+int(min(254, lim.dataWait()/interval)))
	capacity := c.domains[0].cap
	for _, d := range c.domains[1:] {
		capacity = min(capacity, d.cap)
	}
	return max(capacity-singleHeader, questions*(capacity-fragmentHeader))
}

// enqueue has the account admit the questions of one packet, or of one poll when p is empty, and queues them
// for the pacer. It waits for nothing: without credit for all of them it queues none and returns
// internet.ErrBackpressure (Elarni).
func (c *xdnsClient) enqueue(p []byte, cl class) error {
	domain := c.domains[mrand.Intn(len(c.domains))]
	qtype := domain.types[mrand.Intn(len(domain.types))]
	single, frag := domain.cap-singleHeader, domain.cap-fragmentHeader
	n := 1
	if len(p) > single {
		if len(p) > 255*frag {
			errors.LogError(context.Background(), "err size ", len(p))
			return nil
		}
		n = (len(p) + frag - 1) / frag
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed() {
		return io.ErrClosedPipe
	}
	tickets, ok := c.acct.reserve(c, n, cl)
	if !ok {
		c.counts.refused.Add(uint64(n))
		return internet.ErrBackpressure
	}
	if c.qhead > 0 && len(c.queue)+n > cap(c.queue) {
		c.queue = c.queue[:copy(c.queue, c.queue[c.qhead:])]
		c.qhead = 0
	}
	q := question{ticket: tickets[0], domain: domain, qtype: qtype}
	copy(q.data[:], c.clientID[:])
	q.data[0] |= TypeMap[qtype]
	switch {
	case len(p) == 0:
		q.data[8] = 8
		common.Must2(rand.Read(q.data[9:17]))
		q.n = 17
		c.queue = append(c.queue, q)
	case n == 1:
		q.data[8] = 3
		common.Must2(rand.Read(q.data[9:12]))
		q.n = uint8(12 + copy(q.data[12:], p))
		c.queue = append(c.queue, q)
	default:
		q.data[8] = 3 | 0xC0
		common.Must2(rand.Read(q.data[9:12]))
		q.data[12] = byte(c.fragID.Add(1))
		q.data[14] = byte(n)
		for i := range n {
			q.ticket = tickets[i]
			q.data[13] = byte(i)
			size := copy(q.data[15:15+frag], p)
			q.n = uint8(15 + size)
			c.queue = append(c.queue, q)
			p = p[size:]
		}
	}
	select {
	case c.wake <- struct{}{}:
	default:
	}
	return nil
}

// next takes the question at the head of the queue, if there is one.
func (c *xdnsClient) next(q *question) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.qhead == len(c.queue) {
		return false
	}
	*q = c.queue[c.qhead]
	if c.qhead++; c.qhead == len(c.queue) {
		c.queue, c.qhead = c.queue[:0], 0
	}
	return true
}

// pace sends the queued questions in their order, each when the account lets it leave (Elarni).
func (c *xdnsClient) pace() {
	defer c.wg.Done()
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	var q question
	for !c.closed() {
		if c.next(&q) {
			c.dispatch(&q, timer)
			continue
		}
		select {
		case <-c.closeCh:
		case <-c.wake:
		}
	}
}

// expire returns the credits of the questions that got no answer within pendingTTL, and of the queued ones
// that were admitted that long ago. It calls no resolver, so a resolver that holds the pacer up does not hold
// it (Elarni).
func (c *xdnsClient) expire() {
	defer c.wg.Done()
	ticker := time.NewTicker(c.acct.sweepEvery)
	defer ticker.Stop()
	for {
		select {
		case <-c.closeCh:
			return
		case <-ticker.C:
		}
		now := c.now()
		for i := range c.pending {
			c.acct.release(c.endpoints[i], c.pending[i].sweep(now))
		}
		c.mu.Lock()
		live := c.queue[:c.qhead]
		for _, q := range c.queue[c.qhead:] {
			if now.Before(q.admitted.Add(pendingTTL)) {
				live = append(live, q)
				continue
			}
			c.acct.unqueue(c.endpoints[q.resolver], 1, c.budget)
			c.acct.release(c.endpoints[q.resolver], 1)
			c.counts.unsent.Add(1)
		}
		c.queue = live
		c.mu.Unlock()
	}
}

// dispatch sends a question to its resolver, unless it was admitted pendingTTL ago: such a question is never
// sent. The resolver has the question take its turn to leave right before it sends it, and its write is under
// way until Send returns. The credit of the question is with the table of the resolver from here on, until its
// answer, its expiry or Close, or until the resolver tells that it did not send it.
func (c *xdnsClient) dispatch(q *question, timer *time.Timer) {
	table, endpoint, deadline := &c.pending[q.resolver], c.endpoints[q.resolver], q.admitted.Add(pendingTTL)
	if !c.now().Before(deadline) {
		c.acct.unqueue(endpoint, 1, c.budget)
		c.acct.release(endpoint, 1)
		c.counts.unsent.Add(1)
		return
	}
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{
			RecursionDesired: true,
		},
		Questions: []dnsmessage.Question{
			{
				Name:  q.domain.Encode(q.data[:q.n]),
				Type:  dnsmessage.Type(q.qtype),
				Class: dnsmessage.ClassINET,
			},
		},
	}
	if q.domain.edns0 > 0 {
		msg.Additionals = []dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{
					Name:  dnsmessage.MustNewName("."),
					Type:  dnsmessage.TypeOPT,
					Class: dnsmessage.Class(q.domain.edns0),
					TTL:   0,
				},
				Body: &dnsmessage.OPTResource{},
			},
		}
	}
	// the question waits in the table of the resolver that gets it before it is sent, under an ID that
	// no other question waiting there has (Elarni)
	key := questionKey(c.seed, &msg.Questions[0])
	id, dropped := table.add(key, c.now())
	msg.Header.ID = id
	c.acct.release(endpoint, dropped)
	// depart waits, under no lock, for the turn of the question to leave, for its deadline or for Close. The
	// resolver may call it on a goroutine of its own, before Send returns
	departed, waited := false, false
	depart := func() error {
		for {
			now := c.now()
			if !now.Before(deadline) {
				return errSendDeadline
			}
			wait := c.acct.depart(endpoint, c.budget)
			if wait == 0 {
				departed = true
				return nil
			}
			if !waited {
				waited = true
				c.counts.delayed.Add(1)
			}
			timer.Reset(min(wait, deadline.Sub(now)))
			select {
			case <-c.closeCh:
				return io.ErrClosedPipe
			case <-c.wake:
			case <-timer.C:
			}
		}
	}
	var buf [512]byte
	err := c.resolvers[q.resolver].Send(common.Must2(msg.AppendPack(buf[:0])), deadline, depart)
	// the write of a question that took its turn has ended: the next turns are counted from now, and a turn is
	// used up whether the question left or not
	if departed {
		c.acct.wrote(endpoint, c.budget)
	} else {
		c.acct.unqueue(endpoint, 1, c.budget)
	}
	// a question that left can expire from here on; one that did not leave gets no answer: its credit goes back
	// now, unless it has expired meanwhile. A UDP resolver has written the question when Send returns nil, a
	// TCP or HTTPS one has handed it to a worker, which may still drop it: such a question does not expire
	// (Elarni)
	_, udp := c.resolvers[q.resolver].(*UDPResolver)
	if err == nil {
		table.left(id, key, udp)
	} else if table.remove(id, key) {
		c.acct.release(endpoint, 1)
	}
	switch {
	case err == nil && udp:
		c.counts.sent.Add(1)
	case err == nil:
		c.counts.handedOver.Add(1)
	case departed:
		c.counts.sendFailed.Add(1)
	default:
		c.counts.unsent.Add(1)
	}
}

// read takes what resolver i received. Only the answer to a question that was sent to this resolver and
// still waits delivers anything or reports true; such an answer uses the question up, whatever it carries,
// and any other leaves the questions as they are (Elarni). Only a valid one counts as answered.
func (c *xdnsClient) read(buf []byte, i int) bool {
	valid := false
	defer func() {
		if valid {
			c.counts.answered.Add(1)
		} else {
			c.counts.rejected.Add(1)
		}
	}()
	var parser dnsmessage.Parser
	header, err := parser.Start(buf)
	if err != nil || !header.Response {
		return false
	}
	questions, err := parser.AllQuestions()
	if err != nil || len(questions) != 1 || questions[0].Class != dnsmessage.ClassINET {
		return false
	}
	ok, gone := c.pending[i].take(header.ID, questionKey(c.seed, &questions[0]), c.now())
	if gone {
		c.acct.release(c.endpoints[i], 1)
	}
	if !ok {
		return false
	}
	if header.Truncated || header.RCode != dnsmessage.RCodeSuccess {
		return false
	}
	msg := dnsmessage.Message{}
	if err := msg.Unpack(buf); err != nil {
		return false
	}
	addr := c.resolvers[i].Addr()

	var domain *Domain
	for j := range c.domains {
		if c.domains[j].IsDomain(msg.Questions[0].Name) {
			domain = c.domains[j]
			break
		}
	}
	if domain == nil || !domain.HasType(uint16(msg.Questions[0].Type)) {
		return false
	}

	// Elarni: no debug line of each answer, which named its resolver
	resp := NewResp(msg, domain, 0)

	limit := max(4096, int(domain.edns0))
	if len(buf) > limit {
		return false
	}
	pool := answerPool(limit)
	p := pool.Get().([]byte)
	n, ok := resp.Decode(p[:limit:limit])
	p = p[:n]

	b := p
	var bs [][]byte
	for len(b) > 1 {
		last := b[0]&0xC0 == 0xC0
		length := int(b[0]&0x3F)<<8 | int(b[1])
		b = b[2:]
		if length > len(b) {
			bs = nil
			break
		}
		packet := make([]byte, length)
		copy(packet, b)
		bs = append(bs, packet)
		if last {
			break
		}
		b = b[length:]
		if len(b) < 2 {
			bs = nil
		}
	}
	pool.Put(p[:cap(p)])
	// Elarni: an EDNS OPT record carries the upper bits of a 12-bit RCODE (e.g. BADVERS with base RCODE 0);
	// check it for accounting without changing delivery
	ednsOK := true
	for j := range msg.Additionals {
		if msg.Additionals[j].Header.Type == dnsmessage.TypeOPT && msg.Additionals[j].Header.TTL>>24 != 0 {
			ednsOK = false
			break
		}
	}
	// Elarni: a valid answer is as the server writes it, carries no EDNS error, and its frames end with the
	// last one, unless it carries none
	valid = ednsOK && ok && (n == 0 || len(bs) > 0)

	for j := range bs {
		select {
		case <-c.closeCh:
			return true
		case c.readCh <- packet{p: bs[j], addr: addr}:
		}
	}
	return len(bs) > 0
}

func (c *xdnsClient) run() {
	for i := range len(c.resolvers) {
		c.wg.Add(1)
		go c.recv(i)
	}

	c.wg.Add(3)
	go c.poll()
	go c.pace()
	go c.expire()

	c.wg.Wait()
	// nothing reserves, sends or receives now: the credits of the questions never sent and of those without
	// an answer go back, and the place of the client (Elarni)
	c.mu.Lock()
	for _, q := range c.queue[c.qhead:] {
		c.acct.unqueue(c.endpoints[q.resolver], 1, c.budget)
		c.acct.release(c.endpoints[q.resolver], 1)
		c.counts.unsent.Add(1)
	}
	c.queue, c.qhead = nil, 0
	c.mu.Unlock()
	now := c.now()
	for i := range c.pending {
		c.acct.release(c.endpoints[i], c.pending[i].drain(now))
	}
	c.acct.dismiss()
	c.counts.clients.Add(-1)
	close(c.readCh)
	close(c.poolCh)
	close(c.done)
}

func (c *xdnsClient) recv(i int) {
	defer c.wg.Done()

	size := 4096
	for _, d := range c.domains {
		size = max(size, int(d.edns0))
	}
	buf := make([]byte, size)
	for {
		n, err := c.resolvers[i].Read(buf[:])
		if err != nil {
			if c.closed() {
				return
			}
			// Elarni: without the error, which may name the resolver
			errors.LogError(context.Background(), "xdns: resolver ", i, " stopped receiving")
			return
		}
		if c.read(buf[:n], i) {
			c.resolverSends[i].Store(0)
			select {
			case c.poolCh <- struct{}{}:
			default:
			}
		}
	}
}

func (c *xdnsClient) poll() {
	defer c.wg.Done()

	select {
	case <-c.closeCh:
	case <-c.poolCh:
	}
	delay := initPollDelay
	ticker := time.NewTicker(delay)
	defer ticker.Stop()
	for {
		select {
		case <-c.closeCh:
			return
		case <-c.poolCh:
			delay = initPollDelay
		case <-ticker.C:
			delay *= pollDelayMultiplier
			if delay > maxPollDelay {
				delay = maxPollDelay
			}
		}
		if c.closed() {
			return
		}
		ticker.Reset(delay)
		// a poll without credit is left out; the next tick asks again (Elarni)
		for range 1 + c.extraPoll {
			_ = c.enqueue(nil, poll)
		}
	}
}

func (c *xdnsClient) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	// Elarni: without closeCh. readCh closes once every credit is back, so a reader that Close ended knows
	// that the place of the client is free
	pkt, err := c.deadline.read(c.readCh, nil)
	if err != nil {
		return 0, nil, err
	}
	return copy(p, pkt.p), pkt.addr, nil
}

// WriteTo queues the questions of a packet for the pacer and returns: it waits neither for credit nor for a
// resolver. Without credit it returns internet.ErrBackpressure and nothing of the packet is sent (Elarni).
func (c *xdnsClient) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	if c.closed() {
		return 0, io.ErrClosedPipe
	}
	if len(p) == 0 || len(p) > 4096 {
		errors.LogError(context.Background(), "err size ", len(p))
		return 0, errors.New("err size")
	}
	// the third byte of an mKCP segment is its command, and 1 is data
	cl := control
	if len(p) >= 3 && p[2] == 1 {
		cl = data
	}
	if err := c.enqueue(p, cl); err != nil {
		return 0, err
	}
	// an extra poll without credit is left out
	for range c.extraPoll {
		_ = c.enqueue(nil, poll)
	}
	return len(p), nil
}

// Close ends the resolvers and returns when the receive and poll loops and the pacer have ended and every
// credit of the client is back in its account. It does not take mu; a send that a busy resolver blocks
// ends with the resolver (Elarni).
func (c *xdnsClient) Close() error {
	c.closeOnce.Do(func() {
		close(c.closeCh)
		if c.unowned != nil {
			c.unowned()
		}
		for _, resolver := range c.resolvers {
			resolver.Close()
		}
	})
	<-c.done
	c.deadline.stop()
	return nil
}

func (c *xdnsClient) LocalAddr() net.Addr { return &net.UDPAddr{IP: []byte{0, 0, 0, 0}} }

func (c *xdnsClient) SetDeadline(t time.Time) error { return errors.New("not support") }

func (c *xdnsClient) SetReadDeadline(t time.Time) error {
	return c.deadline.set(t)
}

func (c *xdnsClient) SetWriteDeadline(t time.Time) error { return errors.New("not support") }

type ClientID [8]byte

func NewClientID() ClientID {
	var id ClientID
	common.Must2(rand.Read(id[:]))
	id[0] &= 0xFC
	return id
}

func ClientIDFromRaw(id [8]byte) ClientID {
	id[0] &= 0xFC
	return id
}

func ClientIDFromAddr(addr *net.UDPAddr) ClientID {
	return ClientID(addr.IP[8:])
}

func (id ClientID) Addr() *net.UDPAddr {
	var ip [16]byte
	ip[0] = 0xFD
	copy(ip[8:], id[:])
	return &net.UDPAddr{IP: ip[:]}
}
