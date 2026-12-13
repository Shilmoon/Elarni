package dns

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	features_dns "github.com/xtls/xray-core/features/dns"
	"golang.org/x/net/dns/dnsmessage"
)

// Elarni: System DNS through a platform resolver that answers asynchronously (Android's
// DnsResolver.rawQuery on the physical Network). The fake network notes what it was asked and
// cancelled; the test answers through SystemDNSAnswer and SystemDNSFailed as the app does.

type fakeNetwork struct {
	mu        sync.Mutex
	asked     map[int64][]byte
	order     []int64
	cancelled []int64
	notify    chan int64
	onAsk     func(id int64, query []byte) // in Ask, as a platform that answers at once
}

func newFakeNetwork() *fakeNetwork {
	return &fakeNetwork{asked: map[int64][]byte{}, notify: make(chan int64, 16)}
}

func (n *fakeNetwork) Ask(id int64, query []byte) {
	n.mu.Lock()
	n.asked[id] = query
	n.order = append(n.order, id)
	onAsk := n.onAsk
	n.mu.Unlock()
	if onAsk != nil {
		onAsk(id, query)
	}
	n.notify <- id
}

func (n *fakeNetwork) Cancel(id int64) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.cancelled = append(n.cancelled, id)
}

func (n *fakeNetwork) next(t *testing.T) (int64, []byte) {
	t.Helper()
	select {
	case id := <-n.notify:
		n.mu.Lock()
		defer n.mu.Unlock()
		return id, n.asked[id]
	case <-time.After(3 * time.Second):
		t.Fatal("the network was asked nothing")
		return 0, nil
	}
}

func (n *fakeNetwork) cancels() []int64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.cancelled)
}

func (n *fakeNetwork) count() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.order)
}

// aReply answers query with the A records of addresses.
func aReply(t *testing.T, query []byte, addresses ...[4]byte) []byte {
	t.Helper()
	var msg dnsmessage.Message
	if err := msg.Unpack(query); err != nil {
		t.Fatal(err)
	}
	msg.Response = true
	for _, a := range addresses {
		msg.Answers = append(msg.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: msg.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.AResource{A: a},
		})
	}
	reply, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return reply
}

type exchanged struct {
	reply []byte
	err   error
}

func exchangeAsync(resolver features_dns.SystemResolver, ctx context.Context, query []byte) chan exchanged {
	done := make(chan exchanged, 1)
	go func() {
		reply, err := resolver.Exchange(ctx, query)
		done <- exchanged{reply, err}
	}()
	return done
}

func waitExchanged(t *testing.T, done chan exchanged) exchanged {
	t.Helper()
	select {
	case r := <-done:
		return r
	case <-time.After(3 * time.Second):
		t.Fatal("the exchange did not end")
		return exchanged{}
	}
}

// Rows 1 and 7: the whole query reaches the network as it came, and its reply, every address of
// it, is the exchange's answer.
func TestTheNetworksResolverAnswersAWholeQuery(t *testing.T) {
	network := newFakeNetwork()
	t.Cleanup(SetSystemDNSNetwork(network))
	resolver := systemResolver(t)
	query := aQuery("nas.home.arpa.", 0x4242)
	done := exchangeAsync(resolver, context.Background(), query)
	id, asked := network.next(t)
	if !slices.Equal(asked, query) {
		t.Fatalf("the network was asked % x, the query was % x", asked, query)
	}
	SystemDNSAnswer(id, aReply(t, asked, [4]byte{10, 1, 0, 1}, [4]byte{10, 1, 0, 2}, [4]byte{10, 1, 0, 3}))
	r := waitExchanged(t, done)
	if r.err != nil {
		t.Fatal(r.err)
	}
	var msg dnsmessage.Message
	if err := msg.Unpack(r.reply); err != nil || msg.ID != 0x4242 || len(msg.Answers) != 3 {
		t.Fatalf("got %d answers under ID %#x: %v", len(msg.Answers), msg.ID, err)
	}
	if got := network.cancels(); len(got) != 0 {
		t.Fatalf("an answered question was cancelled: %v", got)
	}
}

// The network keeps the query it was given: a buffer the caller reuses changes nothing it was asked.
func TestTheNetworkIsAskedACopy(t *testing.T) {
	network := newFakeNetwork()
	t.Cleanup(SetSystemDNSNetwork(network))
	query := aQuery("nas.home.arpa.", 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := exchangeAsync(systemResolver(t), ctx, query)
	_, asked := network.next(t)
	query[len(query)-5] ^= 0xff
	if slices.Equal(asked, query) {
		t.Fatal("the network was handed the caller's buffer")
	}
	cancel()
	waitExchanged(t, done)
}

// Row 4: a failure the network reports ends the exchange at once, as an error.
func TestAFailureOfTheNetworkEndsTheExchange(t *testing.T) {
	network := newFakeNetwork()
	t.Cleanup(SetSystemDNSNetwork(network))
	done := exchangeAsync(systemResolver(t), context.Background(), aQuery("nas.home.arpa.", 1))
	id, _ := network.next(t)
	SystemDNSFailed(id)
	if r := waitExchanged(t, done); r.err == nil {
		t.Fatal("a failed question was answered")
	}
}

// A platform that answers inside Ask (an error it knows at once) answers the question it was asked.
func TestAnAnswerGivenWhileAskingIsTaken(t *testing.T) {
	network := newFakeNetwork()
	network.onAsk = func(id int64, query []byte) { SystemDNSAnswer(id, aReply(t, query, [4]byte{10, 1, 0, 9})) }
	t.Cleanup(SetSystemDNSNetwork(network))
	r := waitExchanged(t, exchangeAsync(systemResolver(t), context.Background(), aQuery("nas.home.arpa.", 1)))
	if r.err != nil {
		t.Fatal(r.err)
	}
	if _, a := replyA(r.reply); a != [4]byte{10, 1, 0, 9} {
		t.Fatalf("got %v", a)
	}
}

// Row 11: the caller's time bounds a network that never answers; its question is cancelled, and an
// answer that comes after is dropped.
func TestTheCallersTimeEndsAQuestionTheNetworkNeverAnswers(t *testing.T) {
	network := newFakeNetwork()
	t.Cleanup(SetSystemDNSNetwork(network))
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	started := time.Now()
	done := exchangeAsync(systemResolver(t), ctx, aQuery("nas.home.arpa.", 1))
	id, asked := network.next(t)
	r := waitExchanged(t, done)
	if !errors.Is(r.err, context.DeadlineExceeded) {
		t.Fatalf("got %v, want the caller's deadline", r.err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("took %v with a 50 ms deadline", elapsed)
	}
	if got := network.cancels(); !slices.Equal(got, []int64{id}) {
		t.Fatalf("cancelled %v, want %d", got, id)
	}
	SystemDNSAnswer(id, aReply(t, asked, [4]byte{10, 1, 0, 1})) // late: dropped, no panic
	SystemDNSFailed(id)
	SystemDNSAnswer(id+1000, nil) // never asked
}

// Row 12: another network (or another DNS configuration of it) replaces the resolver: the
// generation moves, every question of the old one is cancelled and ends at once, and its late
// answers are dropped; nil leaves System DNS without a resolver.
func TestReplacingTheNetworkEndsItsQuestions(t *testing.T) {
	before := newFakeNetwork()
	t.Cleanup(SetSystemDNSNetwork(before))
	old := systemResolver(t)
	_, generation := features_dns.CurrentSystemResolver()
	done := exchangeAsync(old, context.Background(), aQuery("nas.home.arpa.", 1))
	id, asked := before.next(t)

	after := newFakeNetwork()
	SetSystemDNSNetwork(after)
	if _, now := features_dns.CurrentSystemResolver(); now == generation {
		t.Fatal("the generation stayed: answers of the network left would be taken")
	}
	if r := waitExchanged(t, done); r.err == nil {
		t.Fatal("a question of the network left was answered")
	}
	if got := before.cancels(); !slices.Equal(got, []int64{id}) {
		t.Fatalf("the network left had %v cancelled, want %d", got, id)
	}
	SystemDNSAnswer(id, aReply(t, asked, [4]byte{10, 9, 9, 9})) // late, dropped
	if r := waitExchanged(t, exchangeAsync(old, context.Background(), aQuery("nas.home.arpa.", 2))); r.err == nil {
		t.Fatal("the replaced resolver still answers")
	}
	if before.count() != 1 {
		t.Fatalf("the network left was asked %d times", before.count())
	}

	// The new network answers.
	done = exchangeAsync(systemResolver(t), context.Background(), aQuery("nas.home.arpa.", 3))
	id, asked = after.next(t)
	SystemDNSAnswer(id, aReply(t, asked, [4]byte{10, 2, 0, 1}))
	if r := waitExchanged(t, done); r.err != nil {
		t.Fatal(r.err)
	} else if _, a := replyA(r.reply); a != [4]byte{10, 2, 0, 1} {
		t.Fatalf("got %v", a)
	}

	// None: no resolver, and the last one's questions end.
	done = exchangeAsync(systemResolver(t), context.Background(), aQuery("nas.home.arpa.", 4))
	id, _ = after.next(t)
	SetSystemDNSNetwork(nil)
	if resolver, _ := features_dns.CurrentSystemResolver(); resolver != nil {
		t.Fatal("System DNS kept a resolver without a network")
	}
	if r := waitExchanged(t, done); r.err == nil {
		t.Fatal("answered after the network was removed")
	}
	if got := after.cancels(); !slices.Equal(got, []int64{id}) {
		t.Fatalf("cancelled %v, want %d", got, id)
	}
}

// The remove function of a network that was replaced leaves the newer one in place.
func TestRemovingAReplacedNetworkKeepsTheNewOne(t *testing.T) {
	remove := SetSystemDNSNetwork(newFakeNetwork())
	t.Cleanup(SetSystemDNSNetwork(newFakeNetwork()))
	remove()
	if resolver, _ := features_dns.CurrentSystemResolver(); resolver == nil {
		t.Fatal("removing the replaced network removed the new one")
	}
}

// What is not one DNS question never reaches the network.
func TestAQueryThatIsNoQuestionIsNotAsked(t *testing.T) {
	network := newFakeNetwork()
	t.Cleanup(SetSystemDNSNetwork(network))
	if _, err := systemResolver(t).Exchange(context.Background(), []byte{1, 2, 3}); err == nil {
		t.Fatal("answered a query that is no DNS message")
	}
	if network.count() != 0 {
		t.Fatal("the network was asked")
	}
}

// ResetDNS, as when the core stops, leaves System DNS without its network too.
func TestResetDNSRemovesTheNetwork(t *testing.T) {
	SetSystemDNSNetwork(newFakeNetwork())
	resetSystemDNSNetwork()
	if resolver, _ := features_dns.CurrentSystemResolver(); resolver != nil {
		t.Fatal("the network stayed after the reset")
	}
}

// lockingNetwork answers like Android's DnsResolver: under a lock of the question, which its
// cancel takes as well.
type lockingNetwork struct {
	fakeNetwork
	question sync.Mutex
}

func (n *lockingNetwork) Cancel(id int64) {
	n.question.Lock()
	defer n.question.Unlock()
	n.fakeNetwork.Cancel(id)
}

// Replacing the network while it answers a question ends both: its cancel never waits for an
// answer that waits for the replacement.
func TestReplacingTheNetworkWhileItAnswersEnds(t *testing.T) {
	for range 50 {
		network := &lockingNetwork{fakeNetwork: *newFakeNetwork()}
		remove := SetSystemDNSNetwork(network)
		done := exchangeAsync(systemResolver(t), context.Background(), aQuery("nas.home.arpa.", 1))
		id, asked := network.next(t)
		answered := make(chan struct{})
		go func() {
			network.question.Lock() // the platform's lock, held while it answers
			SystemDNSAnswer(id, aReply(t, asked, [4]byte{10, 1, 0, 1}))
			network.question.Unlock()
			close(answered)
		}()
		replaced := make(chan struct{})
		go func() {
			SetSystemDNSNetwork(newFakeNetwork())
			close(replaced)
		}()
		for _, ch := range []chan struct{}{answered, replaced} {
			select {
			case <-ch:
			case <-time.After(3 * time.Second):
				t.Fatal("the answer and the replacement wait for each other")
			}
		}
		waitExchanged(t, done)
		remove()
		SetSystemDNSNetwork(nil)
	}
}
