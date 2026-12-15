package xdns

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport/internet/finalmask"
	"golang.org/x/net/dns/dnsmessage"
)

// queued has the slots of the questions that wait for the pacer, in their order.
func (h *clientHarness) queued() []time.Time {
	h.c.mu.Lock()
	defer h.c.mu.Unlock()
	var slots []time.Time
	for _, q := range h.c.queue[h.c.qhead:] {
		slots = append(slots, q.slot)
	}
	return slots
}

// sentTo tells what resolver i was sent, in order: "poll", the place of a fragment, or the payload of a packet.
func (h *clientHarness) sentTo(i int) []string {
	f := h.resolvers[i]
	f.mu.Lock()
	defer f.mu.Unlock()
	var kinds []string
	for _, b := range f.sent {
		var msg dnsmessage.Message
		if err := msg.Unpack(b); err != nil {
			h.t.Fatal(err)
		}
		var data [255]byte
		switch n := h.domain.Decode(&data, msg.Questions[0].Name); data[8] {
		case 8:
			kinds = append(kinds, "poll")
		case 3 | 0xC0:
			kinds = append(kinds, fmt.Sprintf("fragment %d of %d", data[13], data[14]))
		default:
			kinds = append(kinds, string(data[12:n]))
		}
	}
	return kinds
}

// The questions leave in the order they were written, none before its slot.
func TestPacerSendsInOrderNoEarlierThanTheSlots(t *testing.T) {
	h := newHarnessOn(t, newAccount(paced(1000, 1), time.Now), nil, 0, 1, TypeTXT)
	f := h.resolvers[0]
	f.gate = make(chan struct{})
	start := time.Now()
	var want []string
	for k := range 20 {
		want = append(want, fmt.Sprintf("p%02d", k))
		if _, err := h.c.WriteTo([]byte(want[k]), nil); err != nil {
			t.Fatal(err)
		}
	}
	// the pacer holds the first question at the gate; the others wait in the queue with their slots
	eventually(t, "the pacer did not take the first question", func() bool { return len(h.queued()) == 19 })
	slots := append([]time.Time{start}, h.queued()...)
	close(f.gate)
	eventually(t, "the 20 questions were not sent", func() bool { return f.sends() == 20 })
	if got := h.sentTo(0); !slices.Equal(got, want) {
		t.Fatalf("sent %v, want %v", got, want)
	}
	for k := range 20 {
		if f.at[k].Before(slots[k]) {
			t.Errorf("question %d left %v before its slot", k, slots[k].Sub(f.at[k]))
		}
		if k > 1 && slots[k].Sub(slots[k-1]) < time.Millisecond {
			t.Errorf("the slots of questions %d and %d are %v apart, want 1ms or more", k-1, k, slots[k].Sub(slots[k-1]))
		}
	}
}

// A write without credit is refused at once and sends nothing. The queue holds what the account admitted, no
// more, and Close returns the credits of the questions still in it.
func TestRefusedWriteSendsNothingAndCloseReturnsEveryCredit(t *testing.T) {
	a, clock := testAccount(paced(100, 1))
	h := newHarnessOn(t, a, clock, 0, 1, TypeTXT)
	admitted := 0
	for ; admitted <= 1000; admitted++ {
		n, err := h.c.WriteTo([]byte("ping"), nil)
		if err == nil {
			continue
		}
		if n != 0 || !errors.Is(err, finalmask.ErrBackpressure) {
			t.Fatalf("the write without credit returned %d, %v", n, err)
		}
		break
	}
	if admitted != 101 { // slots 0, 10, ... 1000 ms
		t.Fatalf("%d writes admitted, want 101", admitted)
	}
	// the clock stands still: the pacer sends the question whose slot is now and keeps the others
	eventually(t, "the first question was not sent", func() bool { return h.resolvers[0].sends() == 1 })
	queued := h.queued()
	if len(queued) != 100 || queued[99].After(clock.now().Add(a.lim.MaxWait)) {
		t.Fatalf("%d questions queued, the last for %v ahead, want 100 within 1s", len(queued), queued[len(queued)-1].Sub(clock.now()))
	}
	start := time.Now()
	h.c.Close()
	h.c.Close()
	if took := time.Since(start); took > time.Second {
		t.Errorf("Close with queued questions took %v", took)
	}
	want := accountStats{reserved: 101, refused: 1, dispatched: 1, released: 101}
	if s := a.stats(); s != want || h.resolvers[0].sends() != 1 {
		t.Fatalf("after Close: %+v and %d questions sent, want %+v and 1", s, h.resolvers[0].sends(), want)
	}
}

// A packet takes the credit of all its fragments or none; an extra poll without credit is left out.
func TestWriteReservesAllItsQuestionsOrNone(t *testing.T) {
	l := paced(100, 1)
	l.InFlight, l.EndpointInFlight = 5, 5
	a, clock := testAccount(l)
	h := newHarnessOn(t, a, clock, 2, 1, TypeTXT)
	six := bytes.Repeat([]byte{'x'}, 6*(h.domain.cap-15))
	if n, err := h.c.WriteTo(six, nil); n != 0 || !errors.Is(err, finalmask.ErrBackpressure) {
		t.Fatalf("a packet of six fragments with credit for five returned %d, %v", n, err)
	}
	if s := a.stats(); s.inFlight != 0 || s.refused != 6 || len(h.queued()) != 0 {
		t.Fatalf("after the refused packet: %+v, %d questions queued", s, len(h.queued()))
	}
	four := six[:4*(h.domain.cap-15)]
	if n, err := h.c.WriteTo(four, nil); n != len(four) || err != nil {
		t.Fatalf("a packet of four fragments returned %d, %v", n, err)
	}
	if s := a.stats(); s.inFlight != 5 || s.reserved != 5 || s.refused != 7 {
		t.Fatalf("after the packet and its two extra polls: %+v, want 5 reserved and one poll refused", s)
	}
	clock.advance(time.Second)
	eventually(t, "the five questions were not sent", func() bool { return h.resolvers[0].sends() == 5 })
	want := []string{"fragment 0 of 4", "fragment 1 of 4", "fragment 2 of 4", "fragment 3 of 4", "poll"}
	if got := h.sentTo(0); !slices.Equal(got, want) {
		t.Fatalf("sent %v, want %v", got, want)
	}
}

// An mKCP data segment, whose third byte is 1, may wait three quarters of MaxWait; an ACK or a ping goes after.
func TestDataWriteIsRefusedWhileControlStillGoes(t *testing.T) {
	a, clock := testAccount(paced(100, 1))
	h := newHarnessOn(t, a, clock, 0, 1, TypeTXT)
	segments := 0
	for ; segments <= 1000; segments++ {
		if _, err := h.c.WriteTo([]byte{0, 7, 1, 0, byte(segments)}, nil); err != nil {
			break
		}
	}
	if segments != 76 {
		t.Fatalf("%d data segments admitted, want 76", segments)
	}
	for _, command := range []byte{0, 2, 3} {
		if _, err := h.c.WriteTo([]byte{0, 7, command, 0}, nil); err != nil {
			t.Fatalf("a segment with command %d after the data: %v", command, err)
		}
	}
}

// The credit of a question returns once: when it expires, when a full table drops it, or with its answer.
func TestClientReturnsEachCreditOnce(t *testing.T) {
	h := newClientHarness(t, 1, TypeTXT)
	unanswered := func() int { return h.acct.stats().inFlight }
	i, query := h.write("late")
	if unanswered() != 1 {
		t.Fatalf("%d questions unanswered after one query", unanswered())
	}
	h.clock.advance(pendingTTL)
	h.resolvers[i].answer(t, h.answer(query, "too late", nil))
	if unanswered() != 0 {
		t.Fatalf("%d questions unanswered after a late answer", unanswered())
	}
	for n := range maxPending + 3 {
		i, query = h.write(fmt.Sprint("packet ", n))
	}
	if unanswered() != maxPending {
		t.Fatalf("%d questions unanswered with a full table, want %d", unanswered(), maxPending)
	}
	answer := h.answer(query, "pong", nil)
	h.resolvers[i].answer(t, answer)
	h.expect("pong")
	h.resolvers[i].answer(t, answer)
	if unanswered() != maxPending-1 {
		t.Fatalf("%d questions unanswered after an answer and its copy, want %d", unanswered(), maxPending-1)
	}
	h.c.Close()
	// the poll loop, which the answer started, may have asked a question of its own
	if s := h.acct.stats(); s.inFlight != 0 || s.clients != 0 || s.reserved < maxPending+4 || s.released != s.reserved || s.dispatched != s.reserved {
		t.Fatalf("after Close: %+v, want %d questions or more, each sent and its credit returned", s, maxPending+4)
	}
}

// A client that sends nothing still returns the credits of the questions that expire.
func TestIdleClientReturnsTheCreditsOfExpiredQuestions(t *testing.T) {
	clock := &testClock{t: accountStart}
	a := newAccount(roomy(), clock.now)
	a.sweepEvery = time.Millisecond
	h := newHarnessOn(t, a, clock, 0, 2, TypeTXT)
	h.write("one")
	h.write("two")
	clock.advance(pendingTTL - time.Nanosecond)
	time.Sleep(5 * time.Millisecond)
	if n := a.stats().inFlight; n != 2 {
		t.Fatalf("%d questions unanswered before they expire, want 2", n)
	}
	clock.advance(time.Nanosecond)
	eventually(t, "the expired questions keep their credits", func() bool { return a.stats().inFlight == 0 })
	if n := h.waiting(0) + h.waiting(1); n != 0 {
		t.Fatalf("%d expired questions still wait", n)
	}
}

// A poll without credit is left out; the next one goes when there is credit.
func TestPollWithoutCreditIsSkipped(t *testing.T) {
	l := paced(100, 1)
	l.InFlight, l.EndpointInFlight = 1, 1
	a, clock := testAccount(l)
	h := newHarnessOn(t, a, clock, 0, 1, TypeTXT)
	i, query := h.write("ping")
	h.c.poolCh <- struct{}{} // starts the poll loop
	h.c.poolCh <- struct{}{} // a poll
	eventually(t, "the poll loop did not ask for credit", func() bool { return a.stats().refused >= 1 })
	if s := a.stats(); s.reserved != 1 || h.resolvers[0].sends() != 1 {
		t.Fatalf("after the refused poll: %+v, %d questions sent", s, h.resolvers[0].sends())
	}
	// the answer returns the credit and wakes the poll loop
	h.resolvers[i].answer(t, h.answer(query, "pong", nil))
	h.expect("pong")
	eventually(t, "no poll after the answer", func() bool { return a.stats().reserved == 2 })
}
