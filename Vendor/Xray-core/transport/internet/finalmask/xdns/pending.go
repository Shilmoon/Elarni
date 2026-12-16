package xdns

import (
	"crypto/rand"
	"encoding/binary"
	"hash/maphash"
	"sync"
	"time"

	"github.com/xtls/xray-core/common"
	"golang.org/x/net/dns/dnsmessage"
)

const (
	// pendingTTL is how long a question waits for its answer: above the 5 s a TCP resolver waits and the
	// 1 s the server holds a query (Elarni)
	pendingTTL = 10 * time.Second
	// maxPending is the number of questions one resolver may be waiting on
	maxPending = 2048
)

// pendingQuestion is what the client keeps of a question it sent: key stands for the name, type and class,
// which are not kept themselves.
type pendingQuestion struct {
	seq      uint64
	key      uint64
	deadline time.Time
}

type pendingSlot struct {
	id  uint16
	seq uint64
}

// pendingTable holds the questions sent to one resolver that wait for an answer, by DNS ID (Elarni). A
// redial of a UDP resolver opens a new socket, where an answer to the old one cannot arrive, so the table
// of the resolver serves every socket of it.
type pendingTable struct {
	mu sync.Mutex
	m  map[uint16]pendingQuestion
	// ring has the questions in the order they came, from head. A slot whose seq is not the one in m is of
	// a question that is gone.
	ring []pendingSlot
	head int
	seq  uint64
}

// questionKey hashes what an answer has to repeat of its question: the name in lower case, as a recursive
// resolver may change its case, the type and the class.
func questionKey(seed maphash.Seed, q *dnsmessage.Question) uint64 {
	var b [255 + 4]byte
	n := int(q.Name.Length)
	for i := range n {
		b[i] = Lower(q.Name.Data[i])
	}
	binary.BigEndian.PutUint16(b[n:], uint16(q.Type))
	binary.BigEndian.PutUint16(b[n+2:], uint16(q.Class))
	return maphash.Bytes(seed, b[:n+4])
}

// prune drops, from the oldest on, the slots of questions that are gone, the questions that have expired, and
// live ones while room or more wait. It returns the number of questions it dropped.
func (t *pendingTable) prune(now time.Time, room int) (dropped int) {
	for ; t.head < len(t.ring); t.head++ {
		slot := t.ring[t.head]
		if q, ok := t.m[slot.id]; ok && q.seq == slot.seq {
			if now.Before(q.deadline) && len(t.m) < room {
				break
			}
			delete(t.m, slot.id)
			dropped++
		}
	}
	return dropped
}

// sweep drops the questions that have expired and returns their number (Elarni).
func (t *pendingTable) sweep(now time.Time) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.prune(now, maxPending+1)
}

// drain drops every question and returns their number (Elarni).
func (t *pendingTable) drain() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := len(t.m)
	t.m, t.ring, t.head = nil, nil, 0
	return n
}

// add remembers a question until now+pendingTTL and returns the DNS ID to send it under: a random one that
// no waiting question has. dropped is the number of questions that made way for it: expired ones, and live
// ones of a full table, which get no answer now.
func (t *pendingTable) add(key uint64, now time.Time) (id uint16, dropped int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.m == nil {
		t.m = make(map[uint16]pendingQuestion)
	}
	dropped = t.prune(now, maxPending)
	if len(t.ring) == 2*maxPending {
		// keep the slots of the waiting questions, which are fewer than maxPending
		live := t.ring[:0]
		for _, slot := range t.ring[t.head:] {
			if q, ok := t.m[slot.id]; ok && q.seq == slot.seq {
				live = append(live, slot)
			}
		}
		t.ring, t.head = live, 0
	}
	if len(t.ring) == cap(t.ring) {
		// the ring grows with use, as a quiet connection needs few slots, up to 2*maxPending
		ring := make([]pendingSlot, len(t.ring), min(max(2*cap(t.ring), 16), 2*maxPending))
		copy(ring, t.ring)
		t.ring = ring
	}
	for tries := 0; ; tries++ {
		var b [2]byte
		common.Must2(rand.Read(b[:]))
		id = binary.BigEndian.Uint16(b[:])
		// after 64 IDs in use, the question under the last one gives way
		if q, ok := t.m[id]; !ok || !now.Before(q.deadline) || tries == 64 {
			if ok {
				dropped++
			}
			break
		}
	}
	t.seq++
	t.m[id] = pendingQuestion{seq: t.seq, key: key, deadline: now.Add(pendingTTL)}
	t.ring = append(t.ring, pendingSlot{id: id, seq: t.seq})
	return id, dropped
}

// take tells whether the question under id waits and has this key, and forgets it then: a question takes
// one answer. An answer that does not match leaves the question waiting, unless it has expired. gone tells
// that the table dropped a question, answered or expired.
func (t *pendingTable) take(id uint16, key uint64, now time.Time) (ok, gone bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	q, waits := t.m[id]
	if !waits {
		return false, false
	}
	if !now.Before(q.deadline) {
		delete(t.m, id)
		return false, true
	}
	if q.key != key {
		return false, false
	}
	delete(t.m, id)
	return true, true
}

// remove forgets the question under id with this key, which its resolver did not send, and tells whether it
// still waited (Elarni).
func (t *pendingTable) remove(id uint16, key uint64) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if q, waits := t.m[id]; !waits || q.key != key {
		return false
	}
	delete(t.m, id)
	return true
}
