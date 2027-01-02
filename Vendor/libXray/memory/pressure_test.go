package memory

import (
	"testing"
	"testing/synctest"
	"time"
)

// phone is an extension with connections of 80 KB each, of which some had traffic in the last minute.
type phone struct {
	room       int64 // without any connection
	idle, busy int
	each       int64
	calls      int
}

func (p *phone) pressure() *Pressure {
	return &Pressure{
		IdleFor:   time.Minute,
		Available: func() uint64 { return uint64(max(0, p.room-int64(p.idle+p.busy)*p.each)) },
		CloseIdlest: func(n int, idleFor time.Duration) (int, func()) {
			p.calls++
			idle := min(n, p.idle)
			busy := 0
			if idleFor == 0 {
				busy = min(n-idle, p.busy)
			}
			return idle + busy, func() { p.idle -= idle; p.busy -= busy }
		},
	}
}

func TestPressure(t *testing.T) {
	const mib = 1 << 20
	for _, c := range []struct {
		name       string
		phone      phone
		idle, busy int // left afterwards
	}{
		{"enough room", phone{room: 37 * mib, idle: 300, each: 80 << 10}, 300, 0},
		{"idle ones go until the reserve is back", phone{room: 37 * mib, idle: 400, each: 80 << 10}, 358, 0},
		{"used ones stay while half of the reserve is left", phone{room: 37 * mib, idle: 5, busy: 390, each: 80 << 10}, 0, 390},
		{"used ones go before iOS ends them all", phone{room: 37 * mib, busy: 440, each: 80 << 10}, 0, 409},
		{"idle ones go first even then", phone{room: 37 * mib, idle: 40, busy: 410, each: 80 << 10}, 0, 410},
		{"at the limit", phone{room: 37 * mib, idle: 500, each: 80 << 10}, 358, 0},
		{"connections that hold nothing are not all ended", phone{room: 7 * mib, idle: 300, each: 0}, 274, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := c.phone
				p.pressure().Relieve()
				if p.idle != c.idle || p.busy != c.busy {
					t.Errorf("left %d idle and %d used connections, want %d and %d", p.idle, p.busy, c.idle, c.busy)
				}
			})
		})
	}
}

// A phone that stays short of memory must not collect garbage all the time: each collection reads the whole heap.
func TestPressureCollectsRarely(t *testing.T) {
	for _, c := range []struct {
		name   string
		room   int64
		opened int // idle connections before each check
	}{
		{"most of the reserve is left", 7 << 20, 0},
		{"little is left", 3 << 20, 0},
		{"next to nothing is left", 600 << 10, 0},
		{"nothing is left", 0, 0},
		{"ending the few new ones does not help", 3 << 20, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := phone{room: c.room}
				pressure := p.pressure()
				start, checks := time.Now(), 0
				for ; time.Since(start) < time.Minute && checks < 1000; checks++ {
					p.idle += c.opened
					pressure.Relieve()
				}
				if checks > 70 {
					t.Errorf("%d checks took %v, each with a collection", checks, time.Since(start))
				}
			})
		})
	}
}

// Many connections opened at once are ended as fast as they come: a pause let the footprint go past the limit.
func TestPressureKeepsUpWithABurst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := phone{room: 3 << 20}
		pressure := p.pressure()
		start := time.Now()
		for range 20 {
			p.busy += 40
			pressure.Relieve()
		}
		if took := time.Since(start); p.busy != 0 || took > 3*time.Second {
			t.Errorf("%d of 800 connections are left after %v", p.busy, took)
		}
	})
}

// While it pauses, new connections may take what is left.
func TestPressureDoesNotPauseWhenMemoryFalls(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := phone{room: 3 << 20}
		pressure := p.pressure()
		for range 10 {
			pressure.Relieve()
		}
		p.room = 1 << 20
		start := time.Now()
		pressure.Relieve()
		if took := time.Since(start); took > 100*time.Millisecond {
			t.Errorf("it waited %v though 2 MiB more were taken", took)
		}
		p.room = 5 << 20 // half of the reserve is back, so the next shortage is a new one
		pressure.Relieve()
		p.room = 3 << 20
		start = time.Now()
		pressure.Relieve()
		if took := time.Since(start); took > 100*time.Millisecond {
			t.Errorf("a new shortage waited %v", took)
		}
	})
}

// Next to the limit the few connections that open during one pause would be enough for iOS to end them all.
func TestPressureDoesNotPauseNextToTheLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := phone{room: 600 << 10, each: 80 << 10}
		pressure := p.pressure()
		for range 10 {
			pressure.Relieve()
		}
		p.busy = 5
		start := time.Now()
		pressure.Relieve()
		if took := time.Since(start); p.busy != 0 || took > 100*time.Millisecond {
			t.Errorf("%d of 5 new connections are left after %v", p.busy, took)
		}
	})
}

// The search for idle connections may wait for the core meanwhile, and memory may come back.
func TestPressureLooksAgainBeforeItEndsUsedConnections(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := phone{room: 3 << 20, busy: 100}
		pressure := p.pressure()
		find := pressure.CloseIdlest
		pressure.CloseIdlest = func(n int, idleFor time.Duration) (int, func()) {
			ended, wait := find(n, idleFor)
			p.room = 6 << 20
			return ended, wait
		}
		pressure.Relieve()
		if p.busy != 100 {
			t.Errorf("%d used connections ended with 6 MiB left", 100-p.busy)
		}
	})
}

func TestEndPart(t *testing.T) {
	for _, c := range []struct {
		room       uint64
		left, want int
	}{
		{20 << 20, 400, 400},
		{4 << 20, 400, 128},
		{4 << 20, 100, 100},
		{0, 400, 8},
		{0, 3, 3},
	} {
		if n := EndPart(func() uint64 { return c.room }, c.left); n != c.want {
			t.Errorf("with %d bytes left, %d of %d connections end at once, want %d", c.room, n, c.left, c.want)
		}
	}
}
