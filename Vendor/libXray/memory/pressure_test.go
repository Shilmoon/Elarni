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

// A phone that stays just below the reserve must not collect garbage without a pause.
func TestPressureCollectsOnceASecond(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := phone{room: 7 << 20}
		pressure := p.pressure()
		start := time.Now()
		for range 5 {
			pressure.Relieve()
		}
		if took := time.Since(start); took != 4*time.Second {
			t.Errorf("five checks took %v, want 4s", took)
		}
		p.room = 3 << 20
		start = time.Now()
		pressure.Relieve()
		if took := time.Since(start); took != 0 {
			t.Errorf("a check with little room left waited %v", took)
		}
	})
}
