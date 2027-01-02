package memory

import (
	"context"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// openAtOnce opens count connections in the same moment and returns when each may open.
func openAtOnce(o *Openings, count int) []time.Duration {
	took := make([]time.Duration, count)
	start := time.Now()
	var all sync.WaitGroup
	for i := range count {
		all.Go(func() {
			o.Wait(context.Background())
			took[i] = time.Since(start)
		})
	}
	all.Wait()
	return took
}

func within(took []time.Duration, atMost time.Duration) (count int) {
	for _, one := range took {
		if one <= atMost {
			count++
		}
	}
	return count
}

func TestOpenings(t *testing.T) {
	const mib = 1 << 20
	for _, c := range []struct {
		name    string
		room    uint64
		atOnce  int // of 400 connections
		allDone time.Duration
	}{
		{"enough room for all", 43 * mib, 400, 0},
		{"after a change of server: as many at once as fit, the others 200 a second", 12 * mib, 74, 326 * openingGap},
		{"next to the limit they still open", 3 * mib, 0, 400 * openingGap},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				took := openAtOnce(&Openings{Available: func() uint64 { return c.room }}, 400)
				if now := within(took, 0); now != c.atOnce {
					t.Errorf("%d opened at once, want %d", now, c.atOnce)
				}
				if done := within(took, c.allDone); done != 400 {
					t.Errorf("%d of 400 were open after %v", done, c.allDone)
				}
			})
		})
	}
}

// What an opened connection took shows in the free memory by then, so it must not count twice.
func TestOpeningsForgetOldConnections(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o := &Openings{Available: func() uint64 { return 12 << 20 }}
		for range 10 {
			if now := within(openAtOnce(o, 70), 0); now != 70 {
				t.Fatalf("%d of 70 opened at once", now)
			}
			time.Sleep(openingTime)
		}
	})
}

// An app that gives up, or a core that stops, must not wait for its turn.
func TestOpeningsEndWithTheConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o := &Openings{Available: func() uint64 { return 0 }}
		for range 100 {
			go o.Wait(t.Context())
		}
		synctest.Wait()
		ctx, cancel := context.WithCancel(t.Context())
		start := time.Now()
		time.AfterFunc(10*time.Millisecond, cancel)
		o.Wait(ctx)
		if took := time.Since(start); took != 10*time.Millisecond {
			t.Errorf("it waited %v", took)
		}
		time.Sleep(time.Second)
	})
}
