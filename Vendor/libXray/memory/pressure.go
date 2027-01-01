package memory

import (
	"runtime/debug"
	"time"
)

const (
	// Pressure begins when less than this is left of the 50 MiB that an iOS extension may take. With 300 open
	// connections a restart of the core took up to 5 MB more than they held, and a burst of 300 new ones in a
	// second up to 6 MB. 800 at 400 a second used up to 6 MB of the reserve.
	reserve = 8 << 20
	// spare is freed on top, so that the next connection does not start over.
	spare = 1 << 20
	// connectionBytes is what an idle connection holds: 56 KB in the core and 18 KB in the packet bridge.
	connectionBytes = 80 << 10
	// collectGap is between two collections, as long as half of the reserve is left; whether it is, is seen every collectStep.
	collectGap  = time.Second
	collectStep = 20 * time.Millisecond
)

// Pressure keeps an iOS extension below the limit at which iOS ends it, and with it every connection (Elarni).
type Pressure struct {
	// Available is how many bytes the process may still take.
	Available func() uint64
	// IdleFor is how long a connection must have been without traffic to be ended while half of the reserve is left.
	IdleFor time.Duration
	// CloseIdlest ends up to n connections that had no traffic for idleFor, and returns how many it ended and a
	// function that waits for their end.
	CloseIdlest func(n int, idleFor time.Duration) (ended int, wait func())

	collected time.Time
	pause     time.Duration // before the next collection: it grows while collections do not help
	left      uint64        // after the last one
}

// Relieve ends the connections that were idle longest while less than the reserve is left. It ends one that had
// traffic within IdleFor only when half of the reserve is gone and no other is left, and only until that half
// is back.
func (p *Pressure) Relieve() {
	if p.Available() >= reserve {
		return
	}
	// Garbage first: it may be all that is too much.
	for time.Since(p.collected) < collectGap && p.Available() >= reserve/2 {
		time.Sleep(collectStep)
	}
	p.collect(0)
	for {
		room := p.Available()
		if room >= reserve {
			return
		}
		ended, wait := p.CloseIdlest(missing(reserve, room), p.IdleFor)
		if ended == 0 {
			// The search may have waited for the core, and memory may be back.
			if room = p.Available(); room < reserve/2 {
				ended, wait = p.CloseIdlest(missing(reserve/2, room), 0)
			}
		}
		if ended == 0 {
			return
		}
		wait()
		time.Sleep(collectStep) // their inbounds end a moment later, and hold as much until then
		p.collect(ended)
		if now := p.Available(); now >= reserve/2 && now < room+uint64(ended)*connectionBytes/4 {
			return // Something else takes the memory. Ending more connections at once would not help.
		}
	}
}

// missing is how many connections hold what is missing from room for want and the spare.
func missing(want, room uint64) int { return int((want+spare-room)/connectionBytes) + 1 }

// collect returns garbage to iOS, and what the connections held that just ended. A phone that stays short of memory
// must not do that all the time, as each time reads the whole heap: 20 new connections a second cost 0.6 cores.
func (p *Pressure) collect(ended int) {
	much := min(spare, p.left/2) // next to the limit, little is much
	helps := ended > 0 && uint64(ended)*connectionBytes >= much
	for !helps && time.Since(p.collected) < p.pause && p.Available() >= p.left-much {
		time.Sleep(collectStep)
	}
	before := p.Available()
	debug.FreeOSMemory()
	p.collected, p.left = time.Now(), p.Available()
	if helps || p.left >= reserve/2 || p.left >= before+spare {
		p.pause = 0
	} else {
		p.pause = min(2*p.pause+collectStep, collectGap)
	}
}

const (
	// endingBytes is what a connection may take more while it ends, before it gives back what it held.
	endingBytes = 16 << 10
	// fewEnd is how many may always end at once, so that a stop does not take long next to the limit.
	fewEnd = 8
)

// EndPart is how many of the left connections of a stopping core may end at once: as many as half of what the process
// may still take carries.
func EndPart(available func() uint64, left int) int {
	carried := func() int { return int(available() / 2 / endingBytes) }
	if n := carried(); n >= left {
		return left
	}
	debug.FreeOSMemory() // the last part left garbage
	return min(left, max(fewEnd, carried()))
}
