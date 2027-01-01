package xray

import (
	"fmt"
	"runtime"
	"testing"
	"time"
)

// Elarni: a core that stopped leaves nothing of its rule sets behind. A change of server that is a
// restart starts the next core in the same process, and what the one before it kept would be held
// twice: on the iPhone the extension has 50 MB for everything. Two things kept it: the system
// dialer held the last core's DNS and outbounds until the next core started, and a name server
// the selector's first move retired held its core for the grace of ten seconds.
func TestAStoppedCoreLeavesNothingOfItsRuleSets(t *testing.T) {
	c := newSetsCore(t)
	// A rule set whose rules weigh megabytes in the core.
	names := make([]string, 2000)
	for i := range names {
		names[i] = fmt.Sprintf("regexp:^h%d.other.example$", i)
	}
	set := c.otherSet(map[string]any{"type": "field", "domain": names, "outboundTag": "direct"})
	config := c.config(nil, set)
	heap := func() uint64 {
		runtime.GC()
		runtime.GC()
		var stats runtime.MemStats
		runtime.ReadMemStats(&stats)
		return stats.HeapAlloc
	}
	before := heap()
	if err := RunXrayFromJSON(config); err != nil {
		t.Fatal(err)
	}
	if status := c.status(); len(status.Installed) != 1 {
		t.Fatalf("the rule set is not installed: %+v", status)
	}
	held := heap() - before
	if err := StopXray(); err != nil {
		t.Fatal(err)
	}
	if held < 4<<20 {
		t.Fatalf("the fixture's rule set weighs %d bytes: too light to tell what is kept of it", held)
	}
	for round := 0; round < 3; round++ {
		if err := RunXrayFromJSON(config); err != nil {
			t.Fatal(err)
		}
		if err := c.startSelector("a", "b"); err != nil {
			t.Fatal(err)
		}
		if err := StopXray(); err != nil {
			t.Fatal(err)
		}
	}
	// What ends with the core (its listeners, its loops) may hold it for some milliseconds more;
	// what kept it before held it for ten seconds, or until the next core.
	deadline := time.Now().Add(3 * time.Second)
	for {
		kept := int64(heap()) - int64(before)
		if kept <= int64(held)/4 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("stopped cores keep %d bytes; one that runs holds %d", kept, held)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
