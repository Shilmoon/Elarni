package strmatcher

import (
	"runtime"
	"runtime/metrics"
	"sync/atomic"
)

// What the process may allocate before CollectGarbage collects again. An iOS extension has 50 MB in all, and with 1 MiB
// a reload of the rules peaked up to 0.6 MB higher there than with a collection at every step; with 64 KiB it does not.
const (
	garbageLimit    = 1 << 20
	garbageLimitIOS = 64 << 10
)

// collectedAt is how many bytes the process had allocated in all when CollectGarbage last collected.
var collectedAt atomic.Uint64

// CollectGarbage keeps the peak of the memory low while matchers are built, before and after a step that needs much (Elarni).
// Upstream collects at each of these steps. A collection goes through everything the process holds, however small the
// matcher is, so 2,000 rules of one address each took seconds. This one leaves out those that find little to free.
func CollectGarbage() {
	limit := uint64(garbageLimit)
	if runtime.GOOS == "ios" {
		limit = garbageLimitIOS
	}
	if allocated()-collectedAt.Load() < limit {
		return
	}
	runtime.GC()
	collectedAt.Store(allocated())
}

func allocated() uint64 {
	sample := []metrics.Sample{{Name: "/gc/heap/allocs:bytes"}}
	metrics.Read(sample)
	return sample[0].Value.Uint64()
}
