//go:build (darwin && !ios) || windows

package xray

import (
	"os"
	"runtime"
)

// Two Ps cut CPU per GB on an M4 Pro (14 cores) by about 70% for WireGuard and 55%
// for Hysteria2 and raised their download rates; VLESS was unchanged. Idle Ps spinning
// for each packet's goroutine handoff cost more than the parallelism gained.
// On Windows, capping at two Ps bottlenecked multi-stream TUN downloads and uploads behind
// Wintun packet delivery and parallel TLS decryption; four Ps lets multi-stream TUN
// scale across cores while keeping CPU efficiency high and avoiding idle-P spinning.
func init() {
	if os.Getenv("GOMAXPROCS") == "" {
		limit := 2
		if runtime.GOOS == "windows" {
			limit = 4
		}
		runtime.GOMAXPROCS(min(runtime.NumCPU(), limit))
	}
}
