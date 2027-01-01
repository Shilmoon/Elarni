//go:build ios

package xray

import (
	"time"

	"github.com/xtls/libxray/memory"
)

func init() { memory.Tick = watchMemory(memory.Available, time.Minute) }
