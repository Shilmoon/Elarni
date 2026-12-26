package outbound

import (
	"time"

	"github.com/xtls/xray-core/common/net"
)

// For the tests that need a whole core (package outbound_test).

// SetPreConnWaits sets the waits of the connections made in advance, and returns what puts them back.
func SetPreConnWaits(retryMin, retryMax, success time.Duration) func() {
	oldMin, oldMax, oldSuccess := preConnRetryMin, preConnRetryMax, preConnSuccessWait
	preConnRetryMin, preConnRetryMax, preConnSuccessWait = retryMin, retryMax, success
	return func() { preConnRetryMin, preConnRetryMax, preConnSuccessWait = oldMin, oldMax, oldSuccess }
}

// EnsurePreConns starts the connections made in advance, unless h is closed.
func (h *Handler) EnsurePreConns(dest net.Destination) bool {
	_, ok := h.ensurePreConns(dest)
	return ok
}
