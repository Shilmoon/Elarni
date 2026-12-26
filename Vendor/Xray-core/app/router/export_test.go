package router

import (
	"sync/atomic"

	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/outbound"
)

// For policy_dispatch_test.go, which is outside this package because the dispatcher imports it.
var (
	PolicySetConfig = policySetConfig
	InitRouter      = initRouter
)

func NewSetDNS(answer string) dns.Client { return &setDNS{answer: answer} }

func NewRecordingOutboundHandler(tag string, arrivals chan string, hits *atomic.Int64) outbound.Handler {
	return &recordingOutboundHandler{tag: tag, arrivals: arrivals, hits: hits}
}
