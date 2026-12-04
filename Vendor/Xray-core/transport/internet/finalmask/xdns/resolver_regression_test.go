package xdns

import (
	"testing"

	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/tls"
)

func TestNewDOHResolverRejectsUnsupportedCongestionAndExcessWorkers(t *testing.T) {
	// Unsupported congestion ("brutal" instead of "force-brutal") must return error, never panic.
	if _, err := NewDOHResolver(&ResolverProto{
		Worker:    1,
		TlsConfig: &tls.Config{NextProtocol: []string{"h3"}},
		QuicConfig: &internet.QuicParams{
			Congestion: "brutal",
		},
	}, nil); err == nil {
		t.Fatal("expected unsupported congestion control to fail")
	}

	// Excess worker count must be rejected before spawning goroutines.
	if _, err := NewDOHResolver(&ResolverProto{
		Worker:    maxResolverWorkers + 1,
		TlsConfig: &tls.Config{},
	}, nil); err == nil {
		t.Fatal("expected excessive DOH worker count to fail")
	}
}

func TestNewTCPResolverRejectsExcessWorkers(t *testing.T) {
	if _, err := NewTCPResolver(&ResolverProto{
		Worker: maxResolverWorkers + 1,
	}, nil); err == nil {
		t.Fatal("expected excessive TCP worker count to fail")
	}
}
