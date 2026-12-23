package dns

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
)

type dialedDispatcher struct {
	routing.Dispatcher
	dialed chan net.Destination
}

func (d *dialedDispatcher) Dispatch(_ context.Context, dest net.Destination) (*transport.Link, error) {
	d.dialed <- dest
	return nil, errors.New("only the destination matters")
}

// elarni-domain sends a resolver's own connections through the VPN by host and port, so it must name the
// port that is dialed here (compiler.rs, ensure_protected_dns_pin_rules).
func TestDoHDialsPort443WhenTheURLNamesNone(t *testing.T) {
	for address, port := range map[string]net.Port{
		"https://dns.example/dns-query":    443,
		"h2c://dns.example/dns-query":      443,
		"h2c://dns.example:/dns-query":     443,
		"h2c://dns.example:8080/dns-query": 8080,
	} {
		resolver, err := url.Parse(address)
		if err != nil {
			t.Fatal(err)
		}
		dispatcher := &dialedDispatcher{dialed: make(chan net.Destination, 8)}
		server := NewDoHNameServer(resolver, dispatcher, resolver.Scheme == "h2c", true, false, 0, nil)
		ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), core.XrayKey(1), new(core.Instance)), 5*time.Second)
		_, err = server.dohHTTPSContext(ctx, []byte("query"))
		cancel()
		_ = server.Close()
		if err == nil {
			t.Fatal(address, "was answered")
		}
		if got := <-dispatcher.dialed; got != net.TCPDestination(net.DomainAddress("dns.example"), port) {
			t.Errorf("%s dials %s, want port %d", address, got, port)
		}
	}
}
