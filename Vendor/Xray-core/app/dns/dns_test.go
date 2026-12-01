package dns

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
)

// idleDispatcher is the routing.Dispatcher of name servers that are built and never asked.
type idleDispatcher struct{}

func (idleDispatcher) Type() interface{} { return routing.DispatcherType() }
func (idleDispatcher) Start() error      { return nil }
func (idleDispatcher) Close() error      { return nil }
func (idleDispatcher) Dispatch(context.Context, net.Destination) (*transport.Link, error) {
	return nil, errors.New("not dispatched")
}
func (idleDispatcher) DispatchLink(context.Context, net.Destination, *transport.Link) error {
	return errors.New("not dispatched")
}

func nameServer(address string, port uint32, domains ...string) *NameServer {
	rules, err := geodata.ParseDomainRules(domains, geodata.Domain_Substr)
	common.Must(err)
	return &NameServer{
		Address: &net.Endpoint{Network: net.Network_UDP, Address: net.NewIPOrDomain(net.ParseAddress(address)), Port: port},
		Domain:  rules,
	}
}

// Elarni: the DNS outbound answers only A and AAAA through this client and forwards the other
// query types (SRV, TXT, ...) as they are, so it asks the client which server its domain rules
// give a name, picked by the rule the config generators use for the outbound's default server.
func TestServerForIsThePlainEndpointOfTheServerTheDomainRulesName(t *testing.T) {
	instance, err := core.New(&core.Config{})
	common.Must(err)
	common.Must(instance.AddFeature(idleDispatcher{}))
	d, err := New(context.WithValue(context.Background(), core.XrayKey(1), instance), &Config{NameServer: []*NameServer{
		nameServer("192.0.2.10", 5353, "domain:voice.test"),
		nameServer("tcp://192.0.2.11:5300", 0, "domain:tcp.test"),
		nameServer("https://192.0.2.12/dns-query", 0, "domain:doh.test"),
		nameServer("https://dns.example/dns-query", 0, "domain:named.test", "domain:both.test"),
		nameServer("192.0.2.13", 0, "domain:both.test", "full:media.voice.test"),
		nameServer("tcp+local://192.0.2.14", 0, "domain:local.test"),
		nameServer("quic+local://192.0.2.15", 0, "domain:quic.test"),
		nameServer("192.0.2.20", 53), // the fallback
	}})
	common.Must(err)
	defer d.Close()
	for _, c := range []struct {
		name   string
		domain string
		want   net.Destination // the zero one: none
	}{
		{"an IP server on a port of its own", "voice.test", net.Destination{Address: net.ParseAddress("192.0.2.10"), Port: 5353}},
		{"a tcp URL", "tcp.test", net.TCPDestination(net.ParseAddress("192.0.2.11"), 5300)},
		{"a tcp+local URL without a port", "local.test", net.TCPDestination(net.ParseAddress("192.0.2.14"), 53)},
		{"a DoH URL with an IP host", "doh.test", net.Destination{Address: net.ParseAddress("192.0.2.12"), Port: 53}},
		{"a DoQ URL with an IP host", "quic.test", net.Destination{Address: net.ParseAddress("192.0.2.15"), Port: 53}},
		{"only a DoH URL with a host name", "named.test", net.Destination{}},
		{"a DoH URL with a host name, then an IP server", "both.test", net.Destination{Address: net.ParseAddress("192.0.2.13"), Port: 53}},
		{"a name no rule names, though the fallback has an IP", "other.test", net.Destination{}},
		{"two servers named, the first rule's", "media.voice.test", net.Destination{Address: net.ParseAddress("192.0.2.10"), Port: 5353}},
		{"a query's FQDN in upper case", "VOICE.Test.", net.Destination{Address: net.ParseAddress("192.0.2.10"), Port: 5353}},
		{"a service name with underscore labels", "_ts3._udp.voice.test.", net.Destination{Address: net.ParseAddress("192.0.2.10"), Port: 5353}},
	} {
		got, ok := d.ServerFor(c.domain)
		if want := c.want.Address != nil; ok != want || got != c.want {
			t.Errorf("%s: ServerFor(%q) = %v, %t; want %v, %t", c.name, c.domain, got, ok, c.want, want)
		}
	}
}
