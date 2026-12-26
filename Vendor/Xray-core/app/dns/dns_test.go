package dns

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
)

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
	common.Must(instance.AddFeature(newF5TestDispatcher(nil)))
	withTag := func(ns *NameServer, tag string) *NameServer {
		ns.Tag = tag
		return ns
	}
	withFinal := func(ns *NameServer) *NameServer {
		ns.FinalQuery = true
		return ns
	}
	d, err := New(context.WithValue(context.Background(), core.XrayKey(1), instance), &Config{
		Tag: "dns-default",
		NameServer: []*NameServer{
			nameServer("192.0.2.10", 5353, "domain:voice.test"),
			nameServer("tcp://192.0.2.11:5300", 0, "domain:tcp.test"),
			nameServer("https://192.0.2.12/dns-query", 0, "domain:doh.test"),
			nameServer("h2c://192.0.2.16/dns-query", 0, "domain:h2c.test"),
			nameServer("https://dns.example/dns-query", 0, "domain:named.test", "domain:both.test"),
			withFinal(nameServer("https://dns.corp.test/dns-query", 0, "domain:corp.test")),
			withTag(nameServer("192.0.2.17", 53, "domain:tagged.test"), "dns-remote"),
			withFinal(withTag(nameServer("192.0.2.18", 53, "domain:tagged-final.test"), "dns-remote")),
			withTag(nameServer("192.0.2.19", 53, "domain:sametag.test"), "dns-default"),
			nameServer("192.0.2.13", 0, "domain:both.test", "domain:corp.test", "domain:tagged-final.test", "full:media.voice.test"),
			nameServer("tcp+local://192.0.2.14", 0, "domain:local.test"),
			nameServer("quic+local://192.0.2.15", 0, "domain:quic.test"),
			nameServer("192.0.2.20", 53), // the fallback
		},
	})
	common.Must(err)
	defer d.Close()
	for _, c := range []struct {
		name   string
		domain string
		want   net.Destination // the zero one: none
	}{
		{"an IP server on a port of its own", "voice.test", net.Destination{Address: net.ParseAddress("192.0.2.10"), Port: 5353}},
		{"a tcp URL", "tcp.test", net.TCPDestination(net.ParseAddress("192.0.2.11"), 5300)},
		{"a tcp+local URL is skipped", "local.test", net.Destination{}},
		{"a DoH URL with an IP host is not downgraded", "doh.test", net.Destination{}},
		{"an h2c URL with an IP host is not downgraded", "h2c.test", net.Destination{}},
		{"a DoQ URL with an IP host is not downgraded", "quic.test", net.Destination{}},
		{"only a DoH URL with a host name", "named.test", net.Destination{}},
		{"a DoH URL with a host name, then an IP server", "both.test", net.Destination{Address: net.ParseAddress("192.0.2.13"), Port: 53}},
		{"a finalQuery DoH server stops before a later IP server", "corp.test", net.Destination{}},
		{"a server with a different tag is skipped", "tagged.test", net.Destination{}},
		{"a finalQuery server with a different tag stops before a later IP server", "tagged-final.test", net.Destination{}},
		{"a server with the DNS config's own tag is used", "sametag.test", net.Destination{Address: net.ParseAddress("192.0.2.19"), Port: 53}},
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

// Elarni: a DNS of a rule's own server makes its own servers from the address in the configuration.
// Upstream parses that address once, and a DoH server writes "https" over the scheme it was given:
// made from the parsed one, the second server of an "https+local" address asked through the
// tunnel, and that of an "h2c" one spoke TLS.
func TestAClonedClientReachesItsServerTheSameWay(t *testing.T) {
	instance, err := core.New(&core.Config{})
	common.Must(err)
	common.Must(instance.AddFeature(newF5TestDispatcher(nil)))
	ctx := context.WithValue(context.Background(), core.XrayKey(1), instance)
	for _, address := range []string{
		"https://192.0.2.12/dns-query",
		"https+local://192.0.2.12/dns-query",
		"h2c+local://192.0.2.12/dns-query",
		"tcp://192.0.2.12",
		"tcp+local://192.0.2.12",
		"udp://192.0.2.12",
		"udp+local://192.0.2.12",
		"192.0.2.12",
	} {
		d, err := New(ctx, &Config{NameServer: []*NameServer{nameServer(address, 0)}})
		common.Must(err)
		defer d.Close()
		client := d.clients[0]
		cloned, err := client.cloneForContext(ctx)
		if err != nil {
			t.Fatalf("%s: %v", address, err)
		}
		defer common.Close(cloned.server)
		if cloned.server == client.server || cloned.Name() != client.Name() {
			t.Errorf("%s: the clone's server is %s, want another %s", address, cloned.Name(), client.Name())
		}
	}
}
