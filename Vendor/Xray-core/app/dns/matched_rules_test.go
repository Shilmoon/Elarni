package dns

import (
	"context"
	"fmt"
	"runtime"
	"testing"

	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
)

type logRecorder struct{ lines []string }

func (r *logRecorder) Handle(msg log.Message) {
	if m, ok := msg.(*log.GeneralMessage); ok {
		r.lines = append(r.lines, m.Content.(*errors.Error).Error())
	}
}

func domainRule(value string) *geodata.DomainRule {
	return &geodata.DomainRule{Value: &geodata.DomainRule_Custom{Custom: &geodata.Domain{Type: geodata.Domain_Domain, Value: value}}}
}

func TestDebugLogNamesTheMatchedRules(t *testing.T) {
	rules := []*geodata.DomainRule{domainRule("example.org"), domainRule("other.test"), domainRule("org")}
	config := &Config{NameServer: []*NameServer{
		{Address: &net.Endpoint{Network: net.Network_UDP, Address: net.NewIPOrDomain(net.ParseAddress("192.0.2.1")), Port: 53}, Domain: rules[:2]},
		{Address: &net.Endpoint{Network: net.Network_UDP, Address: net.NewIPOrDomain(net.ParseAddress("192.0.2.2")), Port: 53}, Domain: rules[2:]},
	}}
	s, err := New(context.Background(), config, struct{ routing.Dispatcher }{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	recorder := new(logRecorder)
	log.RegisterHandler(recorder)
	defer log.RegisterHandler(log.NewLogger(log.CreateStdoutLogWriter()))
	s.sortClients(context.Background(), s.clients, "www.example.org")
	want := fmt.Sprintf("app/dns: domain www.example.org matches following rules: [%s(DNS idx:0) %s(DNS idx:1)]", rules[0], rules[2])
	if len(recorder.lines) == 0 || recorder.lines[0] != want {
		t.Errorf("the log says %q, want %q first", recorder.lines, want)
	}
}

func TestMatchedRulesMemory(t *testing.T) {
	const count = 20_000
	live := func() int64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.GC()
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	config := &Config{NameServer: []*NameServer{{
		Address: &net.Endpoint{Network: net.Network_UDP, Address: net.NewIPOrDomain(net.ParseAddress("192.0.2.1")), Port: 53},
	}}}
	for i := range count {
		config.NameServer[0].Domain = append(config.NameServer[0].Domain, domainRule(fmt.Sprintf("host%d.example.org", i)))
	}
	before := live()
	s, err := New(context.Background(), config, struct{ routing.Dispatcher }{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	held := (live() - before) / count
	if held > 90 {
		t.Errorf("a rule holds %d bytes besides its configuration, more than 90", held)
	}
	runtime.KeepAlive(config)
}
