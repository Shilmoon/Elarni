package kcp

import (
	"context"
	gonet "net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/xdns"
)

// roomForClosingClients lets the XDNS account of the process take the clients of the mKCP connections of earlier
// runs, which close for up to 8 s.
func roomForClosingClients(t *testing.T) {
	limits := xdns.DefaultLimits(false)
	limits.Clients = 64
	if err := xdns.SetLimits(limits); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = xdns.SetLimits(xdns.DefaultLimits(false)) })
}

// The server of an XDNS stream is logical: the mKCP dial does not log it, nor the system dial of its resolver,
// while an ordinary dial still logs its server at both. Each stream config owns the XDNS counts of its mask,
// which keeps HandleDial, and a dial counts there only.
func TestXDNSStreamOwnsItsCountsAndHidesItsServer(t *testing.T) {
	var mu sync.Mutex
	var lines []string
	log.SetTap(func(m log.Message) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, m.String())
	}, func() log.Severity { return log.Severity_Debug })
	t.Cleanup(func() { log.SetTap(nil, nil) })
	roomForClosingClients(t)
	resolver, err := gonet.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()
	mask := serial.ToTypedMessage(&xdns.Config{
		Domains:   []*xdns.DomainProto{{Name: "t.example.com", LenLimit: 255, LabelLimit: 63, Types: []int32{16}, Edns0: 1232}},
		Resolvers: []*xdns.ResolverProto{{Type: "udp", Addr: resolver.LocalAddr().String()}},
	})
	stream := func(masks ...*serial.TypedMessage) *internet.MemoryStreamConfig {
		mss, err := internet.ToMemoryStreamConfig(&internet.StreamConfig{ProtocolName: ProtocolName, Udpmasks: masks})
		if err != nil {
			t.Fatal(err)
		}
		return mss
	}
	counts := func(mss *internet.MemoryStreamConfig) (c xdns.Counters) {
		xdns.AddCounters(&c, mss.FinalMask.UDPMasks())
		return c
	}
	dialed, other := stream(mask), stream(mask)
	if m := dialed.FinalMask.UDPMasks()[0]; m == other.FinalMask.UDPMasks()[0] {
		t.Fatal("two stream configs share their XDNS mask")
	} else if _, ok := m.(interface{ HandleDial() }); !ok {
		t.Fatal("the XDNS mask of a stream config lost HandleDial")
	}
	conn, err := DialKCP(context.Background(), net.TCPDestination(net.DomainAddress("vpn.invalid"), 443), dialed)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); counts(dialed).Sent == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the dialed stream counts %+v, want questions sent", counts(dialed))
		}
	}
	if c := counts(other); c != (xdns.Counters{Handlers: 1}) {
		t.Fatalf("a stream config that did not dial counts %+v", c)
	}

	ordinary, err := gonet.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ordinary.Close()
	plain, err := DialKCP(context.Background(), net.DestinationFromAddr(ordinary.LocalAddr()), stream())
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	mu.Lock()
	defer mu.Unlock()
	text := strings.Join(lines, "\n")
	if strings.Contains(text, "vpn.invalid") || strings.Contains(text, resolver.LocalAddr().String()) {
		t.Fatalf("the logs name the logical server or its resolver:\n%s", text)
	}
	for _, line := range []string{"dialing mKCP to udp:", "dialing to udp:"} {
		if !strings.Contains(text, line+ordinary.LocalAddr().String()) {
			t.Fatalf("the logs leave out %q of the ordinary server:\n%s", line, text)
		}
	}
}
