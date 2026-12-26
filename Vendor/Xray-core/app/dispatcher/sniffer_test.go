package dispatcher

import (
	"context"
	"crypto/tls"
	gonet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/pipe"
)

// A short first payload that no sniffer can match waited 200 ms for more data, which
// delayed every connection of protocols that start with a few bytes.
func TestShortPayloadsThatMatchNoProtocolEndSniffingAtOnce(t *testing.T) {
	for _, payload := range []string{"!", "PING\r\n", "\x00\x01"} {
		if _, err := (&Sniffer{sniffer: contentSniffers()}).Sniff(context.Background(), []byte(payload), net.Network_TCP); err != errUnknownContent {
			t.Errorf("%q: %v, want %v", payload, err, errUnknownContent)
		}
	}
	for _, payload := range []string{"\x00\x01", "\x40\x00"} {
		if _, err := (&Sniffer{sniffer: contentSniffers()}).Sniff(context.Background(), []byte(payload), net.Network_UDP); err != errUnknownContent {
			t.Errorf("UDP %q: %v, want %v", payload, err, errUnknownContent)
		}
	}
	// A prefix that can still become a request or handshake keeps waiting.
	for _, payload := range []string{"GE", "OPTIO", "\x16\x03", "\x13Bit"} {
		if _, err := (&Sniffer{sniffer: contentSniffers()}).Sniff(context.Background(), []byte(payload), net.Network_TCP); err != common.ErrNoClue {
			t.Errorf("%q: %v, want %v", payload, err, common.ErrNoClue)
		}
	}
	result, err := (&Sniffer{sniffer: contentSniffers()}).Sniff(context.Background(), []byte("get / HTTP/1.1\r\nHost: example.com\r\n\r\n"), net.Network_TCP)
	if err != nil || result.Domain() != "example.com" {
		t.Errorf("HTTP request sniffed as %v, %v", result, err)
	}
	result, err = (&Sniffer{sniffer: contentSniffers()}).Sniff(context.Background(), []byte("\x13BitTorrent protocol\x00"), net.Network_TCP)
	if err != nil || result.Protocol() != "bittorrent" {
		t.Errorf("BitTorrent handshake sniffed as %v, %v", result, err)
	}
}

// A client of a server-first protocol sends nothing, so sniffing it waited the full 200 ms
// before the outbound was even dialed, and the server's greeting with it.
func TestServerFirstPortsSkipTheSniffWait(t *testing.T) {
	instance, err := core.New(&core.Config{})
	common.Must(err)
	ctx := context.WithValue(context.Background(), core.XrayKey(1), instance)
	for _, c := range []struct {
		dest net.Destination
		wait bool
	}{
		{net.TCPDestination(net.LocalHostIP, 25), false},
		{net.TCPDestination(net.LocalHostIP, 3306), false},
		{net.TCPDestination(net.LocalHostIP, 443), true},
		{net.UDPDestination(net.LocalHostIP, 25), true},
	} {
		reader, writer := pipe.New(pipe.WithoutSizeLimit())
		start := time.Now()
		_, err := sniffer(ctx, &cachedReader{reader: reader}, false, c.dest)
		waited := time.Since(start) >= 150*time.Millisecond
		writer.Close()
		if err == nil || waited != c.wait {
			t.Errorf("%v: waited %v (want %v), err %v", c.dest, waited, c.wait, err)
		}
	}
}

// Elarni: a client that stays silent through the whole sniff window (a server-first protocol on a port
// outside the list) is marked, so its outbound sends the request at once instead of waiting another
// 100-500 ms for bytes that only come after the server's greeting.
func TestSilentClientsAreMarkedAfterTheSniffWait(t *testing.T) {
	instance, err := core.New(&core.Config{})
	common.Must(err)
	for _, c := range []struct {
		name    string
		dest    net.Destination
		payload string
		silent  bool
	}{
		{"silent TCP client", net.TCPDestination(net.LocalHostIP, 2525), "", true},
		{"client that sent bytes", net.TCPDestination(net.LocalHostIP, 2525), "PING\r\n", false},
		{"client that sent a partial request", net.TCPDestination(net.LocalHostIP, 80), "GE", false},
		{"silent UDP client", net.UDPDestination(net.LocalHostIP, 2525), "", false},
	} {
		content := &session.Content{}
		ctx := session.ContextWithContent(context.WithValue(context.Background(), core.XrayKey(1), instance), content)
		reader, writer := pipe.New(pipe.WithoutSizeLimit())
		if c.payload != "" {
			common.Must(writer.WriteMultiBuffer(buf.MergeBytes(nil, []byte(c.payload))))
		}
		sniffer(ctx, &cachedReader{reader: reader}, false, c.dest)
		writer.Close()
		if content.ClientSilent != c.silent {
			t.Errorf("%s: ClientSilent %v, want %v", c.name, content.ClientSilent, c.silent)
		}
	}
}

// A ClientHello with post-quantum key shares arrives in three or more segments on a small MSS. Two
// reads ended sniffing, so its domain rule was skipped and the flow went by address.
func TestClientHelloInSeveralSegmentsIsSniffed(t *testing.T) {
	client, server := gonet.Pipe()
	go tls.Client(client, &tls.Config{ServerName: "split.example.com", InsecureSkipVerify: true}).Handshake()
	hello := make([]byte, 16384)
	n, err := server.Read(hello)
	common.Must(err)
	hello = hello[:n]
	client.Close()
	server.Close()

	instance, err := core.New(&core.Config{})
	common.Must(err)
	ctx := context.WithValue(context.Background(), core.XrayKey(1), instance)
	reader, writer := pipe.New(pipe.WithoutSizeLimit())
	go func() {
		for _, part := range [][]byte{hello[:40], hello[40:300], hello[300:700], hello[700:]} {
			common.Must(writer.WriteMultiBuffer(buf.MergeBytes(nil, part)))
			time.Sleep(10 * time.Millisecond)
		}
	}()
	result, err := sniffer(ctx, &cachedReader{reader: reader}, false, net.TCPDestination(net.LocalHostIP, 443))
	writer.Close()
	if err != nil || result.Domain() != "split.example.com" {
		t.Fatalf("a %d-byte ClientHello in four segments sniffed as %v, %v", len(hello), result, err)
	}

	// A record that is not a ClientHello does not hold a connection: its first byte tells.
	if _, err := (&Sniffer{sniffer: contentSniffers()}).Sniff(context.Background(), []byte("\x16\x03\x03\x40\x00\x02"), net.Network_TCP); err != errUnknownContent {
		t.Errorf("a partial ServerHello: %v, want %v", err, errUnknownContent)
	}
}
