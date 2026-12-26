package xmc

import (
	"bytes"
	"context"
	"io"
	stdnet "net"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/transport/internet"
)

// chained is a connection that goes through another outbound ("dialerProxy"), as the dialer makes it, and what that
// outbound reads of it and writes to it. Such a connection takes deadlines and does not keep them.
func chained() (stdnet.Conn, *pipe.Reader, *pipe.Writer) {
	upReader, upWriter := pipe.New(pipe.WithSizeLimit(0))
	downReader, downWriter := pipe.New(pipe.WithSizeLimit(0))
	return cnc.NewConnection(cnc.ConnectionInputMulti(upWriter), cnc.ConnectionOutputMulti(downReader)), upReader, downWriter
}

func within(t *testing.T, limit time.Duration, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(limit):
		t.Fatal(what)
	}
}

// proxying is the client's end of a connection whose login is over.
func proxying(t *testing.T, c stdnet.Conn) *clientConn {
	t.Helper()
	conn, err := newClientConn(context.Background(), context.Background(), c, latestProtocolVersion, []loginProfile{{}}, "", []byte{1}, "", nil, nil, DefaultDataChannel, DefaultPaddingChannel)
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.startProxy(0); err != nil {
		t.Fatal(err)
	}
	return conn
}

// A close waits for the last data to go out, but not for an outbound under the connection that reads nothing any more:
// the failover closes its connections one after the other.
func TestCloseDoesNotWaitForAStalledOutboundBelow(t *testing.T) {
	previous := closeFlushTimeout
	closeFlushTimeout = 50 * time.Millisecond
	t.Cleanup(func() { closeFlushTimeout = previous })
	below, next, _ := chained()
	defer next.Interrupt()
	conn := proxying(t, below)
	// The first tick fills the connection, the next one waits for room in it.
	within(t, 5*time.Second, "the ticks did not start", func() {
		for conn.packet.writeMu.TryLock() {
			conn.packet.writeMu.Unlock()
			time.Sleep(time.Millisecond)
		}
		time.Sleep(4 * tickInterval)
	})
	if conn.packet.writeMu.TryLock() {
		t.Fatal("no tick waits for the outbound below")
	}
	if _, err := conn.Write([]byte("last")); err != nil {
		t.Fatal(err)
	}
	within(t, 5*time.Second, "Close waits for the outbound below", func() { conn.Close() })
	within(t, 5*time.Second, "the tick still waits", func() { conn.packet.writeMu.Lock() })
}

func TestCloseSendsTheLastData(t *testing.T) {
	below, next, _ := chained()
	conn := proxying(t, below)
	sent := bytes.Repeat([]byte("last"), 64<<10)
	if _, err := conn.Write(sent); err != nil {
		t.Fatal(err)
	}
	var got []byte
	read := make(chan struct{})
	go func() {
		defer close(read)
		peer := newTickStream(&buf.BufferedReader{Reader: next}, io.Discard, false, latestProtocolVersion.configuration, DefaultDataChannel, DefaultPaddingChannel)
		defer peer.Stop()
		got, _ = io.ReadAll(peer)
	}()
	within(t, 5*time.Second, "Close did not return", func() { conn.Close() })
	<-read
	if !bytes.Equal(got, sent) {
		t.Errorf("%d of %d bytes arrived", len(got), len(sent))
	}
}

// The question for the server's version ends in time also where another outbound carries it.
func TestTheVersionProbeGivesUpOnAnOutboundBelowThatStaysSilent(t *testing.T) {
	previous := protocolProbeTimeout
	protocolProbeTimeout = 50 * time.Millisecond
	t.Cleanup(func() { protocolProbeTimeout = previous })
	below, next, _ := chained()
	defer next.Interrupt()
	target := net.TCPDestination(net.DomainAddress("mc.example"), 25565)
	dialer := &internet.MaskDialer{DialTCP: func(context.Context, net.Destination) (net.Conn, error) { return below, nil }}
	within(t, 5*time.Second, "the probe still waits", func() {
		if _, _, err := probeProtocolVersion(context.Background(), &target, "", dialer); err == nil || !strings.Contains(err.Error(), "status probe") {
			t.Errorf("the probe ended with %v", err)
		}
	})
}
