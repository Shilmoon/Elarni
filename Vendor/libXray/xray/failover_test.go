package xray

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/libxray/nodep"
	"github.com/xtls/xray-core/app/dispatcher"
	appdns "github.com/xtls/xray-core/app/dns"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	featuredns "github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/infra/conf"
	proxydns "github.com/xtls/xray-core/proxy/dns"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/pipe"
	"golang.org/x/net/proxy"
)

// failoverServer stands for a server and the internet behind it: the outbound that names it sends
// every connection here. A connection that begins with "HOLD" stays open and echoes each line
// but "nop", which it takes without an answer, as an upload is taken, and "big", which it answers
// with a long line; any other is one HTTP request, answered with the server's name, or at "/big"
// with a body a transfer check passes on, or at "/drop" with the end of the connection. A
// connection that begins with a TLS hello is taken and never answered.
type failoverServer struct {
	name    string
	address string
	// silent: it takes connections and sends nothing, on the open ones too.
	silent atomic.Bool
	// frozen is how many bytes a connection gets before nothing more comes on it, as on a path
	// that lets the first packets of each connection through and drops the rest; 0 for no limit.
	frozen atomic.Int64
	// slow is how long "/slow" waits before its answer.
	slow time.Duration
	// unavailable: "/big" is answered with a 503, which says nothing about a transfer.
	unavailable atomic.Bool
	// tls, when set, serves a connection that begins with a TLS hello as one more connection.
	tls *tls.Config
	// fake: "/204" is answered with a 200, as a captive portal answers.
	fake atomic.Bool
	// answers, when above 0, is how many more "/204" answers come before the server goes silent.
	answers atomic.Int64
	// delay is how long a "/204" answer waits, in nanoseconds.
	delay atomic.Int64
	// downloads counts the "/big" requests it was asked.
	downloads atomic.Int64
	// lost, when set, is the query of the one "/big" page it answers with a 503, as a page that is
	// down for this server.
	lost atomic.Pointer[string]
	// hung, when set, is the query of the one "/big" page it takes and never answers.
	hung atomic.Pointer[string]

	// accepted counts the connections it took, and left those of them that began with a TLS hello
	// and were closed from the other end.
	accepted atomic.Int64
	left     atomic.Int64

	mu       sync.Mutex
	listener net.Listener
	open     []net.Conn
	// When each connection came.
	arrivals []time.Time
}

func (s *failoverServer) arrived() []time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]time.Time(nil), s.arrivals...)
}

func newFailoverServer(t *testing.T, name string) *failoverServer {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return serveFailover(t, name, listener)
}

func serveFailover(t *testing.T, name string, listener net.Listener) *failoverServer {
	server := &failoverServer{name: name, address: listener.Addr().String()}
	server.serve(listener)
	t.Cleanup(server.stop)
	return server
}

// newFailoverServerWithUDP is newFailoverServer and a UDP socket at its address. The system picks a port for one
// protocol without a look at the other: any process may hold it there, and Windows, which hands ports out one after
// the other, reserves them for UDP in blocks of 100. So the two take turns to pick the port.
func newFailoverServerWithUDP(t *testing.T, name string) (*failoverServer, net.PacketConn) {
	t.Helper()
	const free = "127.0.0.1:0"
	var err error
	for try := range 64 {
		var listener net.Listener
		var socket net.PacketConn
		if try%2 == 0 {
			if listener, err = net.Listen("tcp", free); err != nil {
				t.Fatal(err)
			}
			if socket, err = net.ListenPacket("udp4", listener.Addr().String()); err != nil {
				_ = listener.Close()
				continue
			}
		} else {
			if socket, err = net.ListenPacket("udp4", free); err != nil {
				t.Fatal(err)
			}
			if listener, err = net.Listen("tcp", socket.LocalAddr().String()); err != nil {
				_ = socket.Close()
				continue
			}
		}
		t.Cleanup(func() { _ = socket.Close() })
		return serveFailover(t, name, listener), socket
	}
	t.Fatalf("no port is free for both TCP and UDP: %v", err)
	return nil, nil
}

func (s *failoverServer) serve(listener net.Listener) {
	s.mu.Lock()
	s.listener = listener
	s.mu.Unlock()
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			s.accepted.Add(1)
			s.mu.Lock()
			s.arrivals = append(s.arrivals, time.Now())
			s.open = append(s.open, connection)
			s.mu.Unlock()
			go s.answer(connection)
		}
	}()
}

// refuse closes the listener: a new connection is refused, the open ones stay.
func (s *failoverServer) refuse() {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.listener.Close()
}

// accept listens again at the same address.
func (s *failoverServer) accept(t *testing.T) {
	t.Helper()
	listener, err := net.Listen("tcp", s.address)
	if err != nil {
		t.Fatal(err)
	}
	s.serve(listener)
}

func (s *failoverServer) stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.listener.Close()
	for _, connection := range s.open {
		_ = connection.Close()
	}
}

// failoverBody is the size of "/big": above what the tests' transfer checks pass on.
const failoverBody = 32000

func (s *failoverServer) answer(connection net.Conn) {
	// send writes what the connection may still get and reports whether that was all of it.
	sent := int64(0)
	send := func(data string) bool {
		if s.silent.Load() {
			return false
		}
		whole := true
		if limit := s.frozen.Load(); limit > 0 && sent+int64(len(data)) > limit {
			data, whole = data[:max(limit-sent, 0)], false
		}
		sent += int64(len(data))
		_, _ = connection.Write([]byte(data))
		return whole
	}
	reader := bufio.NewReader(connection)
	first, err := reader.Peek(4)
	if err != nil {
		return
	}
	if first[0] == 0x16 && s.tls != nil && !s.silent.Load() {
		s.answer(tls.Server(&peekedConn{Conn: connection, reader: reader}, s.tls))
		return
	}
	if first[0] == 0x16 {
		_, _ = io.Copy(io.Discard, reader)
		s.left.Add(1)
		return
	}
	if string(first) == "HOLD" {
		_, _ = reader.ReadString('\n')
		if !send("ready " + s.name + "\n") {
			return
		}
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			switch line {
			case "nop\n":
			case "big\n":
				send(strings.Repeat("x", 1000) + "\n")
			default:
				send(line)
			}
		}
	}
	request, err := http.ReadRequest(reader)
	if err != nil {
		return
	}
	if request.URL.Path == "/slow" {
		time.Sleep(s.slow)
	}
	if request.URL.Path == "/drop" {
		_ = connection.Close()
		return
	}
	if request.URL.Path == "/204" {
		if s.answers.Load() > 0 && s.answers.Add(-1) == 0 {
			s.silent.Store(true)
		}
		time.Sleep(time.Duration(s.delay.Load()))
		if s.fake.Load() {
			send("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
		} else {
			send("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
		}
		_ = connection.Close()
		return
	}
	body := s.name
	if request.URL.Path == "/big" {
		s.downloads.Add(1)
		if hung := s.hung.Load(); hung != nil && *hung == request.URL.RawQuery {
			_, _ = io.Copy(io.Discard, reader)
			return
		}
		if lost := s.lost.Load(); s.unavailable.Load() || lost != nil && *lost == request.URL.RawQuery {
			send("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			_ = connection.Close()
			return
		}
		body = strings.Repeat("x", failoverBody)
	}
	// A connection that did not get all of its answer stays open, and silent.
	if send(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)) {
		_ = connection.Close()
	}
}

// peekedConn reads what a reader already took from the connection first.
type peekedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *peekedConn) Read(buffer []byte) (int, error) { return c.reader.Read(buffer) }

// failoverCore is a running core whose SOCKS listener sends "direct.test" to its own outbound,
// "looped.test" through a loopback outbound back to the router, as the app's routing profiles do,
// and everything else to the failover balancer, whose first member is the server a.
type failoverCore struct {
	t          *testing.T
	port       int
	a, b, side *failoverServer
}

func (c *failoverCore) config(extraRule string) string {
	outbound := func(tag string, server *failoverServer) any {
		return map[string]any{"tag": tag, "protocol": "freedom", "settings": map[string]any{"redirect": server.address}}
	}
	rules := []any{
		map[string]any{"type": "field", "inboundTag": []string{"in"}, "domain": []string{"full:direct.test"}, "outboundTag": "direct"},
		map[string]any{"type": "field", "inboundTag": []string{"in"}, "domain": []string{"full:looped.test"}, "outboundTag": "elarni-proxy"},
	}
	if extraRule != "" {
		rules = append(rules, map[string]any{"type": "field", "inboundTag": []string{"in"}, "domain": []string{"full:" + extraRule},
			"outboundTag": "direct", "ruleTag": "elarni-per-app-listed-0"})
	}
	rules = append(rules, map[string]any{"type": "field", "network": "tcp,udp", "balancerTag": "elarni-failover"})
	raw, err := json.Marshal(map[string]any{
		"log": map[string]any{"loglevel": "none"},
		// As the app's configurations have it: a connection ends with its app.
		"policy": map[string]any{"levels": map[string]any{"0": map[string]any{"downlinkOnly": 0}}},
		"inbounds": []any{map[string]any{"tag": "in", "listen": "127.0.0.1", "port": c.port, "protocol": "socks",
			"settings": map[string]any{"auth": "noauth"}}},
		"outbounds": []any{outbound("a", c.a), outbound("b", c.b), outbound("direct", c.side),
			map[string]any{"tag": "elarni-proxy", "protocol": "loopback", "settings": map[string]any{"inboundTag": "elarni-provider"}}},
		"routing": map[string]any{"domainStrategy": "AsIs", "rules": rules,
			"balancers": []any{map[string]any{"tag": "elarni-failover", "selector": []string{"elarni-exact:a"}}}},
	})
	if err != nil {
		c.t.Fatal(err)
	}
	return string(raw)
}

// testFailoverTimings are the selector's timings for a test: the production ones are seconds.
// idle and the scheduled transfer checks are far off unless the test is about them.
func testFailoverTimings() failoverTimings {
	return failoverTimings{
		tick:            10 * time.Millisecond,
		stall:           300 * time.Millisecond,
		probe:           300 * time.Millisecond,
		hedge:           100 * time.Millisecond,
		idle:            time.Hour,
		gap:             50 * time.Millisecond,
		cooldown:        400 * time.Millisecond,
		revisit:         time.Hour,
		lookupWait:      50 * time.Millisecond,
		lookupHold:      time.Second,
		retries:         []time.Duration{50 * time.Millisecond, 100 * time.Millisecond},
		transferDelay:   time.Hour,
		transferEvery:   time.Hour,
		transferRecheck: 50 * time.Millisecond,
		suspect:         200 * time.Millisecond,
		transfer:        nodep.TransferLimits{Total: time.Second, Idle: 150 * time.Millisecond, Pass: failoverBody / 2},
	}
}

// newFailoverCore starts the core and its servers; start then starts the selector.
func newFailoverCore(t *testing.T) *failoverCore {
	t.Helper()
	c := &failoverCore{t: t, port: freePort(t), a: newFailoverServer(t, "a"), b: newFailoverServer(t, "b"), side: newFailoverServer(t, "side")}
	if err := RunXrayFromJSON(c.config("")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = StopXray() })
	return c
}

// start starts the selector, with transfer checks when transfers is set. It probes with pages,
// or with one page when none is named.
func (c *failoverCore) start(timings failoverTimings, transfers bool, pages ...string) {
	c.t.Helper()
	spec := FailoverSpec{Balancer: "elarni-failover", Members: []string{"a", "b"}, Targets: []FailoverTarget{{URL: "http://probe.test/"}}}
	if len(pages) != 0 {
		spec.Targets = nil
		for _, page := range pages {
			spec.Targets = append(spec.Targets, FailoverTarget{URL: page})
		}
	}
	if transfers {
		spec.Transfers = []FailoverTarget{{URL: "http://probe.test/big"}}
	}
	if err := startFailover(spec, timings); err != nil {
		c.t.Fatal(err)
	}
}

func startFailoverCore(t *testing.T, timings failoverTimings) *failoverCore {
	t.Helper()
	c := newFailoverCore(t)
	c.start(timings, false)
	return c
}

func (c *failoverCore) dial(host string) (net.Conn, error) {
	dialer, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", c.port), nil, &net.Dialer{Timeout: 5 * time.Second})
	if err != nil {
		c.t.Fatal(err)
	}
	return dialer.Dial("tcp", host+":80")
}

// fetch is the name of the server that answered a request for host, or the error's text.
func (c *failoverCore) fetch(host, path string, timeout time.Duration) string {
	connection, err := c.dial(host)
	if err != nil {
		return "dial: " + err.Error()
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(timeout))
	if _, err := fmt.Fprintf(connection, "GET %s HTTP/1.1\r\nHost: %s\r\n\r\n", path, host); err != nil {
		return "write: " + err.Error()
	}
	response, err := http.ReadResponse(bufio.NewReader(connection), nil)
	if err != nil {
		return "read: " + err.Error()
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	return string(body)
}

// held is a connection that stays open through the core and echoes lines.
type held struct {
	t          *testing.T
	connection net.Conn
	reader     *bufio.Reader
	server     string
}

func (c *failoverCore) hold(host string) *held {
	c.t.Helper()
	connection, err := c.dial(host)
	if err != nil {
		c.t.Fatal(err)
	}
	c.t.Cleanup(func() { _ = connection.Close() })
	h := &held{t: c.t, connection: connection, reader: bufio.NewReader(connection)}
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := connection.Write([]byte("HOLD\n")); err != nil {
		c.t.Fatal(err)
	}
	line, err := h.reader.ReadString('\n')
	if err != nil {
		c.t.Fatalf("held connection to %s: %v", host, err)
	}
	h.server = strings.TrimSpace(strings.TrimPrefix(line, "ready "))
	return h
}

// echoes reports whether the connection still carries data both ways.
func (h *held) echoes() bool {
	_ = h.connection.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := h.connection.Write([]byte("ping\n")); err != nil {
		return false
	}
	line, err := h.reader.ReadString('\n')
	return err == nil && line == "ping\n"
}

// uploads sends lines the server takes without an answer, until stop is closed.
func (h *held) uploads(stop <-chan struct{}) {
	for {
		select {
		case <-stop:
			return
		case <-time.After(10 * time.Millisecond):
			_ = h.connection.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := h.connection.Write([]byte("nop\n")); err != nil {
				return
			}
		}
	}
}

// ended waits for the core to end the connection, long before the deadline of the read would.
func (h *held) ended() {
	h.t.Helper()
	_ = h.connection.SetDeadline(time.Now().Add(10 * time.Second))
	started := time.Now()
	if _, err := h.reader.ReadString('\n'); err == nil {
		h.t.Fatal("the held connection got data instead of its end")
	} else if time.Since(started) > 8*time.Second {
		h.t.Fatalf("the held connection was not ended: %v", err)
	}
}

func waitFailover(t *testing.T, what string, reached func(FailoverStatus) bool) FailoverStatus {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		status, running := ReadFailover()
		if running && reached(status) {
			return status
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: failover is %+v", what, status)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func runningCore() any {
	coreServerMu.Lock()
	defer coreServerMu.Unlock()
	return coreServer
}

// A server that stops answering is left for the next one that answers, by the traffic that waits
// for it: the core, its listener and the connections that go elsewhere stay as they are, the
// connections that waited for the silent server end, and new ones go through the next server.
func TestFailoverLeavesAServerThatStoppedAnswering(t *testing.T) {
	c := startFailoverCore(t, testFailoverTimings())
	core := runningCore()
	if answer := c.fetch("site.test", "/", 5*time.Second); answer != "a" {
		t.Fatalf("before the fault: %q", answer)
	}
	direct, through, looped := c.hold("direct.test"), c.hold("site.test"), c.hold("looped.test")
	if direct.server != "side" || through.server != "a" || looped.server != "a" {
		t.Fatalf("held connections go through %q, %q and %q", direct.server, through.server, looped.server)
	}

	c.a.silent.Store(true)
	started := time.Now()
	// The request that meets the silent server is the evidence; it is lost with the server.
	go c.fetch("site.test", "/", 2*time.Second)
	status := waitFailover(t, "after the server went silent", func(status FailoverStatus) bool { return status.Active == "b" })
	if took := time.Since(started); took > 5*time.Second {
		t.Fatalf("the switch took %v", took)
	}
	if status.Switches != 1 {
		t.Fatalf("switches: %d", status.Switches)
	}
	if answer := c.fetch("site.test", "/", 5*time.Second); answer != "b" {
		t.Fatalf("after the switch: %q", answer)
	}
	if answer := c.fetch("looped.test", "/", 5*time.Second); answer != "b" {
		t.Fatalf("through the loopback after the switch: %q", answer)
	}
	through.ended()
	looped.ended()
	if !direct.echoes() {
		t.Fatal("the switch ended a connection that did not go through the server")
	}
	if runningCore() != core {
		t.Fatal("the core was started again")
	}
}

// An app that gives up on its requests sooner than a wait counts leaves no connection that waits;
// the wait it gave up is the evidence.
func TestFailoverLeavesAServerWhoseRequestsWereGivenUp(t *testing.T) {
	timings := testFailoverTimings()
	c := startFailoverCore(t, timings)
	c.a.silent.Store(true)
	if answer := c.fetch("site.test", "/", timings.stall*2/3); answer == "a" || answer == "b" {
		t.Fatalf("the request to the silent server was answered by %q", answer)
	}
	waitFailover(t, "after the request was given up", func(status FailoverStatus) bool { return status.Active == "b" })
}

// A connection that closes right after its last bytes, as every connection does when its app is
// done with it, waited for nothing: no probe follows.
func TestFailoverTakesAClosedConnectionForNoEvidence(t *testing.T) {
	timings := testFailoverTimings()
	c := startFailoverCore(t, timings)
	through := c.hold("site.test")
	if _, err := through.connection.Write([]byte("nop\n")); err != nil {
		t.Fatal(err)
	}
	_ = through.connection.Close()
	time.Sleep(3 * timings.stall)
	if status, _ := ReadFailover(); status.Checks != 0 || status.Active != "a" {
		t.Fatalf("after a connection closed: %+v", status)
	}
}

// A server that refuses new connections is left at once, and the connections it still carries
// stay: only a server that sends nothing at all has its connections ended.
func TestFailoverLeavesAServerThatRefusesAndKeepsItsWorkingConnections(t *testing.T) {
	c := startFailoverCore(t, testFailoverTimings())
	through := c.hold("site.test")
	// Traffic on the open connection, as an app's download would be.
	stop, stopped := make(chan struct{}), make(chan bool, 1)
	go func() {
		for {
			select {
			case <-stop:
				stopped <- true
				return
			default:
			}
			if !through.echoes() {
				stopped <- false
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()

	c.a.refuse()
	if answer := c.fetch("site.test", "/", 2*time.Second); answer == "a" || answer == "b" {
		t.Fatalf("the refused request was answered by %q", answer)
	}
	waitFailover(t, "after the server refused", func(status FailoverStatus) bool { return status.Active == "b" })
	if answer := c.fetch("site.test", "/", 5*time.Second); answer != "b" {
		t.Fatalf("after the switch: %q", answer)
	}
	// Past the switch, with the selector's next rounds behind.
	time.Sleep(200 * time.Millisecond)
	close(stop)
	if !<-stopped {
		t.Fatal("the switch ended a connection the server still carried")
	}
}

// A server that refuses new connections says nothing against the ones it has: one that is idle
// when the server is left, as an SSH session or a connection that waits for a push is, stays.
func TestFailoverKeepsTheIdleConnectionsOfAServerThatRefuses(t *testing.T) {
	timings := testFailoverTimings()
	c := startFailoverCore(t, timings)
	idle := c.hold("site.test")
	c.a.refuse()
	if answer := c.fetch("site.test", "/", 2*time.Second); answer == "a" || answer == "b" {
		t.Fatalf("the refused request was answered by %q", answer)
	}
	waitFailover(t, "after the server refused", func(status FailoverStatus) bool { return status.Active == "b" })
	// Past the time a server that went silent has everything through it ended after.
	time.Sleep(3 * timings.stall)
	if !idle.echoes() {
		t.Fatal("the switch ended an idle connection the server still carried")
	}
}

// A site that is slow to answer behind a server that works is no fault of the server: its probe
// passes, the server stays, and the slow request gets its answer.
func TestFailoverKeepsAServerWhoseSiteIsSlow(t *testing.T) {
	timings := testFailoverTimings()
	c := startFailoverCore(t, timings)
	c.a.slow = 3 * timings.stall
	if answer := c.fetch("site.test", "/slow", 5*time.Second); answer != "a" {
		t.Fatalf("the slow request: %q", answer)
	}
	status, _ := ReadFailover()
	if status.Active != "a" || status.Switches != 0 {
		t.Fatalf("after a slow site: %+v", status)
	}
}

// A connection that waits long for its answer behind a server that works is probed for once: its
// probe passed, and its wait says nothing new. An upload is such a connection for as long as it
// lasts. With transfer checks the probe that passed is followed by one of them, which passes too.
func TestFailoverProbesOnceForAConnectionThatWaitsLong(t *testing.T) {
	timings := testFailoverTimings()
	timings.stall = 50 * time.Millisecond
	c := newFailoverCore(t)
	c.start(timings, true)
	through := c.hold("site.test")
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		through.uploads(stop)
		close(done)
	}()
	time.Sleep(600 * time.Millisecond)
	status, _ := ReadFailover()
	if status.Active != "a" || status.Switches != 0 || status.Checks != 1 || status.Transfers != 1 {
		t.Fatalf("during the upload: %+v", status)
	}
	if !through.echoes() {
		t.Fatal("the upload's connection was ended")
	}
	c.a.silent.Store(true)
	waitFailover(t, "after the server went silent", func(status FailoverStatus) bool { return status.Active == "b" })
	close(stop)
	<-done
}

// Connections that wait one after another, while the server answers others, are each a reason to
// probe; the probes that pass come further and further apart, since each is a new connection to
// the server, and so do the transfer checks that follow them.
func TestFailoverProbesLessWhileConnectionsKeepWaiting(t *testing.T) {
	timings := testFailoverTimings()
	timings.stall, timings.gap = 50*time.Millisecond, 100*time.Millisecond
	c := newFailoverCore(t)
	c.start(timings, true)
	stop := make(chan struct{})
	defer close(stop)
	// Each of them hears the server at its start, and then waits.
	deadline := time.Now().Add(1200 * time.Millisecond)
	for time.Now().Before(deadline) {
		go c.hold("site.test").uploads(stop)
		time.Sleep(30 * time.Millisecond)
	}
	// Probes 100 ms apart would be about eleven by now; 100, 200, 400 ms apart they are four.
	// Transfer checks 200, 400 ms apart are three.
	status, _ := ReadFailover()
	if status.Active != "a" || status.Switches != 0 || status.Checks < 2 || status.Checks > 6 ||
		status.Transfers < 1 || status.Transfers > 4 {
		t.Fatalf("while connections kept waiting: %+v", status)
	}
}

// A server that is not in use and has not failed keeps the connections it carries, also one that
// waits long for its answer: nothing was held against the server.
func TestFailoverKeepsTheConnectionsOfAServerThatDidNotFail(t *testing.T) {
	timings := testFailoverTimings()
	c := startFailoverCore(t, timings)
	through := c.hold("site.test")
	c.a.refuse()
	_ = c.fetch("site.test", "/", 2*time.Second)
	waitFailover(t, "after the server refused", func(status FailoverStatus) bool { return status.Active == "b" })
	c.a.accept(t)
	// The network changed: what the server failed before is forgotten.
	FailoverNetworkChanged()
	waitFailover(t, "after the network changed", func(status FailoverStatus) bool {
		return status.Active == "b" && status.Members[0].State == "standby"
	})
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		through.uploads(stop)
		close(done)
	}()
	time.Sleep(3 * timings.stall)
	close(stop)
	<-done
	if !through.echoes() {
		t.Fatal("a connection through a server that did not fail was ended")
	}
}

// A server that failed and then goes silent on the connections it kept has them ended.
func TestFailoverEndsTheKeptConnectionsOfAFailedServerThatGoesSilent(t *testing.T) {
	c := startFailoverCore(t, testFailoverTimings())
	through := c.hold("site.test")
	c.a.refuse()
	_ = c.fetch("site.test", "/", 2*time.Second)
	waitFailover(t, "after the server refused", func(status FailoverStatus) bool { return status.Active == "b" })
	if !through.echoes() {
		t.Fatal("the switch ended a connection the server still carried")
	}
	c.a.silent.Store(true)
	stop := make(chan struct{})
	defer close(stop)
	go through.uploads(stop)
	through.ended()
}

// A path that lets the first packets of each connection through and drops the rest answers every
// small probe. A connection that waits on such a server is the reason to check a transfer through
// it, and a transfer that stalls too is the server's failure: the next server takes the traffic,
// and the connections that hang end.
func TestFailoverLeavesAServerWhoseConnectionsFreeze(t *testing.T) {
	c := newFailoverCore(t)
	c.start(testFailoverTimings(), true)
	c.a.frozen.Store(200)
	frozen, idle := c.hold("site.test"), c.hold("site.test")
	// The long line ends inside the connection's budget; the app then asks again, in vain.
	if _, err := frozen.connection.Write([]byte("big\n")); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	defer close(stop)
	go frozen.uploads(stop)
	status := waitFailover(t, "after the server's connections froze", func(status FailoverStatus) bool { return status.Active == "b" })
	if status.Members[0].State != "failed" || status.Members[0].Reason != "stalled" || status.Transfers == 0 {
		t.Fatalf("after the switch: %+v", status)
	}
	if answer := c.fetch("site.test", "/", 5*time.Second); answer != "b" {
		t.Fatalf("after the switch: %q", answer)
	}
	frozen.ended()
	// A server that freezes its connections keeps only the ones that still get bytes.
	idle.ended()
}

// The first transfer check comes soon after the start, with or without traffic, and one that
// stalls is checked again before the server is left.
func TestFailoverChecksTransfersSoonAfterTheStart(t *testing.T) {
	timings := testFailoverTimings()
	timings.transferDelay = 50 * time.Millisecond
	c := newFailoverCore(t)
	c.a.frozen.Store(200)
	c.start(timings, true)
	status := waitFailover(t, "after two transfers stalled", func(status FailoverStatus) bool { return status.Active == "b" })
	if status.Members[0].Reason != "stalled" || status.Transfers != 2 {
		t.Fatalf("after the switch: %+v", status)
	}
}

// The scheduled transfer checks go on only while the server is used: a download nobody needs is
// not made for a server that carries nothing.
func TestFailoverChecksTransfersAgainOnlyWhileTheServerIsUsed(t *testing.T) {
	timings := testFailoverTimings()
	timings.transferDelay, timings.transferEvery = 20*time.Millisecond, 100*time.Millisecond
	c := newFailoverCore(t)
	c.start(timings, true)
	waitFailover(t, "after the first transfer check", func(status FailoverStatus) bool { return status.Transfers == 1 })
	time.Sleep(400 * time.Millisecond)
	if status, _ := ReadFailover(); status.Transfers != 1 {
		t.Fatalf("with no traffic: %+v", status)
	}
	if answer := c.fetch("site.test", "/", 5*time.Second); answer != "a" {
		t.Fatalf("the request: %q", answer)
	}
	waitFailover(t, "after traffic", func(status FailoverStatus) bool { return status.Transfers == 2 })
}

// A backup must pass a transfer check too before it takes the traffic; one that freezes is
// skipped like one that does not answer.
func TestFailoverSkipsABackupWhoseTransfersFreeze(t *testing.T) {
	c := newFailoverCore(t)
	c.b.frozen.Store(200)
	c.start(testFailoverTimings(), true)
	c.a.refuse()
	_ = c.fetch("site.test", "/", 2*time.Second)
	status := waitFailover(t, "with a backup that freezes", func(status FailoverStatus) bool { return status.Exhausted })
	if status.Active != "a" || status.Members[1].Reason != "stalled" {
		t.Fatalf("with a backup that freezes: %+v", status)
	}
	c.b.frozen.Store(0)
	waitFailover(t, "after the backup stopped freezing", func(status FailoverStatus) bool {
		return status.Active == "b" && !status.Exhausted
	})
}

// With no other server, one that froze is kept, and it counts as working again only when a
// transfer passes: its small probes passed all along.
func TestFailoverKeepsAFrozenServerFailedUntilATransferPasses(t *testing.T) {
	timings := testFailoverTimings()
	timings.transferDelay = 50 * time.Millisecond
	c := newFailoverCore(t)
	c.a.frozen.Store(200)
	c.b.silent.Store(true)
	c.start(timings, true)
	waitFailover(t, "with no server left", func(status FailoverStatus) bool { return status.Exhausted })
	// Past several rounds, each with a small probe that passes.
	time.Sleep(500 * time.Millisecond)
	if status, _ := ReadFailover(); !status.Exhausted || status.Active != "a" || status.Members[0].Reason != "stalled" {
		t.Fatalf("while the server still freezes: %+v", status)
	}
	// A transfer check that says nothing (its page is out of order) is no transfer that passed.
	c.a.unavailable.Store(true)
	c.a.frozen.Store(0)
	time.Sleep(500 * time.Millisecond)
	if status, _ := ReadFailover(); !status.Exhausted || status.Members[0].Reason != "stalled" {
		t.Fatalf("with a transfer check that says nothing: %+v", status)
	}
	c.a.unavailable.Store(false)
	status := waitFailover(t, "after the server stopped freezing", func(status FailoverStatus) bool { return !status.Exhausted })
	if status.Active != "a" || status.Members[0].State != "active" || status.Switches != 0 {
		t.Fatalf("after the server stopped freezing: %+v", status)
	}
}

// A probe's connection ends with the probe, also one whose TLS handshake still waits for the
// server: the HTTP client dials apart from its request, and would keep it.
func TestFailoverEndsAProbesConnectionWithTheProbe(t *testing.T) {
	timings := testFailoverTimings()
	timings.idle = 100 * time.Millisecond
	c := newFailoverCore(t)
	c.start(timings, false, "https://probe.test/")
	waitFailover(t, "the probe of the idle server", func(status FailoverStatus) bool { return status.Checks >= 1 && c.a.accepted.Load() >= 1 })
	deadline := time.Now().Add(2 * time.Second)
	for c.a.left.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("no probe's connection was closed: %d taken", c.a.accepted.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// The connections the selector opens to one server keep apart, whatever they are for: the next
// page of a probe whose first one failed at once, and the transfer check after the probe. A
// censor freezes a name that gets a burst of handshakes.
func TestFailoverSpacesTheConnectionsItOpens(t *testing.T) {
	timings := testFailoverTimings()
	timings.spacing = 100 * time.Millisecond
	c := newFailoverCore(t)
	c.start(timings, true, "http://probe.test/drop", "http://probe.test/")
	c.a.refuse()
	_ = c.fetch("site.test", "/", 2*time.Second)
	waitFailover(t, "after the server refused", func(status FailoverStatus) bool { return status.Active == "b" })
	arrivals := c.b.arrived()
	if len(arrivals) < 3 {
		t.Fatalf("the backup took %d connections; two pages and a transfer were asked of it", len(arrivals))
	}
	for i := 1; i < len(arrivals); i++ {
		if gap := arrivals[i].Sub(arrivals[i-1]); gap < timings.spacing/2 {
			t.Fatalf("connections %d and %d came %v apart", i, i+1, gap)
		}
	}
}

// A round that began before the network changed decides nothing: what its servers did on the old
// path says nothing about the new one, where the server in use is asked first.
func TestFailoverDropsARoundTheNetworkChangedUnder(t *testing.T) {
	timings := testFailoverTimings()
	c := newFailoverCore(t)
	c.b.slow = 200 * time.Millisecond
	c.start(timings, false, "http://probe.test/slow")
	c.a.silent.Store(true)
	if answer := c.fetch("site.test", "/", timings.stall*2/3); answer == "a" || answer == "b" {
		t.Fatalf("the request to the silent server was answered by %q", answer)
	}
	// The backup's probe is under way.
	deadline := time.Now().Add(10 * time.Second)
	for c.b.accepted.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the backup was not probed")
		}
		time.Sleep(time.Millisecond)
	}
	c.a.silent.Store(false)
	internet.SocketPathChanged()
	status := waitFailover(t, "after the network changed", func(status FailoverStatus) bool {
		return status.Checks >= 2 && status.Members[0].State == "active" && status.Members[1].State == "standby"
	})
	if status.Active != "a" || status.Switches != 0 {
		t.Fatalf("after the network changed: %+v", status)
	}
	// Past the old round's answer.
	time.Sleep(c.b.slow + 100*time.Millisecond)
	if status, _ := ReadFailover(); status.Active != "a" || status.Switches != 0 {
		t.Fatalf("the round from before the change moved the traffic: %+v", status)
	}
	if answer := c.fetch("site.test", "/", 5*time.Second); answer != "a" {
		t.Fatalf("after the network changed: %q", answer)
	}
}

// The selector opens no connection to a server as it starts: the app has checked the server it
// connects with, and every probe is one more handshake for a censor to count. A server that was
// neither heard nor probed for a while is probed then.
func TestFailoverProbesNoServerAtTheStart(t *testing.T) {
	timings := testFailoverTimings()
	timings.idle = 400 * time.Millisecond
	c := startFailoverCore(t, timings)
	time.Sleep(200 * time.Millisecond)
	if status, _ := ReadFailover(); status.Checks != 0 || c.a.accepted.Load() != 0 || c.b.accepted.Load() != 0 {
		t.Fatalf("soon after the start: %+v, %d and %d connections", status, c.a.accepted.Load(), c.b.accepted.Load())
	}
	waitFailover(t, "after a while with no traffic", func(status FailoverStatus) bool { return status.Checks == 1 })
	if c.a.accepted.Load() != 1 || c.b.accepted.Load() != 0 {
		t.Fatalf("the probe opened %d and %d connections", c.a.accepted.Load(), c.b.accepted.Load())
	}
}

// A probe asks its pages one at a time, each being a new connection to the server: the next page
// is asked when the one before it failed or has not answered for a while, and none once one
// answered.
func TestFailoverProbeAsksOnePageAtATime(t *testing.T) {
	for name, test := range map[string]struct {
		slow        time.Duration
		connections int64
	}{
		"the first page answers":      {0, 1},
		"the first page keeps silent": {250 * time.Millisecond, 2},
	} {
		t.Run(name, func(t *testing.T) {
			c := newFailoverCore(t)
			c.a.slow = test.slow
			c.start(testFailoverTimings(), false, "http://probe.test/slow", "http://probe.test/")
			// The one probe the selector makes with no traffic and no idle time behind it.
			internet.SocketPathChanged()
			waitFailover(t, "after the probe", func(status FailoverStatus) bool { return status.Checks == 1 })
			time.Sleep(100 * time.Millisecond)
			status, _ := ReadFailover()
			if status.Checks != 1 || status.Active != "a" || c.a.accepted.Load() != test.connections {
				t.Fatalf("after the probe: %+v, %d connections", status, c.a.accepted.Load())
			}
		})
	}
}

// A server nobody uses is probed now and then, and left after two probes in a row failed.
func TestFailoverChecksAServerNobodyUses(t *testing.T) {
	timings := testFailoverTimings()
	timings.idle = 100 * time.Millisecond
	c := startFailoverCore(t, timings)
	waitFailover(t, "at the start", func(status FailoverStatus) bool { return status.Checks > 0 && status.Active == "a" })
	c.a.silent.Store(true)
	waitFailover(t, "after the idle server went silent", func(status FailoverStatus) bool { return status.Active == "b" })
	if answer := c.fetch("site.test", "/", 5*time.Second); answer != "b" {
		t.Fatalf("after the switch: %q", answer)
	}
}

// With no server that answers the selector stays where it is and says so; the first one that
// answers again takes the traffic.
func TestFailoverWaitsWhileNoServerAnswers(t *testing.T) {
	c := startFailoverCore(t, testFailoverTimings())
	c.a.silent.Store(true)
	c.b.silent.Store(true)
	go c.fetch("site.test", "/", time.Second)
	status := waitFailover(t, "with no server left", func(status FailoverStatus) bool { return status.Exhausted })
	if status.Active != "a" || status.Switches != 0 {
		t.Fatalf("with no server left: %+v", status)
	}
	c.b.silent.Store(false)
	waitFailover(t, "after the second server came back", func(status FailoverStatus) bool {
		return status.Active == "b" && !status.Exhausted
	})
	if answer := c.fetch("site.test", "/", 5*time.Second); answer != "b" {
		t.Fatalf("after the switch: %q", answer)
	}
}

// Two servers: the one the traffic left is the only one to go back to. When the second fails before
// the first one's cooldown is over, the first is asked again, and takes the traffic if it answers.
// Found on a Mac: the traffic stayed on the dead second server until the app started the core again.
func TestFailoverGoesBackToAServerItLeftWhenNoOtherAnswers(t *testing.T) {
	timings := testFailoverTimings()
	timings.cooldown, timings.revisit = time.Hour, 100*time.Millisecond
	c := startFailoverCore(t, timings)
	core := runningCore()
	c.a.silent.Store(true)
	go c.fetch("site.test", "/", time.Second)
	waitFailover(t, "after the first server went silent", func(status FailoverStatus) bool { return status.Active == "b" })
	c.a.silent.Store(false)
	time.Sleep(2 * timings.revisit)
	c.b.silent.Store(true)
	go c.fetch("site.test", "/", time.Second)
	status := waitFailover(t, "after the second server went silent", func(status FailoverStatus) bool {
		return status.Active == "a" && !status.Exhausted
	})
	if status.Switches != 2 || status.Members[0].State != "active" || status.Members[1].State != "failed" {
		t.Fatalf("back on the first server: %+v", status)
	}
	if answer := c.fetch("site.test", "/", 5*time.Second); answer != "a" {
		t.Fatalf("after the way back: %q", answer)
	}
	if runningCore() != core {
		t.Fatal("the core was started again")
	}
}

// When the second server fails before the failure of the one the traffic left is revisit old, the
// first is asked again as soon as it is, not at the next retry step. Found on a phone: the way back
// took the 8 s retry step after the second server's fault instead of the 5 s left of the revisit.
func TestFailoverGoesBackWhenTheServerItLeftMayBeAskedAgain(t *testing.T) {
	timings := testFailoverTimings()
	// revisit is longer than the second server's failure takes to be seen (stall, then a probe).
	timings.cooldown, timings.revisit = time.Hour, time.Second
	timings.retries = []time.Duration{5 * time.Second}
	c := startFailoverCore(t, timings)
	core := runningCore()
	c.a.silent.Store(true)
	go c.fetch("site.test", "/", time.Second)
	waitFailover(t, "after the first server went silent", func(status FailoverStatus) bool { return status.Active == "b" })
	left := time.Now()
	c.a.silent.Store(false)
	c.b.silent.Store(true)
	go c.fetch("site.test", "/", time.Second)
	status := waitFailover(t, "after the second server went silent", func(status FailoverStatus) bool {
		return status.Active == "a" && !status.Exhausted
	})
	if took := time.Since(left); took >= 2*time.Second {
		t.Fatalf("the way back took %v, revisit is %v", took, timings.revisit)
	}
	if status.Switches != 2 {
		t.Fatalf("back on the first server: %+v", status)
	}
	if runningCore() != core {
		t.Fatal("the core was started again")
	}
}

// The way back is as quick to a server the traffic left because its transfers stalled: it failed
// while it carried the traffic, however its failure was found.
func TestFailoverGoesBackSoonToAServerWhoseTransfersStalled(t *testing.T) {
	timings := testFailoverTimings()
	timings.cooldown, timings.revisit = time.Hour, time.Second
	timings.retries = []time.Duration{5 * time.Second}
	timings.transferDelay = 50 * time.Millisecond
	c := newFailoverCore(t)
	c.a.frozen.Store(200)
	c.start(timings, true)
	status := waitFailover(t, "after two transfers stalled", func(status FailoverStatus) bool { return status.Active == "b" })
	if status.Members[0].Reason != "stalled" {
		t.Fatalf("after the switch: %+v", status)
	}
	left := time.Now()
	c.a.frozen.Store(0)
	c.b.silent.Store(true)
	go c.fetch("site.test", "/", time.Second)
	status = waitFailover(t, "after the second server went silent", func(status FailoverStatus) bool {
		return status.Active == "a" && !status.Exhausted
	})
	if took := time.Since(left); took >= 2*time.Second {
		t.Fatalf("the way back took %v, revisit is %v", took, timings.revisit)
	}
	if status.Switches != 2 {
		t.Fatalf("back on the first server: %+v", status)
	}
}

// A server that a round asked and that failed keeps the spacing of the retries: only the one the
// traffic left is asked at its revisit.
func TestFailoverKeepsTheRetrySpacingForServersItAsked(t *testing.T) {
	timings := testFailoverTimings()
	timings.cooldown, timings.revisit = time.Hour, 100*time.Millisecond
	timings.retries = []time.Duration{50 * time.Millisecond, 1500 * time.Millisecond}
	c := startFailoverCore(t, timings)
	c.a.silent.Store(true)
	c.b.silent.Store(true)
	go c.fetch("site.test", "/", time.Second)
	waitFailover(t, "with no server left", func(status FailoverStatus) bool { return status.Exhausted })
	// The first round asks b, the second one 50 ms after it; the next one waits 1.5 s.
	deadline := time.Now().Add(10 * time.Second)
	for c.b.accepted.Load() < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("the second round did not ask the second server: %d connections", c.b.accepted.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}
	asked := c.b.accepted.Load()
	time.Sleep(time.Second)
	if again := c.b.accepted.Load() - asked; again != 0 {
		t.Fatalf("the second server was asked %d more times within 1 s of a 1.5 s retry step", again)
	}
	if status, _ := ReadFailover(); !status.Exhausted || status.Active != "a" {
		t.Fatalf("with no server left: %+v", status)
	}
}

// A server that failed a moment ago is not asked again at once, whatever else fails: two servers
// that fail in turn must not pass the traffic to and fro with a handshake each time.
func TestFailoverLeavesAServerThatJustFailedAlone(t *testing.T) {
	timings := testFailoverTimings()
	timings.cooldown, timings.revisit = time.Hour, time.Hour
	c := startFailoverCore(t, timings)
	c.a.silent.Store(true)
	go c.fetch("site.test", "/", time.Second)
	waitFailover(t, "after the first server went silent", func(status FailoverStatus) bool { return status.Active == "b" })
	c.a.silent.Store(false)
	c.b.silent.Store(true)
	go c.fetch("site.test", "/", time.Second)
	waitFailover(t, "with no server left", func(status FailoverStatus) bool { return status.Exhausted })
	// Several rounds go by.
	time.Sleep(300 * time.Millisecond)
	if status, _ := ReadFailover(); !status.Exhausted || status.Active != "b" || status.Switches != 1 {
		t.Fatalf("a server that just failed took the traffic back: %+v", status)
	}
}

// With no server that answers, each retry also asks a backup that only failed a probe, however
// lately: one that comes back takes the traffic at the next retry. Found in a loopback bench with
// the production timings: both servers went down, the second came back 10 s later, and the traffic
// moved to it 16 s after that.
func TestFailoverTakesABackupThatComesBackWhileNoServerAnswers(t *testing.T) {
	timings := testFailoverTimings()
	timings.cooldown, timings.revisit = time.Hour, time.Hour
	c := startFailoverCore(t, timings)
	c.a.silent.Store(true)
	c.b.silent.Store(true)
	go c.fetch("site.test", "/", time.Second)
	waitFailover(t, "with no server left", func(status FailoverStatus) bool { return status.Exhausted })
	back := time.Now()
	c.b.silent.Store(false)
	waitFailover(t, "after the backup came back", func(status FailoverStatus) bool { return status.Active == "b" && !status.Exhausted })
	// The retry under way when it came back, or the next one: each retry asks the server in use first.
	retries := 0
	for _, at := range c.a.arrived() {
		if at.After(back) {
			retries++
		}
	}
	if retries > 1 {
		t.Fatalf("the backup took the traffic %d retries after it came back", retries)
	}
}

// startFailoverGroup starts a core whose balancer holds servers, the first one in use, and a
// selector over them that probes with page.
func startFailoverGroup(t *testing.T, timings failoverTimings, page string, servers ...*failoverServer) {
	t.Helper()
	var outbounds []any
	var members []string
	for _, server := range servers {
		outbounds = append(outbounds, map[string]any{"tag": server.name, "protocol": "freedom", "settings": map[string]any{"redirect": server.address}})
		members = append(members, server.name)
	}
	raw, err := json.Marshal(map[string]any{"log": map[string]any{"loglevel": "none"}, "outbounds": outbounds,
		"routing": map[string]any{"domainStrategy": "AsIs",
			"rules":     []any{map[string]any{"type": "field", "network": "tcp,udp", "balancerTag": "elarni-failover"}},
			"balancers": []any{map[string]any{"tag": "elarni-failover", "selector": []string{"elarni-exact:" + members[0]}}}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := RunXrayFromJSON(string(raw)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = StopXray() })
	if err := startFailover(FailoverSpec{Balancer: "elarni-failover", Members: members, Targets: []FailoverTarget{{URL: page}}}, timings); err != nil {
		t.Fatal(err)
	}
}

// With more servers down, each retry asks the server in use and then one backup that failed a
// probe, the one asked longest ago, so the backups take turns: a retry asks one backup more at most,
// the selector's connections keep their spacing, and the waits between retries keep growing. A
// censor freezes a name that gets a burst of handshakes.
func TestFailoverAsksTheBackupsInTurnWhileNoServerAnswers(t *testing.T) {
	timings := testFailoverTimings()
	timings.idle, timings.spacing, timings.cooldown, timings.revisit = 100*time.Millisecond, 50*time.Millisecond, time.Hour, time.Hour
	timings.retries = []time.Duration{100 * time.Millisecond, 200 * time.Millisecond, 400 * time.Millisecond}
	// The selector's own starts show the spacing: on a busy machine a server can take one connection late,
	// right before the next.
	var mu sync.Mutex
	var starts []time.Time
	timings.onDialStart = func(_ string, at time.Time, _ time.Duration) {
		mu.Lock()
		defer mu.Unlock()
		starts = append(starts, at)
	}
	servers := map[string]*failoverServer{}
	var group []*failoverServer
	for _, name := range []string{"a", "b", "c", "d"} {
		servers[name] = newFailoverServer(t, name)
		group = append(group, servers[name])
	}
	// Each probe fails at once: the server takes its connection and closes it.
	startFailoverGroup(t, timings, "http://probe.test/drop", group...)
	waitFailover(t, "with no server left", func(status FailoverStatus) bool { return status.Exhausted })
	// The first round asks each backup once; then b, c, d and b again.
	deadline := time.Now().Add(10 * time.Second)
	for len(servers["b"].arrived()) < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("the backups were not asked in turn: b %d, c %d, d %d connections",
				len(servers["b"].arrived()), len(servers["c"].arrived()), len(servers["d"].arrived()))
		}
		time.Sleep(5 * time.Millisecond)
	}
	type arrival struct {
		server string
		at     time.Time
	}
	var timeline []arrival
	// The backups first: a retry asks the server in use before its backup.
	for _, name := range []string{"b", "c", "d", "a"} {
		for _, at := range servers[name].arrived() {
			timeline = append(timeline, arrival{name, at})
		}
	}
	slices.SortFunc(timeline, func(x, y arrival) int { return x.at.Compare(y.at) })
	mu.Lock()
	defer mu.Unlock()
	if len(timeline) > len(starts) {
		t.Fatalf("%d connections came, the selector started %d", len(timeline), len(starts))
	}
	slices.SortFunc(starts, time.Time.Compare)
	for i := 1; i < len(starts); i++ {
		if gap := starts[i].Sub(starts[i-1]); gap < timings.spacing/2 {
			t.Fatalf("connections %d and %d started %v apart: %v", i, i+1, gap, starts)
		}
	}
	first := servers["d"].arrived()[0]
	backups, retries, since := "", 0, 1
	for i, arrival := range timeline {
		if !arrival.at.After(first) {
			continue
		}
		if arrival.server == "a" {
			// The retry waits its step after the last probe of the round before it.
			if step := timings.retries[min(retries, len(timings.retries)-1)]; arrival.at.Sub(timeline[i-1].at) < step {
				t.Fatalf("retry %d came %v after the round before it, its step is %v", retries+1, arrival.at.Sub(timeline[i-1].at), step)
			}
			retries, since = retries+1, 0
			continue
		}
		if since++; since > 1 {
			t.Fatalf("a retry asked more than one backup: %v", timeline)
		}
		backups += arrival.server
	}
	if len(backups) < 4 || !strings.HasPrefix("bcdbcdbcd", backups) {
		t.Fatalf("the backups were asked %q over %d retries", backups, retries)
	}
}

// A backup asked early that failed again is asked at its revisit all the same: the retry that finds
// more than one backup due asks them all, as without the early requests.
func TestFailoverAsksABackupAtItsRevisitAfterAnEarlyRequest(t *testing.T) {
	timings := testFailoverTimings()
	timings.idle, timings.cooldown, timings.revisit = 100*time.Millisecond, time.Hour, 600*time.Millisecond
	// The first three retries come before the revisit and ask b, c and b early; the fourth comes
	// after it, and sooner than a revisit after the last early request.
	timings.retries = []time.Duration{50 * time.Millisecond, 100 * time.Millisecond, 200 * time.Millisecond, 400 * time.Millisecond}
	a, b, c := newFailoverServer(t, "a"), newFailoverServer(t, "b"), newFailoverServer(t, "c")
	startFailoverGroup(t, timings, "http://probe.test/drop", a, b, c)
	waitFailover(t, "with no server left", func(status FailoverStatus) bool { return status.Exhausted })
	first := c.arrived()[0]
	// Each connection to the server in use after the first round begins a retry.
	retries := func() []time.Time {
		arrivals := a.arrived()
		return arrivals[slices.IndexFunc(append(arrivals, time.Now()), first.Before):]
	}
	deadline := time.Now().Add(10 * time.Second)
	for len(retries()) < 5 {
		if time.Now().After(deadline) {
			t.Fatalf("only %d retries", len(retries()))
		}
		time.Sleep(5 * time.Millisecond)
	}
	// A retry's connections may bear one time: a clock may step by 15 ms, as on Windows.
	asked := func(server *failoverServer, from, to time.Time) bool {
		return slices.ContainsFunc(server.arrived(), func(at time.Time) bool { return !at.Before(from) && at.Before(to) })
	}
	began := retries()
	since := func(arrivals []time.Time) (ms []int64) {
		for _, at := range arrivals {
			ms = append(ms, at.Sub(first).Milliseconds())
		}
		return ms
	}
	for i := range began[:4] {
		if asked(b, began[i], began[i+1]) && asked(c, began[i], began[i+1]) {
			return
		}
	}
	t.Fatalf("no retry asked both backups once their revisit had passed; ms after the first round: a %v, b %v, c %v",
		since(a.arrived()), since(b.arrived()), since(c.arrived()))
}

// A backup whose transfers stalled passes small probes and is not asked before its revisit while
// no server answers, nor is the server the traffic left, which is asked at its revisit; a reserve
// policy asks each server at each retry, as before.
func TestFailoverAsksNoOtherServerEarlyWhileNoServerAnswers(t *testing.T) {
	timings := testFailoverTimings()
	timings.cooldown, timings.revisit = time.Hour, time.Hour
	t.Run("stalled", func(t *testing.T) {
		c := newFailoverCore(t)
		c.b.frozen.Store(200)
		c.start(timings, true)
		c.a.refuse()
		_ = c.fetch("site.test", "/", 2*time.Second)
		waitFailover(t, "with a backup that freezes", func(status FailoverStatus) bool { return status.Exhausted })
		asked := c.b.accepted.Load()
		// Several retries go by.
		time.Sleep(500 * time.Millisecond)
		if status, _ := ReadFailover(); !status.Exhausted || status.Members[1].Reason != "stalled" || c.b.accepted.Load() != asked {
			t.Fatalf("with a backup that freezes: %+v, %d more connections", status, c.b.accepted.Load()-asked)
		}
	})
	t.Run("carried the traffic", func(t *testing.T) {
		timings := timings
		timings.idle = 100 * time.Millisecond
		c := startFailoverCore(t, timings)
		c.a.silent.Store(true)
		waitFailover(t, "after the first server failed its probes", func(status FailoverStatus) bool { return status.Active == "b" })
		c.a.silent.Store(false)
		c.b.silent.Store(true)
		waitFailover(t, "with no server left", func(status FailoverStatus) bool { return status.Exhausted })
		asked := c.a.accepted.Load()
		time.Sleep(time.Second)
		if status, _ := ReadFailover(); !status.Exhausted || status.Active != "b" || status.Members[0].Reason != "probe" || c.a.accepted.Load() != asked {
			t.Fatalf("the server the traffic left was asked early: %+v, %d more connections", status, c.a.accepted.Load()-asked)
		}
	})
	t.Run("reserve policy", func(t *testing.T) {
		c := newReserveCore(t)
		c.quiet("a", "b", "r", "s")
		reserve := reserveTimings()
		reserve.cooldown, reserve.revisit = time.Hour, time.Hour
		c.start(reserve)
		deadline := time.Now().Add(10 * time.Second)
		for len(c.a.arrived()) < 3 {
			if time.Now().After(deadline) {
				t.Fatalf("no retries: %d connections to the server in use", len(c.a.arrived()))
			}
			time.Sleep(5 * time.Millisecond)
		}
		// Each retry asks the server in use, then b, r and s once each.
		b, r, s := len(c.b.arrived()), len(c.r.arrived()), len(c.s.arrived())
		a := len(c.a.arrived())
		for _, n := range []int{b, r, s} {
			if n < a-1 || n > a {
				t.Fatalf("over %d rounds the other servers were asked b %d, r %d, s %d times", a, b, r, s)
			}
		}
	})
}

// lostQueries is the path of a DNS client whose queries get no answer; ids are those of the
// queries it was given, each counted once however often it was sent.
type lostQueries struct {
	mu  sync.Mutex
	ids map[uint16]bool
}

func (*lostQueries) Type() interface{} { return nil }
func (*lostQueries) Start() error      { return nil }
func (*lostQueries) Close() error      { return nil }
func (*lostQueries) DispatchLink(context.Context, xnet.Destination, *transport.Link) error {
	return nil
}

func (q *lostQueries) Dispatch(context.Context, xnet.Destination) (*transport.Link, error) {
	answers, _ := pipe.New(pipe.WithoutSizeLimit())
	return &transport.Link{Reader: answers, Writer: q}, nil
}

func (q *lostQueries) WriteMultiBuffer(mb buf.MultiBuffer) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, b := range mb {
		if b.Len() >= 2 {
			q.ids[uint16(b.Byte(0))<<8|uint16(b.Byte(1))] = true
		}
	}
	buf.ReleaseMulti(mb)
	return nil
}

func (q *lostQueries) wait(t *testing.T, want int, what string) {
	t.Helper()
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		q.mu.Lock()
		n := len(q.ids)
		q.mu.Unlock()
		if n == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: %d queries sent, want %d", what, n, want)
		}
	}
}

// A name is asked while the server in use goes silent: its lookup fails seconds before the traffic
// moves. The DNS handler asks the selector about it (proxy/dns OnFailedLookup), which holds the
// answer until the move, so that the lookup is made again through the server that works. Found on
// a Mac, where the failed answer kept the name dead for a minute after the move.
func TestFailoverHasAFailedLookupMadeAgainAfterTheMove(t *testing.T) {
	timings := testFailoverTimings()
	timings.lookupWait, timings.lookupHold = time.Second, 10*time.Second
	c := startFailoverCore(t, timings)
	// The core's DNS client has a query for the name under way, sent through the server about to fail.
	queries := &lostQueries{ids: map[uint16]bool{}}
	names := appdns.NewClassicNameServer(xnet.UDPDestination(xnet.ParseAddress("192.0.2.53"), 53), queries, true, false, 0, nil)
	defer names.Close()
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), core.XrayKey(1), coreServer))
	defer cancel()
	lookup := func() { go names.QueryIP(ctx, "site.test", featuredns.IPOption{IPv4Enable: true}) }
	lookup()
	queries.wait(t, 1, "the lookup before the move")
	c.a.silent.Store(true)
	// The lookup is asked as the silence begins and has failed before the selector saw a thing.
	asked := time.Now()
	go c.fetch("site.test", "/", time.Second)
	if !proxydns.RetryFailedLookup(asked) {
		status, _ := ReadFailover()
		t.Fatalf("a lookup that failed as the server went silent is not made again: %+v", status)
	}
	if status, _ := ReadFailover(); status.Active != "b" || status.Switches != 1 {
		t.Fatalf("the lookup was let go before the traffic moved: %+v", status)
	}
	// Made again, it sends a query of its own: the one under way went to the server that failed, and
	// on the Mac the lookup that joined it failed with it, 2.5 s after the move.
	lookup()
	queries.wait(t, 2, "the lookup made again after the move")
	// One that was asked after the move and fails is the new server's own.
	asked = time.Now()
	began := time.Now()
	if proxydns.RetryFailedLookup(asked) {
		t.Fatal("a lookup asked after the move is made again for that move")
	}
	if took := time.Since(began); took > 3*time.Second {
		t.Fatalf("a failed lookup on a server that works was held for %v", took)
	}
	StopFailover()
	if proxydns.RetryFailedLookup(time.Now().Add(-time.Hour)) {
		t.Fatal("a selector that stopped still answers for failed lookups")
	}
}

// With no sign of a failing server a failed lookup is the resolver's or the name's: it is answered
// as failed, after the short time a sign would take to show and not after the long one a move may take.
// With no server left it is answered at once.
func TestFailoverLetsALookupFailWhenNoMoveIsComing(t *testing.T) {
	timings := testFailoverTimings()
	timings.lookupWait, timings.lookupHold = 200*time.Millisecond, time.Hour
	c := startFailoverCore(t, timings)
	began := time.Now()
	if proxydns.RetryFailedLookup(began) {
		t.Fatal("a failed lookup on a server that works is made again")
	}
	if took := time.Since(began); took < timings.lookupWait || took > 3*time.Second {
		t.Fatalf("a failed lookup on a server that works was held for %v", took)
	}
	c.a.silent.Store(true)
	c.b.silent.Store(true)
	go c.fetch("site.test", "/", time.Second)
	waitFailover(t, "with no server left", func(status FailoverStatus) bool { return status.Exhausted })
	began = time.Now()
	if proxydns.RetryFailedLookup(began.Add(-timings.lookupWait)) {
		t.Fatal("a failed lookup with no server left is made again")
	}
	if took := time.Since(began); took > 3*time.Second {
		t.Fatalf("a failed lookup with no server left was held for %v", took)
	}
}

// The host reports a network change or a wake to the core's sockets (internet.SocketPathChanged),
// on every platform, and the selector hears it there: what the servers failed on the old path says
// nothing about the new one, so each may be tried at once.
func TestFailoverTriesEveryServerAgainWhenTheSocketPathChanges(t *testing.T) {
	timings := testFailoverTimings()
	timings.cooldown, timings.retries = time.Hour, []time.Duration{time.Hour}
	c := startFailoverCore(t, timings)
	c.a.silent.Store(true)
	c.b.silent.Store(true)
	go c.fetch("site.test", "/", time.Second)
	waitFailover(t, "with no server left", func(status FailoverStatus) bool { return status.Exhausted })
	c.b.silent.Store(false)
	time.Sleep(300 * time.Millisecond)
	if status, _ := ReadFailover(); !status.Exhausted || status.Active != "a" {
		t.Fatalf("a round ran before its time: %+v", status)
	}
	internet.SocketPathChanged()
	status := waitFailover(t, "after the path changed", func(status FailoverStatus) bool {
		return status.Active == "b" && !status.Exhausted
	})
	if status.Members[1].State != "active" || status.Switches != 1 {
		t.Fatalf("after the path changed: %+v", status)
	}
	// A selector that stopped hears no more of it.
	StopFailover()
	internet.SocketPathChanged()
}

// A probe that nothing asked for, as the one after a network change, says nothing of what fails
// after it: the first failure is confirmed at once. Android reports a network change at every
// tunnel start, and a server that failed in the first seconds was left only a gap later.
func TestFailoverConfirmsAFailureRightAfterAProbeNothingAskedFor(t *testing.T) {
	timings := testFailoverTimings()
	timings.gap = time.Hour
	c := startFailoverCore(t, timings)
	internet.SocketPathChanged()
	waitFailover(t, "after the path changed", func(status FailoverStatus) bool { return status.Checks == 1 })
	c.a.refuse()
	go c.fetch("site.test", "/", time.Second)
	waitFailover(t, "after the server refused", func(status FailoverStatus) bool { return status.Active == "b" })
}

// A change of per-app routing replaces the router's rules and its balancers; the server the
// selector moved to stays selected.
func TestFailoverKeepsItsServerAcrossARoutingReload(t *testing.T) {
	c := startFailoverCore(t, testFailoverTimings())
	c.a.refuse()
	_ = c.fetch("site.test", "/", 2*time.Second)
	waitFailover(t, "after the server refused", func(status FailoverStatus) bool { return status.Active == "b" })
	c.a.accept(t)
	if err := ReloadRouting(c.config("listed.test")); err != nil {
		t.Fatal(err)
	}
	if answer := c.fetch("listed.test", "/", 5*time.Second); answer != "side" {
		t.Fatalf("the new rule: %q", answer)
	}
	for range 5 {
		if answer := c.fetch("site.test", "/", 5*time.Second); answer != "b" {
			t.Fatalf("after the reload: %q", answer)
		}
	}
}

// The selector takes only what the running core has.
func TestFailoverRefusesWhatTheCoreLacks(t *testing.T) {
	startFailoverCore(t, testFailoverTimings())
	StopFailover()
	for name, spec := range map[string]FailoverSpec{
		"no balancer":    {Balancer: "missing", Members: []string{"a", "b"}, Targets: []FailoverTarget{{URL: "http://probe.test/"}}},
		"no member":      {Balancer: "elarni-failover", Members: []string{"a", "gone"}, Targets: []FailoverTarget{{URL: "http://probe.test/"}}},
		"one member":     {Balancer: "elarni-failover", Members: []string{"a"}, Targets: []FailoverTarget{{URL: "http://probe.test/"}}},
		"repeated":       {Balancer: "elarni-failover", Members: []string{"a", "a"}, Targets: []FailoverTarget{{URL: "http://probe.test/"}}},
		"no target":      {Balancer: "elarni-failover", Members: []string{"a", "b"}},
		"not a web page": {Balancer: "elarni-failover", Members: []string{"a", "b"}, Targets: []FailoverTarget{{URL: "ftp://probe.test/"}}},
		"too many pages": {Balancer: "elarni-failover", Members: []string{"a", "b"}, Targets: make([]FailoverTarget, 9)},
		"a download that is no web page": {Balancer: "elarni-failover", Members: []string{"a", "b"}, Targets: []FailoverTarget{{URL: "http://probe.test/"}},
			Transfers: []FailoverTarget{{URL: "probe.test/big"}}},
	} {
		if err := StartFailover(spec); err == nil {
			StopFailover()
			t.Fatalf("%s: accepted", name)
		}
	}
	if _, running := ReadFailover(); running {
		t.Fatal("a refused selector runs")
	}
}

// A probe whose HTTP/1.1 proxy accepts CONNECT and never replies must close the physical outbound
// socket when the probe expires, not leave the outbound blocked in http.ReadResponse.
func TestFailoverProbeExpirationClosesStalledHTTPProxySocket(t *testing.T) {
	silentProxy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silentProxy.Close()

	accepted := make(chan struct{}, 4)
	closed := make(chan struct{}, 4)
	go func() {
		for {
			conn, err := silentProxy.Accept()
			if err != nil {
				return
			}
			accepted <- struct{}{}
			go func(c net.Conn) {
				defer func() {
					_ = c.Close()
					closed <- struct{}{}
				}()
				// Read the CONNECT request and then stay completely silent until the client closes.
				buf := make([]byte, 1024)
				for {
					if _, err := c.Read(buf); err != nil {
						return
					}
				}
			}(conn)
		}
	}()

	proxyAddr := silentProxy.Addr().(*net.TCPAddr)
	config := fmt.Sprintf(`{
		"log": {"loglevel": "none"},
		"outbounds": [
			{"tag": "a", "protocol": "http", "settings": {"servers": [{"address": "127.0.0.1", "port": %d}]}},
			{"tag": "b", "protocol": "http", "settings": {"servers": [{"address": "127.0.0.1", "port": %d}]}}
		],
		"routing": {
			"balancers": [{"tag": "elarni-failover", "selector": ["elarni-exact:a"]}],
			"rules": [{"type": "field", "network": "tcp,udp", "balancerTag": "elarni-failover"}]
		}
	}`, proxyAddr.Port, proxyAddr.Port)
	if err := RunXrayFromJSON(config); err != nil {
		t.Fatal(err)
	}
	defer func() {
		StopFailover()
		_ = StopXray()
	}()
	timings := testFailoverTimings()
	timings.probe = 120 * time.Millisecond
	timings.hedge = 200 * time.Millisecond
	timings.spacing = 0
	if err := startFailover(FailoverSpec{
		Balancer: "elarni-failover",
		Members:  []string{"a", "b"},
		Targets:  []FailoverTarget{{URL: "http://probe.test/"}},
	}, timings); err != nil {
		t.Fatal(err)
	}
	FailoverNetworkChanged()
	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("silent proxy never received the probe connection")
	}
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("physical probe socket stayed open after probe expired")
	}
}

// A passing backup that routes.Select refuses (e.g. a live ReloadRuleSets left its rule set
// without the failover balancer while its probe ran) must be marked failed with reason "select"
// and skipped so failover tries the next candidate or falls through to exhausted/retryAt when
// none remain.
func TestFailoverRefusedSelectSkipsCandidateAndExhausts(t *testing.T) {
	sa := newFailoverServer(t, "a")
	sc := newFailoverServer(t, "c")

	var onProbeB func()
	var probeBMu sync.Mutex
	listenerB, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listenerB.Close() })
	go func() {
		for {
			conn, err := listenerB.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				reader := bufio.NewReader(c)
				if _, err := http.ReadRequest(reader); err != nil {
					return
				}
				probeBMu.Lock()
				hook := onProbeB
				probeBMu.Unlock()
				if hook != nil {
					hook()
				}
				_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\nb"))
			}(conn)
		}
	}()

	buildRouter := func(withBalancer bool) *router.Config {
		t.Helper()
		raw := `{"domainStrategy":"AsIs","rules":[{"type":"field","network":"tcp,udp","outboundTag":"b"}]}`
		if withBalancer {
			raw = `{"domainStrategy":"AsIs","rules":[{"type":"field","network":"tcp,udp","balancerTag":"elarni-failover"}],"balancers":[{"tag":"elarni-failover","selector":["elarni-exact:a"]}]}`
		}
		var cfg conf.RouterConfig
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			t.Fatal(err)
		}
		built, err := cfg.Build()
		if err != nil {
			t.Fatal(err)
		}
		return built
	}

	raw, err := json.Marshal(map[string]any{
		"log": map[string]any{"loglevel": "none"},
		"dns": map[string]any{},
		"outbounds": []any{
			map[string]any{"tag": "a", "protocol": "freedom", "settings": map[string]any{"redirect": sa.address}},
			map[string]any{"tag": "b", "protocol": "freedom", "settings": map[string]any{"redirect": listenerB.Addr().String()}},
			map[string]any{"tag": "c", "protocol": "freedom", "settings": map[string]any{"redirect": sc.address}},
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules":          []any{map[string]any{"type": "field", "network": "tcp,udp", "balancerTag": "elarni-failover"}},
			"balancers":      []any{map[string]any{"tag": "elarni-failover", "selector": []string{"elarni-exact:a"}}},
		},
		"elarniRuleSets": map[string]any{
			"sets": []any{
				map[string]any{
					"name":    "set-b",
					"members": []string{"b"},
					"routing": map[string]any{
						"domainStrategy": "AsIs",
						"rules":          []any{map[string]any{"type": "field", "network": "tcp,udp", "balancerTag": "elarni-failover"}},
						"balancers":      []any{map[string]any{"tag": "elarni-failover", "selector": []string{"elarni-exact:b"}}},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	server, err := StartXrayFromJSON(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()

	routes := server.GetFeature(routing.RouterType()).(*router.Router)
	manager := server.GetFeature(outbound.ManagerType()).(outbound.Manager)
	open := server.GetFeature(routing.DispatcherType()).(*dispatcher.DefaultDispatcher)
	healthOf := func(tag string) *proxyman.Health {
		return manager.GetHandler(tag).(*proxyman.Handler).Health()
	}
	timings := testFailoverTimings()

	// While b's probe is in flight (after PinTo succeeded), reload set-b without the balancer so
	// b's probe passes but routes.Select refuses b.
	dropBalancerFromSetB := func() {
		if err := routes.ReloadPublishingWithPolicy(buildRouter(true), map[string]*router.Config{"set-b": buildRouter(false)}, nil, nil); err != nil {
			t.Errorf("ReloadRuleSets failed: %v", err)
		}
	}
	restoreBalancerOnSetB := func() {
		if err := routes.ReloadPublishingWithPolicy(buildRouter(true), map[string]*router.Config{"set-b": buildRouter(true)}, nil, nil); err != nil {
			t.Fatalf("restore ReloadRuleSets failed: %v", err)
		}
	}

	// Case 1: candidate b passes probe, Select refuses b -> marked "select", failover continues
	// to c and switches to c.
	probeBMu.Lock()
	onProbeB = dropBalancerFromSetB
	probeBMu.Unlock()
	f := &failover{
		spec: FailoverSpec{
			Balancer: "elarni-failover",
			Members:  []string{"a", "b", "c"},
			Targets:  []FailoverTarget{{URL: "http://probe.test/"}},
		},
		timings: timings,
		server:  server,
		routes:  routes,
		open:    open,
		done:    make(chan struct{}),
		turn:    make(chan struct{}),
		members: []*failoverMember{
			{tag: "a", health: healthOf("a")},
			{tag: "b", set: "set-b", health: healthOf("b")},
			{tag: "c", health: healthOf("c")},
		},
	}
	f.observeFromNow()
	f.round(context.Background(), "dial", time.Time{})
	if f.active != 2 || f.switches != 1 || f.exhausted {
		t.Fatalf("expected failover to skip refused b and select c: active=%d switches=%d exhausted=%v", f.active, f.switches, f.exhausted)
	}
	if f.members[1].reason != "select" || f.members[1].failedAt.IsZero() {
		t.Fatalf("expected refused candidate b to be marked failed with reason 'select': %+v", f.members[1])
	}

	// Case 2: only remaining candidate b passes probe and is refused by Select -> marked "select"
	// and round falls through to exhausted + retryAt + rounds++.
	restoreBalancerOnSetB()
	probeBMu.Lock()
	onProbeB = dropBalancerFromSetB
	probeBMu.Unlock()
	f2 := &failover{
		spec: FailoverSpec{
			Balancer: "elarni-failover",
			Members:  []string{"a", "b"},
			Targets:  []FailoverTarget{{URL: "http://probe.test/"}},
		},
		timings: timings,
		server:  server,
		routes:  routes,
		open:    open,
		done:    make(chan struct{}),
		turn:    make(chan struct{}),
		members: []*failoverMember{
			{tag: "a", health: healthOf("a")},
			{tag: "b", set: "set-b", health: healthOf("b")},
		},
	}
	f2.observeFromNow()
	f2.round(context.Background(), "dial", time.Time{})
	if f2.active != 0 || !f2.exhausted || f2.retryAt.IsZero() || f2.rounds != 1 {
		t.Fatalf("expected exhausted round with retryAt set: active=%d exhausted=%v retryAt=%v rounds=%d",
			f2.active, f2.exhausted, f2.retryAt, f2.rounds)
	}
	if f2.members[1].reason != "select" || f2.members[1].failedAt.IsZero() {
		t.Fatalf("expected refused candidate b to be marked failed with reason 'select': %+v", f2.members[1])
	}
	f2.mu.Lock()
	status := f2.status
	f2.mu.Unlock()
	if !status.Exhausted || status.Members[1].State != "failed" || status.Members[1].Reason != "select" {
		t.Fatalf("unexpected published status after refused Select: %+v", status)
	}
}

// On coarse timers (notably Windows), the last reply on a server and the first write of a
// request that then hangs can share one clock tick (Heard == doubted). evidence() treats
// Heard <= began as silent, so reap() must close idle connections on that boundary too,
// while still sparing connections when the server was heard strictly after doubted.
func TestFailoverReapClosesSilentConnectionsAtSameClockTick(t *testing.T) {
	timings := testFailoverTimings()
	c := startFailoverCore(t, timings)
	server := runningCore().(*core.Instance)
	open := server.GetFeature(routing.DispatcherType()).(*dispatcher.DefaultDispatcher)
	manager := server.GetFeature(outbound.ManagerType()).(outbound.Manager)
	healthA := manager.GetHandler("a").(interface{ Health() *proxyman.Health }).Health()
	healthB := manager.GetHandler("b").(interface{ Health() *proxyman.Health }).Health()

	// 1. Heard == doubted: reap must end idle connections through "a".
	heldEqual := c.hold("site.test")
	if heldEqual.server != "a" {
		t.Fatalf("expected heldEqual on a, got %q", heldEqual.server)
	}
	heardEqual := healthA.ViewOwner(routing.FlowOwnerKey{}, time.Time{}).Heard
	if heardEqual.IsZero() {
		t.Fatal("expected non-zero Heard after c.hold")
	}
	fEqual := &failover{
		timings: timings,
		open:    open,
		active:  1,
		members: []*failoverMember{
			{tag: "a", health: healthA, failedAt: heardEqual, reason: "silent", doubted: heardEqual},
			{tag: "b", health: healthB},
		},
	}
	fEqual.reap(heardEqual.Add(timings.stall))
	if !fEqual.members[0].ended {
		t.Fatal("reap did not mark silent member ended when Heard == doubted")
	}
	heldEqual.ended()

	// 2. Heard > doubted: server sent bytes after doubted, so reap must spare idle connections.
	heldAfter := c.hold("site.test")
	if heldAfter.server != "a" {
		t.Fatalf("expected heldAfter on a, got %q", heldAfter.server)
	}
	heardAfter := healthA.ViewOwner(routing.FlowOwnerKey{}, time.Time{}).Heard
	doubtedBefore := heardAfter.Add(-time.Millisecond)
	fAfter := &failover{
		timings: timings,
		open:    open,
		active:  1,
		members: []*failoverMember{
			{tag: "a", health: healthA, failedAt: doubtedBefore, reason: "silent", doubted: doubtedBefore},
			{tag: "b", health: healthB},
		},
	}
	fAfter.reap(doubtedBefore.Add(timings.stall))
	if fAfter.members[0].ended {
		t.Fatal("reap closed connections even though server was heard after doubted")
	}
	if !heldAfter.echoes() {
		t.Fatal("heldAfter connection was unexpectedly closed despite Heard > doubted")
	}
}

// sharedOwnedHTTPProxy is one physical loopback HTTP CONNECT server shared by multiple
// logically distinct F1 outbounds identified via their X-Owner header. Silencing one owner
// makes only that owner's new and existing flows stop answering while other owners on the
// exact same listener remain healthy.
type sharedOwnedHTTPProxy struct {
	port     int
	silenced sync.Map // owner -> bool
	mu       sync.Mutex
	listener net.Listener
	open     []net.Conn
}

func newSharedOwnedHTTPProxy(t *testing.T) *sharedOwnedHTTPProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &sharedOwnedHTTPProxy{port: ln.Addr().(*net.TCPAddr).Port, listener: ln}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.open = append(s.open, conn)
			s.mu.Unlock()
			go s.serveConn(conn)
		}
	}()
	t.Cleanup(func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		_ = s.listener.Close()
		for _, c := range s.open {
			_ = c.Close()
		}
	})
	return s
}

func (s *sharedOwnedHTTPProxy) isSilenced(owner string) bool {
	v, ok := s.silenced.Load(owner)
	return ok && v.(bool)
}

func (s *sharedOwnedHTTPProxy) silence(owner string) {
	s.silenced.Store(owner, true)
}

func (s *sharedOwnedHTTPProxy) serveConn(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	owner := ""
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		if strings.HasPrefix(strings.ToLower(line), "x-owner:") {
			owner = strings.TrimSpace(line[len("x-owner:"):])
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	if s.isSilenced(owner) {
		_, _ = io.Copy(io.Discard, br)
		return
	}
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	first, err := br.Peek(4)
	if err != nil {
		return
	}
	if string(first) == "HOLD" {
		_, _ = br.ReadString('\n')
		if s.isSilenced(owner) {
			_, _ = io.Copy(io.Discard, br)
			return
		}
		if _, err := io.WriteString(conn, "ready "+owner+"\n"); err != nil {
			return
		}
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			if line == "nop\n" || s.isSilenced(owner) {
				continue
			}
			if _, err := io.WriteString(conn, line); err != nil {
				return
			}
		}
	}
	if _, err := http.ReadRequest(br); err != nil {
		return
	}
	if s.isSilenced(owner) {
		_, _ = io.Copy(io.Discard, br)
		return
	}
	_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(owner), owner)
}

func holdThroughSOCKS(t *testing.T, socksPort int, host string) *held {
	t.Helper()
	dialer, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort), nil, &net.Dialer{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dialer.Dial("tcp", host+":80")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	h := &held{t: t, connection: conn, reader: bufio.NewReader(conn)}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("HOLD\n")); err != nil {
		t.Fatal(err)
	}
	line, err := h.reader.ReadString('\n')
	if err != nil {
		t.Fatalf("held connection to %s: %v", host, err)
	}
	h.server = strings.TrimSpace(strings.TrimPrefix(line, "ready "))
	return h
}

func TestFailoverSilenceReapSparesPolicyGroupsDirectAndIdlePerAppSharingServer(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	shared := newSharedOwnedHTTPProxy(t)
	fallbackA := newSharedOwnedHTTPProxy(t)
	directSrv := newFailoverServer(t, "direct")
	socksPort := freePort(t)

	httpOutbound := func(tag string, port int, owner string) map[string]any {
		return map[string]any{
			"tag": tag, "protocol": "http",
			"settings": map[string]any{"address": "127.0.0.1", "port": port, "headers": map[string]string{"X-Owner": owner}},
		}
	}
	cfg := map[string]any{
		"log":          map[string]any{"loglevel": "none"},
		"elarniPolicy": map[string]any{"version": 1, "revision": 1, "blockTag": "elarni-policy-block"},
		"policy":       map[string]any{"levels": map[string]any{"0": map[string]any{"downlinkOnly": 0}}},
		"inbounds": []any{
			map[string]any{"tag": "in", "listen": "127.0.0.1", "port": socksPort, "protocol": "socks", "settings": map[string]any{"auth": "noauth"}},
		},
		"outbounds": []any{
			httpOutbound("b", shared.port, "rec-b"),
			httpOutbound("a", fallbackA.port, "rec-a"),
			httpOutbound("elarni-app-b", shared.port, "app-b"),
			httpOutbound("elarni-policy-client-b", shared.port, "pol-b"),
			map[string]any{"tag": "direct", "protocol": "freedom", "settings": map[string]any{"redirect": directSrv.address}},
			map[string]any{"tag": "elarni-policy-block", "protocol": "blackhole", "settings": map[string]any{}},
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"balancers": []any{
				map[string]any{"tag": "elarni-failover", "selector": []string{"elarni-exact:b"}},
				map[string]any{"tag": "elarni-policy-g1", "selector": []string{"elarni-exact:elarni-policy-block"}},
				map[string]any{"tag": "elarni-policy-g2", "selector": []string{"elarni-exact:elarni-policy-block"}},
			},
			"rules": []any{
				map[string]any{"type": "field", "inboundTag": []string{"in"}, "domain": []string{"full:direct.test"}, "outboundTag": "direct"},
				map[string]any{"type": "field", "inboundTag": []string{"in"}, "domain": []string{"full:perapp.test"}, "outboundTag": "elarni-app-b", "ruleTag": "elarni-per-app-listed-0"},
				map[string]any{"type": "field", "inboundTag": []string{"in"}, "domain": []string{"full:g1.test"}, "balancerTag": "elarni-policy-g1", "ruleTag": "r-g1"},
				map[string]any{"type": "field", "inboundTag": []string{"in"}, "domain": []string{"full:g2.test"}, "balancerTag": "elarni-policy-g2", "ruleTag": "r-g2"},
				map[string]any{"type": "field", "network": "tcp,udp", "balancerTag": "elarni-failover"},
			},
		},
	}
	manifest := map[string]any{
		"version": 1, "revision": 1, "blockTag": "elarni-policy-block", "requiresDefaultProxy": true,
		"groups": []any{
			map[string]any{"slot": 0, "balancer": "elarni-policy-g1", "strategy": "select", "selected": 0,
				"members": []any{map[string]any{"slot": 0, "tag": "elarni-policy-client-b", "prepared": true}}},
			map[string]any{"slot": 1, "balancer": "elarni-policy-g2", "strategy": "select", "selected": 0,
				"members": []any{map[string]any{"slot": 0, "tag": "elarni-policy-client-b", "prepared": true}}},
		},
		"rules": []any{
			map[string]any{"slot": 0, "tags": []string{"r-g1"}, "group": 0},
			map[string]any{"slot": 1, "tags": []string{"r-g2"}, "group": 1},
		},
		"owners": []any{
			map[string]any{"tag": "elarni-policy-client-b", "group": 0, "member": 0},
			map[string]any{"tag": "elarni-policy-client-b", "group": 1, "member": 0},
		},
	}
	startPolicyFixture(t, cfg, manifest)
	if err := startFailover(FailoverSpec{
		Balancer: "elarni-failover",
		Members:  []string{"b", "a"},
		Targets:  []FailoverTarget{{URL: "http://probe.test/"}},
	}, testFailoverTimings()); err != nil {
		t.Fatal(err)
	}

	// Open concurrent long-lived flows across Recovery B, idle Per-App B, G1, G2 (all sharing
	// the exact same physical loopback server behind distinct F1 tags), and Direct.
	recIdle := holdThroughSOCKS(t, socksPort, "rec.test")
	perAppIdle := holdThroughSOCKS(t, socksPort, "perapp.test")
	g1Flow := holdThroughSOCKS(t, socksPort, "g1.test")
	g2Flow := holdThroughSOCKS(t, socksPort, "g2.test")
	directFlow := holdThroughSOCKS(t, socksPort, "direct.test")
	if recIdle.server != "rec-b" || perAppIdle.server != "app-b" || g1Flow.server != "pol-b" || g2Flow.server != "pol-b" || directFlow.server != "direct" {
		t.Fatalf("initial servers = (%q, %q, %q, %q, %q)", recIdle.server, perAppIdle.server, g1Flow.server, g2Flow.server, directFlow.server)
	}

	// Silence ONLY Recovery's "rec-b" on the shared physical server; send a Recovery request to
	// trigger silence detection, failover b -> a, and silence-triggered reap.
	shared.silence("rec-b")
	go func() { _, _ = policyDialThroughSOCKS(socksPort, "rec.test", 2*time.Second) }()

	waitFailover(t, "after rec-b went silent", func(status FailoverStatus) bool { return status.Active == "a" })
	recIdle.ended()

	// Idle Per-App B, G1, G2, and Direct MUST all survive Recovery's silence reap untouched.
	for name, flow := range map[string]*held{"perAppIdle": perAppIdle, "g1Flow": g1Flow, "g2Flow": g2Flow, "directFlow": directFlow} {
		if !flow.echoes() {
			t.Fatalf("%s was unexpectedly closed by Recovery's silence reap", name)
		}
	}
	recAfter := holdThroughSOCKS(t, socksPort, "rec.test")
	if recAfter.server != "rec-a" || !recAfter.echoes() {
		t.Fatalf("new Recovery flow = %q, want rec-a", recAfter.server)
	}

	// Failover probes to http://probe.test/ MUST be strictly excluded from ReadConnections.
	hist, err := ReadConnections(0, 0)
	if err != nil {
		t.Fatalf("ReadConnections: %v", err)
	}
	for _, entry := range hist.Connections {
		if entry.Host == "probe.test" {
			t.Fatalf("probe traffic leaked into ReadConnections: %+v", entry)
		}
	}

	// Owner-scoped policy reap of G1 closes ONLY G1 while G2 (sharing the exact same outbound
	// handler "elarni-policy-client-b"!), Per-App, Direct, and Recovery A survive untouched.
	open := coreServer.GetFeature(routing.DispatcherType()).(*dispatcher.DefaultDispatcher)
	if closed := open.ClosePolicyGroupConnections("elarni-policy-g1", "elarni-policy-client-b", 1); closed != 1 {
		t.Fatalf("ClosePolicyGroupConnections(g1) = %d, want 1", closed)
	}
	g1Flow.ended()
	for name, flow := range map[string]*held{"g2Flow": g2Flow, "perAppIdle": perAppIdle, "directFlow": directFlow, "recAfter": recAfter} {
		if !flow.echoes() {
			t.Fatalf("%s was unexpectedly closed by G1 policy reap", name)
		}
	}
}

// buildEightSameSNIFailoverFixture starts a real Xray core with primary plus 8 candidates
// (c1..c8) sharing one SNI behind distinct loopback listeners, where c1..c7 refuse immediately
// and only c8 answers immediately (Plan §5 line 1031).
func buildEightSameSNIFailoverFixture(t *testing.T) (members []string, memberKeys map[string][]string, c8 *failoverServer) {
	t.Helper()
	primary := newFailoverServer(t, "primary")
	primary.refuse()
	outbounds := []any{
		map[string]any{"tag": "primary", "protocol": "freedom", "settings": map[string]any{"redirect": primary.address}},
	}
	members = []string{"primary"}
	memberKeys = map[string][]string{"primary": {"primary-distinct.example"}}
	for i := 1; i <= 8; i++ {
		tag := fmt.Sprintf("c%d", i)
		srv := newFailoverServer(t, tag)
		if i < 8 {
			srv.refuse()
		}
		outbounds = append(outbounds, map[string]any{
			"tag": tag, "protocol": "freedom", "settings": map[string]any{"redirect": srv.address},
		})
		members = append(members, tag)
		memberKeys[tag] = []string{fmt.Sprintf("cand-%d.example", i), "shared-sni.example"}
	}
	raw, err := json.Marshal(map[string]any{
		"log":       map[string]any{"loglevel": "none"},
		"outbounds": outbounds,
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"balancers":      []any{map[string]any{"tag": "elarni-failover", "selector": []string{"elarni-exact:primary"}}},
			"rules":          []any{map[string]any{"type": "field", "network": "tcp,udp", "balancerTag": "elarni-failover"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := RunXrayFromJSON(string(raw)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = StopXray() })
	return members, memberKeys, c8
}

// Plan §5 line 1031: synthetic idle lane with 8 candidates behind one SNI, immediate failures
// for 1..7, 1 dial per candidate, no hedge or transfer, only 8th succeeds -> 7 × 500 ms gaps ->
// 8th actual dial start at EXACTLY 3.5 s on injected fake clock.
func TestFailoverRecoveryTimingEightSameSNICandidatesFakeClock(t *testing.T) {
	members, memberKeys, _ := buildEightSameSNIFailoverFixture(t)

	baseTime := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	clock := newFakeProbeClock(baseTime)
	sched := NewProbeScheduler(ProbeSchedulerOptions{
		SessionID:            "sess-8sni-fake",
		MaxGlobalConcurrency: 8,
		MaxPerKeyConcurrency: 2,
		MinKeySpacing:        DefaultProbeKeySpacing,
		Clock:                clock,
	})
	defer sched.Stop()

	type dialRecord struct {
		tag       string
		at        time.Duration
		queueWait time.Duration
	}
	var (
		mu      sync.Mutex
		records []dialRecord
	)
	timings := defaultFailoverTimings
	timings.idle = time.Hour
	timings.transferDelay = time.Hour
	timings.scheduler = sched
	timings.memberKeys = memberKeys
	timings.onDialStart = func(tag string, admittedAt time.Time, queueWait time.Duration) {
		mu.Lock()
		records = append(records, dialRecord{tag: tag, at: admittedAt.Sub(baseTime), queueWait: queueWait})
		mu.Unlock()
	}

	if err := startFailover(FailoverSpec{
		Balancer: "elarni-failover",
		Members:  members,
		Targets:  []FailoverTarget{{URL: "http://probe.test/"}},
	}, timings); err != nil {
		t.Fatal(err)
	}
	// Detach background run loop so we drive round() directly and deterministically.
	coreServerMu.Lock()
	f := coreFailover
	coreFailover = nil
	coreServerMu.Unlock()
	f.cancel()
	<-f.done

	done := make(chan struct{})
	go func() {
		defer close(done)
		f.round(context.Background(), "dial", time.Time{})
	}()

	for i := 1; i <= 7; i++ {
		wantCount := i
		waitCondition(t, 2*time.Second, fmt.Sprintf("candidate %d queued", i+1), func() bool {
			mu.Lock()
			n := len(records)
			mu.Unlock()
			return n == wantCount && sched.Stats().Queued == 1
		})
		clock.Advance(DefaultProbeKeySpacing)
	}
	<-done

	if f.active != 8 || f.switches != 1 || f.exhausted {
		t.Fatalf("expected failover to select c8: active=%d switches=%d exhausted=%v", f.active, f.switches, f.exhausted)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(records) != 8 {
		t.Fatalf("recorded %d dial starts, want 8: %+v", len(records), records)
	}
	for i, rec := range records {
		wantTag := fmt.Sprintf("c%d", i+1)
		wantAt := time.Duration(i) * DefaultProbeKeySpacing
		if rec.tag != wantTag || rec.at != wantAt {
			t.Fatalf("record[%d] = %+v, want tag=%s at=%v", i, rec, wantTag, wantAt)
		}
		if i > 0 && rec.queueWait != DefaultProbeKeySpacing {
			t.Fatalf("record[%d] queueWait = %v, want %v", i, rec.queueWait, DefaultProbeKeySpacing)
		}
	}
	if records[7].at != 3500*time.Millisecond {
		t.Fatalf("8th actual dial start = %v, want 3.5s", records[7].at)
	}
}

// Plan §5 line 1031: real wall-clock loopback timing gate with 8 same-SNI candidates ->
// 7 × 500 ms gaps (8th start >= 3.5 s) and <= 4 s total from first admission to selection.
func TestFailoverRecoveryTimingEightSameSNICandidatesLoopback(t *testing.T) {
	members, memberKeys, _ := buildEightSameSNIFailoverFixture(t)

	var (
		mu         sync.Mutex
		dialStarts []time.Time
		queueWaits []time.Duration
	)
	timings := defaultFailoverTimings
	timings.idle = time.Hour
	timings.transferDelay = time.Hour
	timings.memberKeys = memberKeys
	timings.onDialStart = func(_ string, admittedAt time.Time, queueWait time.Duration) {
		mu.Lock()
		dialStarts = append(dialStarts, admittedAt)
		queueWaits = append(queueWaits, queueWait)
		mu.Unlock()
	}

	if err := startFailover(FailoverSpec{
		Balancer: "elarni-failover",
		Members:  members,
		Targets:  []FailoverTarget{{URL: "http://probe.test/"}},
	}, timings); err != nil {
		t.Fatal(err)
	}
	coreServerMu.Lock()
	f := coreFailover
	coreFailover = nil
	coreServerMu.Unlock()
	f.cancel()
	<-f.done

	f.round(context.Background(), "dial", time.Time{})
	selectedAt := time.Now()

	if f.active != 8 || f.switches != 1 || f.exhausted {
		t.Fatalf("expected failover to select c8: active=%d switches=%d exhausted=%v", f.active, f.switches, f.exhausted)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(dialStarts) != 8 {
		t.Fatalf("expected 8 dial starts, got %d", len(dialStarts))
	}
	eighthStart := dialStarts[7].Sub(dialStarts[0])
	totalElapsed := selectedAt.Sub(dialStarts[0])
	t.Logf("8-SNI loopback recovery timing: 8th_start=%v total_first_admission_to_select=%v queue_waits=%v",
		eighthStart, totalElapsed, queueWaits)
	for i := 1; i < len(dialStarts); i++ {
		if gap := dialStarts[i].Sub(dialStarts[i-1]); gap < DefaultProbeKeySpacing {
			t.Fatalf("gap %d->%d was %v, below 500ms floor", i, i+1, gap)
		}
	}
	if eighthStart < 3500*time.Millisecond {
		t.Fatalf("8th start %v was below 3.5s spacing floor", eighthStart)
	}
	if totalElapsed > 4*time.Second {
		t.Fatalf("total elapsed from first admission to selection = %v, exceeded 4s idle loopback ceiling", totalElapsed)
	}
}

// Multi-page retries and hedge requests through failover MUST still enforce 500 ms spacing
// across intersecting keys.
func TestFailoverMultiPageRetriesAndHedgesRespect500msSpacing(t *testing.T) {
	slowSrv := newFailoverServer(t, "a")
	bSrv := newFailoverServer(t, "b")

	// Custom loopback server for "a": /drop closes immediately, /slow stalls until closed, /ok answers 200.
	releaseSlow := make(chan struct{})
	t.Cleanup(func() { close(releaseSlow) })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				req, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					return
				}
				switch req.URL.Path {
				case "/drop":
					return
				case "/slow":
					<-releaseSlow
					return
				default:
					_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"))
				}
			}(c)
		}
	}()
	_ = slowSrv

	raw, _ := json.Marshal(map[string]any{
		"log": map[string]any{"loglevel": "none"},
		"outbounds": []any{
			map[string]any{"tag": "a", "protocol": "freedom", "settings": map[string]any{"redirect": ln.Addr().String()}},
			map[string]any{"tag": "b", "protocol": "freedom", "settings": map[string]any{"redirect": bSrv.address}},
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"balancers":      []any{map[string]any{"tag": "elarni-failover", "selector": []string{"elarni-exact:a"}}},
			"rules":          []any{map[string]any{"type": "field", "network": "tcp,udp", "balancerTag": "elarni-failover"}},
		},
	})
	if err := RunXrayFromJSON(string(raw)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = StopXray() })

	baseTime := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	clock := newFakeProbeClock(baseTime)
	sched := NewProbeScheduler(ProbeSchedulerOptions{
		SessionID:            "sess-hedge",
		MaxGlobalConcurrency: 8,
		MaxPerKeyConcurrency: 2,
		MinKeySpacing:        DefaultProbeKeySpacing,
		Clock:                clock,
	})
	defer sched.Stop()

	var (
		mu     sync.Mutex
		starts []time.Duration
	)
	hedgeArmed := make(chan struct{}, 4)
	timings := defaultFailoverTimings
	timings.hedge = 200 * time.Millisecond // shorter than 500ms spacing: scheduler MUST still enforce 500ms!
	timings.scheduler = sched
	timings.memberKeys = map[string][]string{"a": {"hedge-sni.example"}, "b": {"b.example"}}
	timings.onDialStart = func(_ string, dialAt time.Time, _ time.Duration) {
		mu.Lock()
		starts = append(starts, dialAt.Sub(baseTime))
		mu.Unlock()
	}
	timings.onHedgeArmed = func() {
		select {
		case hedgeArmed <- struct{}{}:
		default:
		}
	}

	if err := startFailover(FailoverSpec{
		Balancer: "elarni-failover",
		Members:  []string{"a", "b"},
		Targets: []FailoverTarget{
			{URL: "http://probe.test/drop"}, // fails immediately at t=0 -> retry queued for t=500ms
			{URL: "http://probe.test/slow"}, // admitted at t=500ms -> hedge fires at t=700ms -> queued until t=1000ms
			{URL: "http://probe.test/ok"},   // admitted at t=1000ms -> succeeds!
		},
	}, timings); err != nil {
		t.Fatal(err)
	}
	coreServerMu.Lock()
	f := coreFailover
	coreFailover = nil
	coreServerMu.Unlock()
	f.cancel()
	<-f.done

	done := make(chan ProbeOutcome, 1)
	go func() {
		done <- f.probe(context.Background(), f.members[0], ProbePriorityOutage, false)
	}()

	// Page 1 (/drop) starts at 0 and fails; Page 2 (/slow) queues for 500ms.
	waitCondition(t, 2*time.Second, "retry page 2 queued", func() bool {
		mu.Lock()
		n := len(starts)
		mu.Unlock()
		return n == 1 && sched.Stats().Queued == 1
	})
	// Drain page 1's hedgeArmed signal if delivered before page 1 failed.
	for len(hedgeArmed) > 0 {
		<-hedgeArmed
	}
	clock.Advance(500 * time.Millisecond)

	// Page 2 (/slow) admitted at 500ms; wait deterministically for both actual dial start AND
	// hedge timer registration before advancing the fake clock by 200ms.
	waitCondition(t, 2*time.Second, "page 2 dialed", func() bool {
		mu.Lock()
		n := len(starts)
		mu.Unlock()
		return n == 2
	})
	select {
	case <-hedgeArmed:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for page 2 hedge timer registration")
	}
	clock.Advance(200 * time.Millisecond)
	waitCondition(t, 2*time.Second, "hedge page 3 queued", func() bool {
		return sched.Stats().Queued == 1
	})
	// At t=999ms Page 3 must still wait (only 499ms since Page 2 started at 500ms).
	clock.Advance(299 * time.Millisecond)
	time.Sleep(10 * time.Millisecond)
	mu.Lock()
	if len(starts) != 2 {
		t.Fatalf("hedge page 3 started before 500ms spacing: starts=%v", starts)
	}
	mu.Unlock()

	// At t=1000ms Page 3 starts and succeeds!
	clock.Advance(1 * time.Millisecond)
	outcome := <-done
	if outcome != ProbeOutcomeSuccess {
		t.Fatalf("multi-page retry+hedge probe outcome = %q, want success", outcome)
	}
	mu.Lock()
	defer mu.Unlock()
	want := []time.Duration{0, 500 * time.Millisecond, 1000 * time.Millisecond}
	if len(starts) != len(want) {
		t.Fatalf("starts = %v, want %v", starts, want)
	}
	for i := range want {
		if starts[i] != want[i] {
			t.Fatalf("starts[%d] = %v, want %v (all=%v)", i, starts[i], want[i], starts)
		}
	}
}

// A queue timeout from ProbeScheduler MUST never mark a failover server down or trigger a switch.
func TestFailoverQueueTimeoutNeverMarksServerFailed(t *testing.T) {
	newFailoverCore(t)

	baseTime := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	clock := newFakeProbeClock(baseTime)
	sched := NewProbeScheduler(ProbeSchedulerOptions{
		SessionID:            "sess-qt",
		MaxGlobalConcurrency: 2,
		MaxPerKeyConcurrency: 1,
		MinKeySpacing:        DefaultProbeKeySpacing,
		Clock:                clock,
	})
	defer sched.Stop()

	// Hold candidate b's key busy for 5s so failover's 200ms queue wait times out.
	sched.RegisterTargetDescriptor(OutboundProbeDescriptor{Tag: "b", Keys: []string{"busy-b.example"}})
	ttl := int64(5000)
	if _, err := sched.ReserveExternal(context.Background(), ProbeReserveRequest{
		Session: "sess-qt", Target: &ProbeReserveTarget{OutboundTag: "b"}, TTLMs: &ttl,
	}); err != nil {
		t.Fatal(err)
	}

	timings := defaultFailoverTimings
	timings.scheduler = sched
	timings.maxQueueWait = 200 * time.Millisecond
	timings.memberKeys = map[string][]string{"a": {"busy-b.example"}, "b": {"busy-b.example"}}
	if err := startFailover(FailoverSpec{
		Balancer: "elarni-failover",
		Members:  []string{"a", "b"},
		Targets:  []FailoverTarget{{URL: "http://probe.test/"}},
	}, timings); err != nil {
		t.Fatal(err)
	}
	coreServerMu.Lock()
	f := coreFailover
	coreFailover = nil
	coreServerMu.Unlock()
	f.cancel()
	<-f.done

	// Active check hits queue timeout -> must return ProbeOutcomeQueueTimeout and NOT bump checks or fail member.
	checkDone := make(chan ProbeOutcome, 1)
	go func() {
		checkDone <- f.check(context.Background(), ProbePriorityOutage, false)
	}()
	waitCondition(t, 2*time.Second, "check queued", func() bool { return sched.Stats().Queued == 1 })
	clock.Advance(200 * time.Millisecond)
	if got := <-checkDone; got != ProbeOutcomeQueueTimeout || got.IsFailureEvidence() {
		t.Fatalf("check outcome = %q, want non-failure ProbeOutcomeQueueTimeout", got)
	}
	if f.checks != 0 || !f.members[0].failedAt.IsZero() {
		t.Fatalf("queue timeout corrupted active member state: checks=%d failedAt=%v", f.checks, f.members[0].failedAt)
	}

	// Round candidate b hits queue timeout -> b MUST NOT be marked failed!
	roundDone := make(chan struct{})
	go func() {
		defer close(roundDone)
		f.round(context.Background(), "dial", time.Time{})
	}()
	waitCondition(t, 2*time.Second, "round candidate b queued", func() bool { return sched.Stats().Queued == 1 })
	clock.Advance(200 * time.Millisecond)
	<-roundDone
	if !f.members[1].failedAt.IsZero() || f.members[1].reason != "" {
		t.Fatalf("queue timeout falsely marked candidate b failed: %+v", f.members[1])
	}
	if f.active != 0 || f.switches != 0 {
		t.Fatalf("queue timeout unexpectedly switched active server: active=%d switches=%d", f.active, f.switches)
	}
}

// A failover candidate waiting > 3 s in the scheduler queue MUST still receive its full 3 s
// network timeout after admission so a slow last responder succeeds and is selected.
func TestFailoverQueueWaitExceedingProbeTimeoutPreservesFullNetworkTimeout(t *testing.T) {
	aSrv := newFailoverServer(t, "a")
	aSrv.refuse()

	acceptedB := make(chan struct{}, 1)
	releaseB := make(chan struct{})
	lnB, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lnB.Close() })
	go func() {
		for {
			conn, err := lnB.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if _, err := http.ReadRequest(bufio.NewReader(c)); err != nil {
					return
				}
				select {
				case acceptedB <- struct{}{}:
				default:
				}
				<-releaseB
				_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\nb"))
			}(conn)
		}
	}()

	raw, _ := json.Marshal(map[string]any{
		"log": map[string]any{"loglevel": "none"},
		"outbounds": []any{
			map[string]any{"tag": "a", "protocol": "freedom", "settings": map[string]any{"redirect": aSrv.address}},
			map[string]any{"tag": "b", "protocol": "freedom", "settings": map[string]any{"redirect": lnB.Addr().String()}},
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"balancers":      []any{map[string]any{"tag": "elarni-failover", "selector": []string{"elarni-exact:a"}}},
			"rules":          []any{map[string]any{"type": "field", "network": "tcp,udp", "balancerTag": "elarni-failover"}},
		},
	})
	if err := RunXrayFromJSON(string(raw)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = StopXray() })

	baseTime := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	clock := newFakeProbeClock(baseTime)
	sched := NewProbeScheduler(ProbeSchedulerOptions{
		SessionID:            "sess-slow-last",
		MaxGlobalConcurrency: 2,
		MaxPerKeyConcurrency: 1,
		MinKeySpacing:        DefaultProbeKeySpacing,
		DefaultMaxQueueWait:  15 * time.Second,
		Clock:                clock,
	})
	defer sched.Stop()

	// Hold b's key busy for 3.5 s (> 3 s network timeout).
	sched.RegisterTargetDescriptor(OutboundProbeDescriptor{Tag: "b", Keys: []string{"slow-last.example"}})
	ttl := int64(3500)
	if _, err := sched.ReserveExternal(context.Background(), ProbeReserveRequest{
		Session: "sess-slow-last", Target: &ProbeReserveTarget{OutboundTag: "b"}, TTLMs: &ttl,
	}); err != nil {
		t.Fatal(err)
	}

	var gotQueueWait time.Duration
	timings := defaultFailoverTimings
	timings.probe = 3 * time.Second
	timings.scheduler = sched
	timings.memberKeys = map[string][]string{"a": {"a-only.example"}, "b": {"slow-last.example"}}
	timings.onDialStart = func(tag string, _ time.Time, queueWait time.Duration) {
		if tag == "b" {
			gotQueueWait = queueWait
		}
	}
	if err := startFailover(FailoverSpec{
		Balancer: "elarni-failover",
		Members:  []string{"a", "b"},
		Targets:  []FailoverTarget{{URL: "http://probe.test/"}},
	}, timings); err != nil {
		t.Fatal(err)
	}
	coreServerMu.Lock()
	f := coreFailover
	coreFailover = nil
	coreServerMu.Unlock()
	f.cancel()
	<-f.done

	roundDone := make(chan struct{})
	go func() {
		defer close(roundDone)
		f.round(context.Background(), "dial", time.Time{})
	}()

	waitCondition(t, 2*time.Second, "candidate b queued behind 3.5s reservation", func() bool { return sched.Stats().Queued == 1 })
	// Advance 3.5 s: permit expires and candidate b is admitted.
	clock.Advance(3500 * time.Millisecond)
	select {
	case <-acceptedB:
	case <-time.After(2 * time.Second):
		t.Fatal("candidate b never dialed after admission")
	}
	// Advance 2.5 s post-admission (6.0 s total since enqueue, < 3.0 s network timeout since admission).
	clock.Advance(2500 * time.Millisecond)
	close(releaseB)
	<-roundDone

	if gotQueueWait != 3500*time.Millisecond {
		t.Fatalf("candidate b queueWait = %v, want 3.5s", gotQueueWait)
	}
	if f.active != 1 || f.switches != 1 || f.exhausted {
		t.Fatalf("slow last responder after 3.5s queue wait should have succeeded: active=%d switches=%d exhausted=%v",
			f.active, f.switches, f.exhausted)
	}
}

// Regression for P0 Finding #1: cancelling the first pending attempt of a multi-page probe
// before its hedge launches MUST exit the probe loop immediately and never deadlock StopXray().
func TestFailoverMultiPageCancelBeforeHedgeDoesNotDeadlockStopXray(t *testing.T) {
	accepted := make(chan struct{}, 2)
	releaseConn := make(chan struct{})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		close(releaseConn)
		_ = ln.Close()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				select {
				case accepted <- struct{}{}:
				default:
				}
				<-releaseConn
			}(c)
		}
	}()

	raw, _ := json.Marshal(map[string]any{
		"log": map[string]any{"loglevel": "none"},
		"outbounds": []any{
			map[string]any{"tag": "a", "protocol": "freedom", "settings": map[string]any{"redirect": ln.Addr().String()}},
			map[string]any{"tag": "b", "protocol": "freedom", "settings": map[string]any{"redirect": ln.Addr().String()}},
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"balancers":      []any{map[string]any{"tag": "elarni-failover", "selector": []string{"elarni-exact:a"}}},
			"rules":          []any{map[string]any{"type": "field", "network": "tcp,udp", "balancerTag": "elarni-failover"}},
		},
	})
	if err := RunXrayFromJSON(string(raw)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = StopXray() })

	timings := defaultFailoverTimings
	timings.hedge = 10 * time.Second // ensure hedge never launches before cancellation
	timings.probe = 10 * time.Second
	timings.idle = time.Hour
	timings.transferDelay = time.Hour
	if err := startFailover(FailoverSpec{
		Balancer: "elarni-failover",
		Members:  []string{"a", "b"},
		Targets: []FailoverTarget{
			{URL: "http://probe.test/page1"},
			{URL: "http://probe.test/page2"},
			{URL: "http://probe.test/page3"},
		},
	}, timings); err != nil {
		t.Fatal(err)
	}

	// Subtest 1: direct parent cancellation while attempt 1 is in-flight before hedge launches.
	coreServerMu.Lock()
	f := coreFailover
	coreServerMu.Unlock()
	probeCtx, probeCancel := context.WithCancel(context.Background())
	probeDone := make(chan ProbeOutcome, 1)
	go func() {
		probeDone <- f.probe(probeCtx, f.members[0], ProbePriorityOutage, false)
	}()
	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("first target never connected")
	}
	probeCancel()
	select {
	case outcome := <-probeDone:
		if outcome != ProbeOutcomeCancelled || outcome.IsFailureEvidence() {
			t.Fatalf("cancelled multi-page probe outcome = %q, want non-failure ProbeOutcomeCancelled", outcome)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("multi-page probe deadlocked on parent cancellation before hedge launch")
	}

	// Subtest 2: Start failover with a short idle trigger so its OWN background goroutine runs
	// a 3-target probe blocked on attempt 1 before hedge launches, then call StopXray() while
	// coreServerMu is held and verify StopXray() exits promptly with zero deadlock!
	stopTimings := defaultFailoverTimings
	stopTimings.tick = 10 * time.Millisecond
	stopTimings.idle = 20 * time.Millisecond
	stopTimings.hedge = 10 * time.Second
	stopTimings.probe = 10 * time.Second
	stopTimings.transferDelay = time.Hour
	if err := StopXray(); err != nil {
		t.Fatal(err)
	}
	if err := RunXrayFromJSON(string(raw)); err != nil {
		t.Fatal(err)
	}
	if err := startFailover(FailoverSpec{
		Balancer: "elarni-failover",
		Members:  []string{"a", "b"},
		Targets: []FailoverTarget{
			{URL: "http://probe.test/page1"},
			{URL: "http://probe.test/page2"},
			{URL: "http://probe.test/page3"},
		},
	}, stopTimings); err != nil {
		t.Fatal(err)
	}
	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("background failover probe never connected")
	}
	stopDone := make(chan error, 1)
	go func() {
		stopDone <- StopXray()
	}()
	select {
	case err := <-stopDone:
		if err != nil {
			t.Fatalf("StopXray failed: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("StopXray deadlocked while multi-page probe was pending before hedge launch")
	}
}

// Regression for P1 Finding #3: an HTTP proxy outbound probe MUST execute strictly 1 physical TCP
// dial per scheduler admission (Xray-core retry.ExponentialBackoff must not retry probes).
func TestHTTPOutboundProbeIssuesStrictlyOnePhysicalDialPerAdmission(t *testing.T) {
	var dialCount atomic.Int32
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			dialCount.Add(1)
			// Close immediately (EOF, not ECONNREFUSED): legacy retry.On(5, 100) retried 5 times!
			_ = c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	raw, _ := json.Marshal(map[string]any{
		"log": map[string]any{"loglevel": "none"},
		"outbounds": []any{
			map[string]any{
				"tag":      "http-a",
				"protocol": "http",
				"settings": map[string]any{"address": "127.0.0.1", "port": port},
			},
			map[string]any{
				"tag":      "http-b",
				"protocol": "http",
				"settings": map[string]any{"address": "127.0.0.1", "port": port},
			},
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"balancers":      []any{map[string]any{"tag": "elarni-failover", "selector": []string{"elarni-exact:http-a"}}},
			"rules":          []any{map[string]any{"type": "field", "network": "tcp,udp", "balancerTag": "elarni-failover"}},
		},
	})
	if err := RunXrayFromJSON(string(raw)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = StopXray() })

	var observedDials atomic.Int32
	timings := defaultFailoverTimings
	timings.idle = time.Hour
	timings.transferDelay = time.Hour
	timings.onDialStart = func(string, time.Time, time.Duration) {
		observedDials.Add(1)
	}
	if err := startFailover(FailoverSpec{
		Balancer: "elarni-failover",
		Members:  []string{"http-a", "http-b"},
		Targets:  []FailoverTarget{{URL: "http://probe.test/"}},
	}, timings); err != nil {
		t.Fatal(err)
	}
	coreServerMu.Lock()
	f := coreFailover
	coreFailover = nil
	coreServerMu.Unlock()
	f.cancel()
	<-f.done

	outcome := f.probe(context.Background(), f.members[0], ProbePriorityOutage, false)
	if outcome != ProbeOutcomeFailed {
		t.Fatalf("HTTP outbound probe outcome = %q, want ProbeOutcomeFailed", outcome)
	}
	if got := dialCount.Load(); got != 1 {
		t.Fatalf("HTTP outbound issued %d physical TCP dials for 1 scheduler admission, want strictly 1", got)
	}
	if got := observedDials.Load(); got != 1 {
		t.Fatalf("physical dial observer fired %d times, want strictly 1", got)
	}
}

// A probe of an ordinary server passes on anything that came back through it. Through an XDNS
// outbound that is no proof: only a page that answered in full with a 2xx status is. And each of
// its fetches is a new tunnel client, so the next page is asked only when the one before failed.
func TestFailoverProbesAnXDNSMemberByACompletedAnswerOnly(t *testing.T) {
	var (
		mu    sync.Mutex
		asked []string
	)
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = append(asked, r.URL.Path)
		mu.Unlock()
		switch r.URL.Path {
		case "/missing":
			w.WriteHeader(http.StatusNotFound)
		case "/held":
			// Until the probe gives the fetch up.
			<-r.Context().Done()
		case "/partial":
			// The answer begins and never ends.
			if connection, _, err := w.(http.Hijacker).Hijack(); err == nil {
				_, _ = connection.Write([]byte("HTTP/1.1 200 OK\r\nContent-Le"))
				_, _ = io.Copy(io.Discard, connection)
				_ = connection.Close()
			}
		case "/truncated":
			// The whole head, then one byte of the body it names, and the end.
			if connection, _, err := w.(http.Hijacker).Hijack(); err == nil {
				_, _ = connection.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\nx"))
				_ = connection.Close()
			}
		case "/stalled":
			// The whole head and one byte, then nothing until the probe gives the fetch up.
			w.Header().Set("Content-Length", "10")
			_, _ = w.Write([]byte("x"))
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		}
	}))
	defer web.Close()
	server, err := StartXrayFromJSON(fmt.Sprintf(`{"log":{"loglevel":"none"},
		"outbounds":[{"tag":"a","protocol":"freedom","settings":{"redirect":%q}}],
		"routing":{"rules":[{"type":"field","network":"tcp,udp","balancerTag":"elarni-failover"}],
			"balancers":[{"tag":"elarni-failover","selector":["elarni-exact:a"]}]}}`, web.Listener.Addr().String()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	timings := testFailoverTimings()
	timings.probe, timings.hedge = 400*time.Millisecond, 50*time.Millisecond
	probe := func(xdns bool, pages ...string) (bool, string) {
		mu.Lock()
		asked = nil
		mu.Unlock()
		f := &failover{spec: FailoverSpec{Balancer: "elarni-failover"}, timings: timings, server: server,
			routes: server.GetFeature(routing.RouterType()).(*router.Router)}
		for _, page := range pages {
			f.spec.Targets = append(f.spec.Targets, FailoverTarget{URL: "http://probe.test" + page})
		}
		passed := f.probe(context.Background(), &failoverMember{tag: "a", xdns: xdns}, ProbePriorityOutage, false) == ProbeOutcomeSuccess
		mu.Lock()
		defer mu.Unlock()
		return passed, strings.Join(asked, " ")
	}
	for _, check := range []struct {
		name      string
		pages     []string
		passes    bool   // for an ordinary member; an XDNS member's probe passes when xdns is set
		asked     string // by an ordinary member
		xdns      bool
		xdnsAsked string
	}{
		{"a page that is missing", []string{"/missing"}, true, "/missing", false, "/missing"},
		{"an answer that began", []string{"/partial"}, true, "/partial", false, "/partial"},
		{"a body cut short", []string{"/truncated"}, true, "/truncated", false, "/truncated"},
		{"a body that stalls", []string{"/stalled"}, true, "/stalled", false, "/stalled"},
		{"a body cut short before a quick page", []string{"/truncated", "/"}, true, "/truncated", true, "/truncated /"},
		{"a slow page before a quick one", []string{"/held", "/"}, true, "/held /", false, "/held"},
		{"a missing page before a quick one", []string{"/missing", "/"}, true, "/missing", true, "/missing /"},
	} {
		if passed, asked := probe(false, check.pages...); passed != check.passes || asked != check.asked {
			t.Errorf("%s, an ordinary member: passed %v after asking %q", check.name, passed, asked)
		}
		if passed, asked := probe(true, check.pages...); passed != check.xdns || asked != check.xdnsAsked {
			t.Errorf("%s, an XDNS member: passed %v after asking %q", check.name, passed, asked)
		}
	}
}

// While a selector runs, a reload of the core's routing may not take an XDNS member away: a check of
// it under way would pass for an outbound that is gone, and its tag could come back as another one,
// Direct too. That takes a restart. An XDNS outbound no selector holds goes as before.
func TestReloadKeepsTheXDNSMembersOfARunningSelector(t *testing.T) {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = silent.Close() })
	certificate, _ := xdnsTestLeaf(t)
	config := xdnsTestClient(t, certificate, silent.LocalAddr().String(), 1)
	runUnadmitted(t, config)
	without := func(config, tag string) string {
		var parsed map[string]any
		if err := json.Unmarshal([]byte(config), &parsed); err != nil {
			t.Fatal(err)
		}
		var kept []any
		for _, outbound := range parsed["outbounds"].([]any) {
			if outbound.(map[string]any)["tag"] != tag {
				kept = append(kept, outbound)
			}
		}
		parsed["outbounds"] = kept
		return marshal(t, parsed)
	}
	timings := testFailoverTimings()
	timings.stall = time.Hour
	if err := startFailover(FailoverSpec{Balancer: "elarni-failover", Members: []string{"xdns", "other"},
		Targets: []FailoverTarget{{URL: "http://probe.test/"}}}, timings); err != nil {
		t.Fatal(err)
	}
	if err := ReloadRouting(without(config, "xdns")); !errors.Is(err, ErrRestartNeeded) {
		t.Fatalf("a reload that takes the selector's XDNS member away: %v", err)
	}
	StopFailover()
	if err := ReloadRouting(without(config, "xdns")); err != nil {
		t.Fatalf("a reload that takes an XDNS outbound no selector holds away: %v", err)
	}
}

// heldPages answers "/" with "ok" and "/big" with a body a transfer check passes on; the page named
// by hold, or every page while hold is "*", waits, after it is told on arrived, for release.
type heldPages struct {
	address string
	hold    atomic.Value
	arrived chan string
	release chan struct{}
}

func newHeldPages(t *testing.T) *heldPages {
	t.Helper()
	pages := &heldPages{arrived: make(chan string, 16), release: make(chan struct{})}
	pages.hold.Store("")
	quit := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if held := pages.hold.Load().(string); held == "*" || r.URL.Path == held {
			pages.arrived <- r.URL.Path
			select {
			case <-pages.release:
			case <-quit:
				return
			}
		}
		if r.URL.Path == "/big" {
			fmt.Fprint(w, strings.Repeat("x", failoverBody))
			return
		}
		fmt.Fprint(w, "ok")
	}))
	t.Cleanup(server.Close)
	t.Cleanup(func() { close(quit) })
	pages.address = server.Listener.Addr().String()
	return pages
}

// next waits for a page held to arrive.
func (pages *heldPages) next() bool {
	select {
	case <-pages.arrived:
		return true
	case <-time.After(10 * time.Second):
		return false
	}
}

// config is a core whose server a no server answers and whose server b sends every connection to
// the pages; rule, when set, is a name its rules send direct.
func (pages *heldPages) config(rule string) string {
	rules := `{"type":"field","network":"tcp,udp","balancerTag":"elarni-failover"}`
	if rule != "" {
		rules = fmt.Sprintf(`{"type":"field","domain":["full:%s"],"outboundTag":"direct"},`, rule) + rules
	}
	return fmt.Sprintf(`{"log":{"loglevel":"none"},"outbounds":[
		{"tag":"a","protocol":"freedom","settings":{"redirect":"127.0.0.1:1"}},
		{"tag":"b","protocol":"freedom","settings":{"redirect":%q}},{"tag":"direct","protocol":"freedom"}],
		"routing":{"rules":[%s],"balancers":[{"tag":"elarni-failover","selector":["elarni-exact:a"]}]}}`, pages.address, rules)
}

// selector runs config("") as the core, again when one runs, and makes it a selector of a and b,
// on a and not started; b carries XDNS when xdns is set. Its checks wait long for a page.
func (pages *heldPages) selector(t *testing.T, xdns bool) *failover {
	t.Helper()
	_ = StopXray()
	if err := RunXrayFromJSON(pages.config("")); err != nil {
		t.Fatal(err)
	}
	timings := testFailoverTimings()
	timings.probe = 5 * time.Second
	timings.transfer = nodep.TransferLimits{Total: 5 * time.Second, Idle: 5 * time.Second, Pass: failoverBody / 2}
	server := runningCore().(*core.Instance)
	manager := server.GetFeature(outbound.ManagerType()).(outbound.Manager)
	f := &failover{spec: FailoverSpec{Balancer: "elarni-failover", Members: []string{"a", "b"},
		Targets: []FailoverTarget{{URL: "http://probe.test/"}}, Transfers: []FailoverTarget{{URL: "http://probe.test/big"}}},
		timings: timings, server: server, routes: server.GetFeature(routing.RouterType()).(*router.Router),
		open: server.GetFeature(routing.DispatcherType()).(*dispatcher.DefaultDispatcher), done: make(chan struct{}), turn: make(chan struct{})}
	for _, tag := range []string{"a", "b"} {
		f.members = append(f.members, &failoverMember{tag: tag, xdns: tag == "b" && xdns,
			health: manager.GetHandler(tag).(*proxyman.Handler).Health()})
	}
	// The path baseline a start takes: a path change an earlier test made is none under this one.
	f.observeFromNow()
	return f
}

// commitChange is what may come while the selector waits to apply a check (routingCommitMu, which a
// reload holds from its new rules to its new generation): a check counts after it only when counts
// is set and the member is no XDNS member.
type commitChange struct {
	name   string
	apply  func(f *failover, cancel context.CancelFunc)
	counts bool
}

var commitChanges = []commitChange{
	{"a reload's commit", func(*failover, context.CancelFunc) { coreGeneration.Add(1) }, true},
	{"a network change", func(f *failover, _ context.CancelFunc) { f.changed.Store(true) }, false},
	{"the selector's end", func(_ *failover, cancel context.CancelFunc) { cancel() }, false},
}

// A probe or transfer check of an XDNS member that a reload of the core's routing came during says
// nothing about it under the routing in place now. A round neither takes such a backup nor fails it.
// An ordinary backup is taken as before.
func TestFailoverTakesNoXDNSMemberOnACheckAReloadOutlived(t *testing.T) {
	pages := newHeldPages(t)
	t.Cleanup(func() { _ = StopXray() })
	// across runs check while a reload comes after the page held arrived and before its answer.
	across := func(held string, check func()) {
		pages.hold.Store(held)
		ended := make(chan struct{})
		go func() {
			defer close(ended)
			check()
		}()
		if !pages.next() {
			t.Fatalf("%s: the check did not arrive", held)
		}
		if err := ReloadRouting(pages.config("moved.test")); err != nil {
			t.Error(err)
		}
		pages.release <- struct{}{}
		<-ended
	}
	for _, check := range []struct {
		held string
		xdns bool
		want int
	}{{"/", true, 0}, {"/big", true, 0}, {"/", false, 1}, {"/big", false, 1}} {
		f := pages.selector(t, check.xdns)
		across(check.held, func() { f.round(context.Background(), "dial", time.Time{}) })
		if f.active != check.want || !f.members[1].failedAt.IsZero() {
			t.Errorf("%s held across a reload, XDNS %v: active %d, want %d; backup %+v", check.held, check.xdns, f.active, check.want, f.members[1])
		}
	}

	// The commit window: a reload holds routingCommitMu from its new rules to its new generation. A
	// round whose checks passed waits for it to move, and then takes no XDNS member; an ordinary one
	// is taken as before. A network change or the selector's end while it waits takes neither.
	pages.hold.Store("")
	for _, change := range commitChanges {
		for _, xdns := range []bool{true, false} {
			f := pages.selector(t, xdns)
			ctx, cancel := context.WithCancel(context.Background())
			routingCommitMu.Lock()
			ended := make(chan struct{})
			go func() {
				defer close(ended)
				f.round(ctx, "dial", time.Time{})
			}()
			waited := waitLocking("(*failover).commit(")
			change.apply(f, cancel)
			routingCommitMu.Unlock()
			<-ended
			cancel()
			want := 0
			if change.counts && !xdns {
				want = 1
			}
			if !waited || f.active != want || !f.members[1].failedAt.IsZero() {
				t.Errorf("a move under %s, XDNS %v: waited %v, active %d, want %d; backup %+v", change.name, xdns, waited, f.active, want, f.members[1])
			}
		}
	}
	// A reload waits for a move under way before it replaces the rules or grows the generation.
	routes := pages.selector(t, true).routes
	rules, generation := len(routes.ListRule()), coreGeneration.Load()
	routingCommitMu.Lock()
	reloaded := make(chan error, 1)
	go func() { reloaded <- ReloadRouting(pages.config("moved.test")) }()
	waited := waitLocking("ReloadRoutingRestoring(")
	kept := len(routes.ListRule()) == rules && coreGeneration.Load() == generation
	routingCommitMu.Unlock()
	if err := <-reloaded; !waited || !kept || err != nil || len(routes.ListRule()) == rules || coreGeneration.Load() == generation {
		t.Errorf("a reload during a move: waited %v, rules and generation kept meanwhile %v, %v", waited, kept, err)
	}
}

// The checks of the server in use count under the routing they ran under. An XDNS server's check that
// a reload of the core's routing came during, or whose answer came while a reload was committing, neither
// clears it when no other server answered nor counts as a probe or a transfer check; and no server's
// check counts that the selector's end or a network change came after while it waited for that commit.
// An ordinary server's check counts after a reload as before.
func TestFailoverAppliesNoCheckOfTheServerInUseThatARoutingChangeOutlived(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })
	for _, check := range []struct {
		name    string
		held    string
		prepare func(f *failover)
		counted func(f *failover) bool
	}{
		{"the probe of a server no other replaced", "/", func(f *failover) {
			f.exhausted = true
			f.members[1].fail("probe", time.Time{}, time.Now())
		}, func(f *failover) bool { return !f.exhausted && !f.members[1].cleared.IsZero() }},
		{"the transfer check of a stalled server no other replaced", "/big", func(f *failover) {
			f.exhausted = true
			f.members[1].fail("stalled", time.Time{}, time.Now())
		}, func(f *failover) bool { return !f.exhausted && f.transfers == 1 }},
		{"a probe nothing asked for", "/", func(f *failover) {
			f.unchecked, f.transferAt = true, time.Now().Add(time.Hour)
		}, func(f *failover) bool { return !f.unchecked && !f.members[1].cleared.IsZero() }},
		{"a transfer check that was due", "/big", func(f *failover) { f.due = true },
			func(f *failover) bool { return f.transfers == 1 }},
	} {
		t.Run(check.name, func(t *testing.T) {
			// A reload whose commit came whole while the answer was held, then the commit window.
			for _, change := range append([]commitChange{{name: "a reload across the check", counts: true}}, commitChanges...) {
				for _, xdns := range []bool{true, false} {
					pages := newHeldPages(t)
					f := pages.selector(t, xdns)
					f.active = 1
					check.prepare(f)
					pages.hold.Store(check.held)
					ctx, cancel := context.WithCancel(context.Background())
					go f.run(ctx)
					name := fmt.Sprintf("%s, XDNS %v", change.name, xdns)
					arrived := pages.next()
					f.mu.Lock()
					seq := f.status.Seq
					f.mu.Unlock()
					// Each check after this one waits until the selector's end.
					waited := true
					if arrived && change.apply == nil {
						if err := ReloadRouting(pages.config("moved.test")); err != nil {
							t.Errorf("%s: %v", name, err)
						}
						pages.hold.Store("*")
						pages.release <- struct{}{}
					} else if arrived {
						routingCommitMu.Lock()
						pages.hold.Store("*")
						pages.release <- struct{}{}
						waited = waitLocking("(*failover).commit(")
						change.apply(f, cancel)
						routingCommitMu.Unlock()
					}
					// Then the check was applied and published, or the next one began, or the selector ended.
					counts, settled := change.counts && !xdns, ctx.Err() != nil
					for deadline := time.Now().Add(10 * time.Second); arrived && counts && !settled && time.Now().Before(deadline); time.Sleep(time.Millisecond) {
						f.mu.Lock()
						settled = f.status.Seq != seq
						f.mu.Unlock()
					}
					if arrived && !counts && !settled {
						settled = pages.next()
					}
					cancel()
					<-f.done
					if !arrived || !waited || !settled {
						t.Fatalf("%s: arrived %v, waited for the commit %v, settled %v", name, arrived, waited, settled)
					}
					if got := check.counted(f); got != counts {
						t.Errorf("%s: counted %v, want %v", name, got, counts)
					}
				}
			}
		})
	}
}
