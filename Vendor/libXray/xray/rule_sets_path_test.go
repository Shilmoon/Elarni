package xray

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"golang.org/x/net/dns/dnsmessage"
)

// Elarni: the rule sets of rule_sets_test.go again, with what a real tunnel has in the places
// where those tests have a stand-in. The servers are proxy servers, one the core speaks VLESS to
// and one it speaks Shadowsocks to, not addresses a direct outbound is redirected to. Each DNS asks a name server that listens, and
// counts what it is asked: the DNS of the rules that are not in use must be asked nothing by the
// apps. The apps' own queries come in by a UDP socket and are answered by the DNS outbound, with
// the settings each rule set has for it.

// pathUser is the user, and the password, of the proxy servers.
const pathUser = "5783a3e7-e373-51cd-8642-c83782b807c5"

// pathNames is a name server on a loopback UDP port. It answers A and AAAA from its records, TXT
// with its own name, and the rest empty.
type pathNames struct {
	name    string
	port    int
	records map[string]string

	mu    sync.Mutex
	asked map[string]int
	// TXT answers wait for late, when it is set.
	late chan struct{}
}

func newPathNames(t *testing.T, name string, records map[string]string) *pathNames {
	t.Helper()
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	names := &pathNames{name: name, port: socket.LocalAddr().(*net.UDPAddr).Port, records: records, asked: map[string]int{}}
	go func() {
		for {
			packet := make([]byte, 1500)
			n, from, err := socket.ReadFrom(packet)
			if err != nil {
				return
			}
			var parser dnsmessage.Parser
			header, err := parser.Start(packet[:n])
			if err != nil {
				continue
			}
			question, err := parser.Question()
			if err != nil {
				continue
			}
			asked := strings.TrimSuffix(question.Name.String(), ".")
			names.mu.Lock()
			names.asked[asked+" "+question.Type.String()]++
			late := names.late
			names.mu.Unlock()
			go func() {
				answer := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: header.ID, Response: true, RecursionAvailable: true})
				_ = answer.StartQuestions()
				_ = answer.Question(question)
				_ = answer.StartAnswers()
				resource := dnsmessage.ResourceHeader{Name: question.Name, Type: question.Type, Class: dnsmessage.ClassINET, TTL: 60}
				switch address := net.ParseIP(names.records[asked]); {
				case question.Type == dnsmessage.TypeA && address.To4() != nil:
					_ = answer.AResource(resource, dnsmessage.AResource{A: [4]byte(address.To4())})
				case question.Type == dnsmessage.TypeAAAA && address != nil && address.To4() == nil:
					_ = answer.AAAAResource(resource, dnsmessage.AAAAResource{AAAA: [16]byte(address)})
				case question.Type == dnsmessage.TypeTXT:
					if late != nil {
						<-late
					}
					_ = answer.TXTResource(resource, dnsmessage.TXTResource{TXT: []string{names.name}})
				}
				if reply, err := answer.Finish(); err == nil {
					_, _ = socket.WriteTo(reply, from)
				}
			}()
		}
	}()
	return names
}

// count is how many queries of the type came for the name.
func (n *pathNames) count(name string, kind dnsmessage.Type) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.asked[name+" "+kind.String()]
}

// total is how many queries came.
func (n *pathNames) total() (total int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, count := range n.asked {
		total += count
	}
	return total
}

// hold makes the TXT answers from now wait for the returned release.
func (n *pathNames) hold() (release func()) {
	late := make(chan struct{})
	n.mu.Lock()
	n.late = late
	n.mu.Unlock()
	return sync.OnceFunc(func() { close(late) })
}

// pathEcho answers each datagram with its name and the datagram, as what a proxy server reaches
// for an app's UDP socket. A datagram that begins with "late" is answered when release is called.
type pathEcho struct {
	mu      sync.Mutex
	waiting int
	late    chan struct{}
}

func newPathEcho(t *testing.T, name string, socket net.PacketConn) *pathEcho {
	t.Helper()
	echo := &pathEcho{late: make(chan struct{})}
	t.Cleanup(echo.release)
	go func() {
		for {
			packet := make([]byte, 1500)
			n, from, err := socket.ReadFrom(packet)
			if err != nil {
				return
			}
			go func() {
				if strings.HasPrefix(string(packet[:n]), "late") {
					echo.mu.Lock()
					echo.waiting++
					echo.mu.Unlock()
					<-echo.late
				}
				_, _ = socket.WriteTo([]byte(name+" "+string(packet[:n])), from)
			}()
		}
	}()
	return echo
}

func (e *pathEcho) release() {
	e.mu.Lock()
	defer e.mu.Unlock()
	select {
	case <-e.late:
	default:
		close(e.late)
	}
}

// held is how many datagrams wait for release.
func (e *pathEcho) held() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.waiting
}

// pathCore is a core between an app and two proxy servers. Behind the server "a" are the site
// and the echo "a", behind "b" those of "b"; the direct outbound leads to "side". The server "b"
// is known by a name that only the name server of its rule set has an address for that anything
// listens at. The names are the fixture's own: what the core's DNS answered is remembered for
// the whole process.
type pathCore struct {
	failoverCore
	server, site string
	own, other   *pathNames
	// What the servers reach for a UDP socket, and the direct outbound.
	aEcho, bEcho, sideEcho *pathEcho
	aPort, bPort           int
}

func newPathCore(t *testing.T) *pathCore {
	t.Helper()
	c := &pathCore{failoverCore: failoverCore{t: t, port: freePort(t)}}
	server := func(name string) (*failoverServer, *pathEcho) {
		site, socket := newFailoverServerWithUDP(t, name)
		return site, newPathEcho(t, name, socket)
	}
	c.a, c.aEcho = server("a")
	c.b, c.bEcho = server("b")
	c.side, c.sideEcho = server("side")
	c.server, c.site = fmt.Sprintf("b-proxy-%d.test", c.port), fmt.Sprintf("site-%d.test", c.port)
	c.own = newPathNames(t, "own", map[string]string{c.server: "127.0.0.9", c.site: "192.0.2.10"})
	c.other = newPathNames(t, "other", map[string]string{c.server: "127.0.0.1", c.site: "198.51.100.10"})
	// Two protocols: these servers run in one process, and two VLESS servers there would share what
	// a server keeps of a client's UDP socket (XUDP), as two machines do not.
	c.aPort = c.proxyServer(c.a, "vless", map[string]any{"clients": []any{map[string]any{"id": pathUser}}, "decryption": "none"})
	c.bPort = c.proxyServer(c.b, "shadowsocks", map[string]any{"method": "aes-128-gcm", "password": pathUser, "network": "tcp,udp"})
	t.Cleanup(func() { _ = StopXray() })
	return c
}

// proxyServer starts a proxy server that sends what it is given to the site, and to the echo at
// the site's port.
func (c *pathCore) proxyServer(site *failoverServer, protocol string, settings map[string]any) int {
	c.t.Helper()
	port := freePort(c.t)
	config, err := json.Marshal(map[string]any{
		"log":      map[string]any{"loglevel": "none"},
		"inbounds": []any{map[string]any{"listen": "127.0.0.1", "port": port, "protocol": protocol, "settings": settings}},
		// A server reaches no loopback address unless it is told to.
		"outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]any{"redirect": site.address,
			"finalRules": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.1/32"}}}}}},
	})
	if err != nil {
		c.t.Fatal(err)
	}
	server, err := StartXrayFromJSON(string(config))
	if err != nil {
		c.t.Fatal(err)
	}
	c.t.Cleanup(func() { _ = server.Close() })
	return port
}

// pathRouting is the routing of a tunnel: the queries of its own DNS (tag) and what its DNS
// outbound sends on leave directly, the apps' queries go to the DNS outbound, the name direct
// goes direct and the rest to the server member.
func pathRouting(tag, direct, member string) map[string]any {
	return map[string]any{"domainStrategy": "AsIs",
		"rules": []any{
			map[string]any{"type": "field", "inboundTag": []string{tag, "dns-client"}, "outboundTag": "dns-direct"},
			map[string]any{"type": "field", "inboundTag": []string{"in"}, "port": 53, "outboundTag": "dns-out"},
			map[string]any{"type": "field", "inboundTag": []string{"in"}, "domain": []string{"full:" + direct}, "outboundTag": "direct"},
			map[string]any{"type": "field", "network": "tcp,udp", "balancerTag": "elarni-failover"},
		},
		"balancers": []any{map[string]any{"tag": "elarni-failover", "selector": []string{"elarni-exact:" + member}}}}
}

// forward is the settings of the DNS outbound of a tunnel whose name server is names: it answers
// A and AAAA from the tunnel's DNS, and sends the other queries on to the name server
// (dns_forward_settings of the Rust compiler).
func forward(names *pathNames) map[string]any {
	return map[string]any{"address": "127.0.0.1", "port": names.port, "network": "",
		"rules": []any{map[string]any{"action": "hijack", "qType": "1,28"}, map[string]any{"action": "direct"}}}
}

func pathDNS(tag string, names *pathNames) map[string]any {
	return map[string]any{"tag": tag, "servers": []any{map[string]any{"address": "127.0.0.1", "port": names.port}}}
}

func (c *pathCore) otherSet() map[string]any {
	return map[string]any{"name": "other", "members": []string{"b"}, "routing": pathRouting("dns-other", "moved.test", "b"), "dns": pathDNS("dns-other", c.other),
		"dnsOutbounds": map[string]any{"dns-out": forward(c.other)}}
}

func (c *pathCore) run(sets ...any) *pathCore {
	c.t.Helper()
	server := func(tag, protocol string, settings map[string]any) map[string]any {
		// As the app's server outbounds: the tunnel's DNS finds the server.
		return map[string]any{"tag": tag, "protocol": protocol, "settings": settings,
			"streamSettings": map[string]any{"sockopt": map[string]any{"domainStrategy": "UseIP"}}}
	}
	config := map[string]any{
		"log":    map[string]any{"loglevel": "none"},
		"policy": map[string]any{"levels": map[string]any{"0": map[string]any{"downlinkOnly": 0}}},
		"inbounds": []any{map[string]any{"tag": "in", "listen": "127.0.0.1", "port": c.port, "protocol": "socks",
			"settings": map[string]any{"auth": "noauth", "udp": true, "ip": "127.0.0.1"}}},
		"outbounds": []any{
			server("a", "vless", map[string]any{"vnext": []any{map[string]any{"address": "127.0.0.1", "port": c.aPort,
				"users": []any{map[string]any{"id": pathUser, "encryption": "none"}}}}}),
			server("b", "shadowsocks", map[string]any{"servers": []any{map[string]any{"address": c.server, "port": c.bPort,
				"method": "aes-128-gcm", "password": pathUser}}}),
			map[string]any{"tag": "direct", "protocol": "freedom", "settings": map[string]any{"redirect": c.side.address}},
			map[string]any{"tag": "dns-direct", "protocol": "freedom"},
			// As the app's DNS outbound: what it sends on comes back in by a loopback, to be routed.
			map[string]any{"tag": "dns-forward", "protocol": "loopback", "settings": map[string]any{"inboundTag": "dns-client"}},
			map[string]any{"tag": "dns-out", "protocol": "dns", "settings": forward(c.own),
				"streamSettings": map[string]any{"sockopt": map[string]any{"dialerProxy": "dns-forward"}}},
		},
		"routing": pathRouting("dns-own", "direct.test", "a"),
		"dns":     pathDNS("dns-own", c.own),
	}
	if len(sets) != 0 {
		config["elarniRuleSets"] = map[string]any{"sets": sets}
	}
	raw, err := json.Marshal(config)
	if err != nil {
		c.t.Fatal(err)
	}
	if err := RunXrayFromJSON(string(raw)); err != nil {
		c.t.Fatal(err)
	}
	if status, _ := ReadRuleSets(); len(status.Installed) != len(sets) {
		c.t.Fatalf("the core reports %+v, want every rule set installed", status)
	}
	return c
}

// running is the running core, as the tests of rule_sets_test.go read it.
func (c *pathCore) running() *setsCore { return &setsCore{failoverCore: c.failoverCore} }

// move puts the tunnel on a server, under its rule set.
func (c *pathCore) move(member, set string) {
	c.t.Helper()
	if _, err := c.running().router().Select("elarni-failover", member, set); err != nil {
		c.t.Fatal(err)
	}
}

func (c *pathCore) get(host string) string {
	return c.fetch(host, "/", 5*time.Second)
}

// pathSocket is an app's UDP socket behind the core's SOCKS inbound.
type pathSocket struct {
	t       *testing.T
	control net.Conn
	socket  *net.UDPConn
	next    uint16
}

func (c *pathCore) socket() *pathSocket {
	c.t.Helper()
	control, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", c.port), 5*time.Second)
	if err != nil {
		c.t.Fatal(err)
	}
	c.t.Cleanup(func() { _ = control.Close() })
	_ = control.SetDeadline(time.Now().Add(5 * time.Second))
	reply := make([]byte, 10)
	// No authentication; then a UDP association for whatever address this side sends from.
	if _, err := control.Write([]byte{5, 1, 0}); err != nil {
		c.t.Fatal(err)
	}
	if _, err := io.ReadFull(control, reply[:2]); err != nil || reply[1] != 0 {
		c.t.Fatalf("the SOCKS greeting: %v, % x", err, reply[:2])
	}
	if _, err := control.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		c.t.Fatal(err)
	}
	if _, err := io.ReadFull(control, reply); err != nil || reply[1] != 0 || reply[3] != 1 {
		c.t.Fatalf("the UDP association: %v, % x", err, reply)
	}
	_ = control.SetDeadline(time.Time{})
	socket, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IP(reply[4:8]), Port: int(binary.BigEndian.Uint16(reply[8:10]))})
	if err != nil {
		c.t.Fatal(err)
	}
	c.t.Cleanup(func() { _ = socket.Close() })
	return &pathSocket{t: c.t, control: control, socket: socket}
}

func (s *pathSocket) send(to string, payload []byte) {
	s.t.Helper()
	peer := netip.MustParseAddrPort(to)
	address := peer.Addr().As4()
	packet := binary.BigEndian.AppendUint16(append([]byte{0, 0, 0, 1}, address[:]...), peer.Port())
	if _, err := s.socket.Write(append(packet, payload...)); err != nil {
		s.t.Fatal(err)
	}
}

// receive is the next datagram for the socket, without the address it came from; ok is false when
// none came in time.
func (s *pathSocket) receive(timeout time.Duration) (payload []byte, ok bool) {
	s.t.Helper()
	_ = s.socket.SetReadDeadline(time.Now().Add(timeout))
	packet := make([]byte, 2048)
	n, err := s.socket.Read(packet)
	if err != nil || n < 10 {
		return nil, false
	}
	switch packet[3] {
	case 1:
		return packet[10:n], true
	case 4:
		return packet[22:n], true
	}
	s.t.Fatalf("a datagram from an address of the kind %d", packet[3])
	return nil, false
}

// echoes waits for the answers to what the socket sent, in any order.
func (s *pathSocket) echoes(want ...string) {
	s.t.Helper()
	missing := map[string]bool{}
	for _, payload := range want {
		missing[payload] = true
	}
	for len(missing) != 0 {
		payload, ok := s.receive(5 * time.Second)
		if !ok {
			s.t.Fatalf("the socket did not get %q", keysOf(missing))
		}
		if !missing[string(payload)] {
			s.t.Fatalf("the socket got %q, it waits for %q", payload, keysOf(missing))
		}
		delete(missing, string(payload))
	}
}

func keysOf(set map[string]bool) (keys []string) {
	for key := range set {
		keys = append(keys, key)
	}
	return keys
}

// ask sends a query to the resolver the app was told, and returns its number.
func (s *pathSocket) ask(name string, kind dnsmessage.Type) uint16 {
	s.t.Helper()
	s.next++
	query := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: s.next, RecursionDesired: true})
	_ = query.StartQuestions()
	_ = query.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name + "."), Type: kind, Class: dnsmessage.ClassINET})
	packet, err := query.Finish()
	if err != nil {
		s.t.Fatal(err)
	}
	s.send("10.9.9.9:53", packet)
	return s.next
}

// answer is what the answer to the query id holds: the address of an A record, the text of a TXT
// record, or nothing.
func (s *pathSocket) answer(id uint16) string {
	s.t.Helper()
	packet, ok := s.receive(5 * time.Second)
	if !ok {
		s.t.Fatalf("the query %d got no answer", id)
	}
	var message dnsmessage.Message
	if err := message.Unpack(packet); err != nil {
		s.t.Fatal(err)
	}
	if message.ID != id {
		s.t.Fatalf("the answer to the query %d came, the socket waits for %d", message.ID, id)
	}
	for _, record := range message.Answers {
		switch body := record.Body.(type) {
		case *dnsmessage.AResource:
			return net.IP(body.A[:]).String()
		case *dnsmessage.TXTResource:
			return strings.Join(body.TXT, "")
		}
	}
	return ""
}

func (s *pathSocket) lookup(name string, kind dnsmessage.Type) string {
	s.t.Helper()
	return s.answer(s.ask(name, kind))
}

// The apps' names follow the tunnel to the DNS of the server it moves to, through real name
// servers and a real proxy server: a socket that asks before and after the move is answered by
// the name server of the rules in use when each query comes, of the type the core answers itself
// and of the type it sends on; the name server of the rules that are not in use is asked nothing;
// and an answer that was on its way at the move still comes.
func TestAMoveTakesTheNamesOfTheAppsToTheNameServerOfTheServerMovedTo(t *testing.T) {
	c := newPathCore(t)
	c.run(c.otherSet())
	socket := c.socket()
	if address, text := socket.lookup(c.site, dnsmessage.TypeA), socket.lookup(c.site, dnsmessage.TypeTXT); address != "192.0.2.10" || text != "own" {
		t.Fatalf("under the tunnel's own rules the name is at %q and its text is %q", address, text)
	}
	if moved := c.get("moved.test"); moved != "a" {
		t.Fatalf("under the tunnel's own rules moved.test went to %q", moved)
	}
	if asked := c.other.total(); asked != 0 {
		t.Fatalf("the name server of a rule set that stands by was asked %d queries", asked)
	}
	// An answer the name server gives after the move.
	release := c.own.hold()
	defer release()
	late := socket.ask("late."+c.site, dnsmessage.TypeTXT)
	waitCondition(t, 5*time.Second, "the query that is sent on did not reach the name server", func() bool {
		return c.own.count("late."+c.site, dnsmessage.TypeTXT) != 0
	})
	c.move("b", "other")
	before := c.own.total()
	if address, text := socket.lookup(c.site, dnsmessage.TypeA), socket.lookup(c.site, dnsmessage.TypeTXT); address != "198.51.100.10" || text != "other" {
		t.Fatalf("under the rule set of the server moved to the name is at %q and its text is %q", address, text)
	}
	// The server moved to is found by its own DNS, and carries the traffic.
	if direct, moved := c.get("direct.test"), c.get("moved.test"); direct != "b" || moved != "side" {
		t.Fatalf("on the server moved to direct.test went to %q and moved.test to %q", direct, moved)
	}
	if asked := c.own.total() - before; asked != 0 {
		t.Fatalf("the name server of the rules the tunnel left was asked %d queries after the move", asked)
	}
	if asked := c.own.count(c.server, dnsmessage.TypeA); asked != 0 {
		t.Fatalf("the name server of the tunnel's own rules was asked %d times for the server of another rule set", asked)
	}
	release()
	if text := socket.answer(late); text != "own" {
		t.Fatalf("the answer that was on its way at the move holds %q", text)
	}
}

// An app's UDP socket that was open at the move keeps the peers it had on the server they were
// reached by, through a real proxy server: what it sends them goes on by that server, and their
// answers come, also one that was on its way. A peer it first sends to after the move is reached
// by the server in use.
func TestAMoveLeavesThePeersOfAnOpenSocketOnTheirServer(t *testing.T) {
	c := newPathCore(t)
	c.run(c.otherSet())
	socket := c.socket()
	const old, fresh = "10.1.1.1:7000", "10.1.1.2:7000"
	socket.send(old, []byte("one"))
	socket.echoes("a one")
	socket.send(old, []byte("late two"))
	waitCondition(t, 5*time.Second, "the datagram did not reach what the server reaches", func() bool { return c.aEcho.held() != 0 })
	c.move("b", "other")
	socket.send(fresh, []byte("three"))
	socket.send(old, []byte("four"))
	socket.echoes("b three", "a four")
	c.aEcho.release()
	socket.echoes("a late two")
	// And back: the peer of the server moved to stays there, the next new one is on the first.
	c.move("a", "")
	socket.send(fresh, []byte("five"))
	socket.send("10.1.1.3:7000", []byte("six"))
	socket.echoes("b five", "a six")
}

// The selector checks a backup that stands by through that backup's own name server, which no
// app has asked, and moves the tunnel to it when the server in use goes silent, and back: with
// real proxy servers, whose first bytes are a header the server answers nothing to.
func TestFailoverChecksAndTakesARealBackupByItsOwnNameServer(t *testing.T) {
	c := newPathCore(t)
	c.run(c.otherSet())
	if err := c.running().startSelector("a", "b"); err != nil {
		t.Fatal(err)
	}
	if direct, moved := c.get("direct.test"), c.get("moved.test"); direct != "side" || moved != "a" {
		t.Fatalf("on the selected server direct.test went to %q and moved.test to %q", direct, moved)
	}
	c.a.silent.Store(true)
	go c.get("moved.test") // traffic that waits for the server
	status := waitFailover(t, "move to the backup", func(status FailoverStatus) bool { return status.Active == "b" })
	sets := map[string]string{}
	for _, member := range status.Members {
		sets[member.Tag] = member.Set
	}
	if sets["a"] != "" || sets["b"] != "other" {
		t.Fatalf("the selector reports the rule sets %v of its servers", sets)
	}
	if c.other.count(c.server, dnsmessage.TypeA) == 0 {
		t.Fatal("the backup was checked, and its name server was not asked for its server")
	}
	if asked := c.own.count(c.server, dnsmessage.TypeA); asked != 0 {
		t.Fatalf("the name server of the rules in use was asked %d times for the server of a backup", asked)
	}
	if c.running().dns().Answered(c.server, xnet.ParseAddress("127.0.0.1").IP()) {
		t.Error("the check of a server that stood by was recorded as an answer to an app")
	}
	if direct, moved := c.get("direct.test"), c.get("moved.test"); direct != "b" || moved != "side" {
		t.Fatalf("on the backup direct.test went to %q and moved.test to %q", direct, moved)
	}
	if status := c.running().status(); status.Set != "other" || status.Member != "b" {
		t.Fatalf("the core reports %+v after the move", status)
	}
	c.a.silent.Store(false)
	c.b.silent.Store(true)
	go c.get("direct.test")
	waitFailover(t, "move back", func(status FailoverStatus) bool { return status.Active == "a" })
	if direct, moved := c.get("direct.test"), c.get("moved.test"); direct != "side" || moved != "a" {
		t.Fatalf("back on the selected server direct.test went to %q and moved.test to %q", direct, moved)
	}
}
