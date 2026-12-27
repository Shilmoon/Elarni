//go:build (darwin && !ios) || windows || (linux && !android)

package xray

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

// Which connections a reload asks depends on whose rules it changes: with an ordinary rule all of them, in the
// tunnel's own rules or in those of another server's rule set, and none when no rule changes.
func TestWhichRulesAReloadChanges(t *testing.T) {
	const (
		app    = `{"ruleTag":"elarni-per-app-other","inboundTag":["elarni-tun"],"outboundTag":"elarni-apps-0"}`
		direct = `{"inboundTag":["elarni-apps-0"],"outboundTag":"elarni-direct"}`
		block  = `{"inboundTag":["elarni-apps-0"],"outboundTag":"elarni-block"}`
	)
	own := func(rules string) string { return `{"routing":{"rules":[` + rules + `]}}` }
	set := func(rules string) string {
		return `{"routing":{"rules":[]},"elarniRuleSets":{"sets":[{"name":"a","routing":{"rules":[` + rules + `]}}]}}`
	}
	for _, test := range []struct {
		name, before, after string
		perApp, ordinary    bool
	}{
		{"nothing", own(app + "," + direct), own(app + "," + direct), false, false},
		{"an ordinary rule", own(app + "," + direct), own(app + "," + block), false, true},
		{"a per-app rule", own(app + "," + direct), own(direct), true, false},
		{"both", own(app + "," + direct), own(block), true, true},
		{"the order of ordinary rules", own(direct + "," + block), own(block + "," + direct), false, true},
		{"an ordinary rule of a rule set", set(app + "," + direct), set(app + "," + block), false, true},
		{"rules that cannot be read", own(direct), own("1"), true, true},
	} {
		if perApp, ordinary := rulesChanged(test.before, test.after); perApp != test.perApp || ordinary != test.ordinary {
			t.Errorf("%s: per-app %t, ordinary %t; want %t and %t", test.name, perApp, ordinary, test.perApp, test.ordinary)
		}
	}
}

// ruleEdit is a tunnel whose two inbounds stand for apps that talk to two addresses, sent on by ordinary
// rules: with a per-app gate each connection is routed twice, first by the gate and then by those rules.
type ruleEdit struct {
	t              *testing.T
	gate           bool
	one, two       int // the inbounds' ports
	direct, server net.Listener
	throughDirect  <-chan net.Conn
	throughServer  <-chan net.Conn
}

func newRuleEdit(t *testing.T, gate bool, oneTo, twoTo string) *ruleEdit {
	e := &ruleEdit{t: t, gate: gate, one: freePort(t), two: freePort(t)}
	e.direct, e.throughDirect = acceptAll(t)
	e.server, e.throughServer = acceptAll(t)
	if err := RunXrayFromJSON(e.config(oneTo, twoTo)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = StopXray() })
	return e
}

func (e *ruleEdit) config(oneTo, twoTo string) string {
	inbound := func(port int, address string) any {
		return map[string]any{"tag": "elarni-tun-" + address, "listen": "127.0.0.1", "port": port, "protocol": "dokodemo-door",
			"settings": map[string]any{"network": "tcp", "address": address, "port": 443}}
	}
	tags := []string{"elarni-tun-203.0.113.1", "elarni-tun-203.0.113.2"}
	outbounds := []any{
		map[string]any{"tag": "proxy", "protocol": "freedom", "settings": map[string]any{"redirect": e.server.Addr().String()}},
		map[string]any{"tag": "elarni-direct", "protocol": "freedom", "settings": map[string]any{"redirect": e.direct.Addr().String()}},
		map[string]any{"tag": "elarni-block", "protocol": "blackhole"},
	}
	var rules []any
	if e.gate {
		outbounds = append(outbounds, map[string]any{"tag": "elarni-apps-0", "protocol": "loopback", "settings": map[string]any{"inboundTag": "elarni-apps-0"}})
		rules = append(rules, map[string]any{"type": "field", "inboundTag": tags, "network": "tcp,udp",
			"outboundTag": "elarni-apps-0", "ruleTag": "elarni-per-app-other"})
		tags = []string{"elarni-apps-0"}
	}
	rules = append(rules,
		map[string]any{"type": "field", "inboundTag": tags, "ip": []string{"203.0.113.1/32"}, "outboundTag": oneTo},
		map[string]any{"type": "field", "inboundTag": tags, "ip": []string{"203.0.113.2/32"}, "outboundTag": twoTo})
	raw, err := json.Marshal(map[string]any{"log": map[string]any{"loglevel": "none"},
		"inbounds":  []any{inbound(e.one, "203.0.113.1"), inbound(e.two, "203.0.113.2")},
		"outbounds": outbounds, "routing": map[string]any{"rules": rules}})
	if err != nil {
		e.t.Fatal(err)
	}
	return string(raw)
}

// carried is one app's connection: the app's end and the end that its outbound dialed.
type carried struct {
	t         *testing.T
	app, peer net.Conn
}

func (e *ruleEdit) open(port int, through <-chan net.Conn) *carried {
	e.t.Helper()
	app, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _ = app.Close() })
	c := &carried{t: e.t, app: app}
	if _, err := app.Write([]byte("x")); err != nil {
		e.t.Fatal(err)
	}
	select {
	case c.peer = <-through:
	case <-time.After(5 * time.Second):
		e.t.Fatal("the connection did not come through the outbound its rule names")
	}
	e.t.Cleanup(func() { _ = c.peer.Close() })
	c.reads(c.peer)
	c.carries()
	return c
}

func (c *carried) reads(from net.Conn) {
	c.t.Helper()
	_ = from.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(from, make([]byte, 1)); err != nil {
		c.t.Fatalf("the connection carries nothing: %v", err)
	}
}

// carries checks that the connection still takes data both ways.
func (c *carried) carries() {
	c.t.Helper()
	_, _ = c.app.Write([]byte("x"))
	c.reads(c.peer)
	_, _ = c.peer.Write([]byte("x"))
	c.reads(c.app)
}

// gone checks that nothing the app sends now, after the reload has returned, reaches the old route, and that
// both ends are over.
func (c *carried) gone() {
	c.t.Helper()
	_, _ = c.app.Write([]byte("late"))
	for name, end := range map[string]net.Conn{"the old route": c.peer, "the app": c.app} {
		_ = end.SetReadDeadline(time.Now().Add(2 * time.Second))
		got, err := io.ReadAll(end)
		var timeout net.Error
		if len(got) != 0 || errors.As(err, &timeout) && timeout.Timeout() {
			c.t.Fatalf("%s got %q and %v after the new rules took the connection's route away", name, got, err)
		}
	}
}

// An edit of ordinary routing rules ends each open connection that the new rules send elsewhere or block, and only
// those: a connection the user took off a route must not stay on it. So it is with a per-app gate in front, where the
// first decision about every connection is the gate's and stays the same.
func TestAnEditOfTheRulesEndsTheOpenConnectionsItMoves(t *testing.T) {
	for _, gate := range []bool{false, true} {
		for _, edit := range []struct{ name, before, after string }{
			{"from the server to Direct", "proxy", "elarni-direct"},
			{"from Direct to the server", "elarni-direct", "proxy"},
			{"from the server to Block", "proxy", "elarni-block"},
			{"from Direct to Block", "elarni-direct", "elarni-block"},
		} {
			t.Run(edit.name+map[bool]string{true: " behind a per-app gate"}[gate], func(t *testing.T) {
				e := newRuleEdit(t, gate, edit.before, "proxy")
				through := map[string]<-chan net.Conn{"proxy": e.throughServer, "elarni-direct": e.throughDirect}
				moved := e.open(e.one, through[edit.before])
				kept := e.open(e.two, e.throughServer)
				if err := ReloadRouting(e.config(edit.after, "proxy")); err != nil {
					t.Fatal(err)
				}
				moved.gone()
				kept.carries()
				if edit.after != "elarni-block" {
					e.open(e.one, through[edit.after]).carries()
				}
				kept.carries()
			})
		}
	}
}

// A reload that the core refuses, or that fails, ends nothing and leaves the rules as they were.
func TestARefusedEditOfTheRulesEndsNothing(t *testing.T) {
	e := newRuleEdit(t, false, "proxy", "proxy")
	open := e.open(e.one, e.throughServer)
	var next map[string]any
	if err := json.Unmarshal([]byte(e.config("elarni-block", "proxy")), &next); err != nil {
		t.Fatal(err)
	}
	next["dns"] = map[string]any{"servers": []string{"192.0.2.53"}}
	refused, _ := json.Marshal(next)
	if err := ReloadRouting(string(refused)); !errors.Is(err, ErrRestartNeeded) {
		t.Fatalf("another DNS section: %v", err)
	}
	if err := ReloadRouting(e.config("no-such-outbound", "proxy")); err == nil {
		// The router takes a rule whose outbound does not exist; its connections go nowhere.
		open.gone()
		if err := ReloadRouting(e.config("proxy", "proxy")); err != nil {
			t.Fatal(err)
		}
		open = e.open(e.one, e.throughServer)
	}
	delete(next, "dns")
	next["routing"] = map[string]any{"rules": []any{map[string]any{"type": "field", "ip": []string{"not an address"}, "outboundTag": "elarni-block"}}}
	broken, _ := json.Marshal(next)
	if err := ReloadRouting(string(broken)); err == nil {
		t.Fatal("rules that cannot be read were taken")
	}
	open.carries()
	e.open(e.one, e.throughServer).carries()
}
