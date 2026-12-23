package tun

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dns/fakedns"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	featuredns "github.com/xtls/xray-core/features/dns"
	routing_session "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/transport"
)

// numberedSocket is an app socket whose flows stay open until the test ends them, as their outbound would.
type numberedSocket struct {
	*SocketFlow
	t       *testing.T
	flows   *SocketFlows
	started chan *numberedFlow
	answers chan net.Destination // the senders the app gets
}

type numberedFlow struct {
	number uint64
	to     net.Destination
	end    context.CancelFunc
	over   chan struct{}
	link   *transport.Link
}

func openNumbered(t *testing.T) *numberedSocket {
	s := &numberedSocket{
		t: t, flows: &SocketFlows{ctx: context.Background()},
		started: make(chan *numberedFlow, 16), answers: make(chan net.Destination, 16),
	}
	s.SocketFlow = s.flows.Open(context.Background(), net.UDPDestination(net.LocalHostIP, 40000),
		func(ctx context.Context, destination net.Destination, link *transport.Link) {
			ended, end := context.WithCancel(context.Background())
			flow := &numberedFlow{session.UDPFlowFromContext(ctx), destination, end, make(chan struct{}), link}
			s.started <- flow
			<-ended.Done()
			close(flow.over)
		}, func(_ []byte, sender net.Destination) { s.answers <- sender })
	t.Cleanup(s.Close)
	return s
}

// flowTo sends to a peer that has no flow, and returns the one it starts.
func (s *numberedSocket) flowTo(peer net.Destination) *numberedFlow {
	s.t.Helper()
	s.Send(peer, buf.FromBytes([]byte("datagram")))
	select {
	case flow := <-s.started:
		if flow.to != peer {
			s.t.Fatalf("a flow to %v, want %v", flow.to, peer)
		}
		s.t.Cleanup(flow.end)
		return flow
	case <-time.After(5 * time.Second):
		s.t.Fatalf("no flow started for %v", peer)
		return nil
	}
}

// join sends to a peer that belongs in one of the socket's flows, and waits until it is in.
func (s *numberedSocket) join(peer net.Destination) {
	s.t.Helper()
	s.Send(peer, buf.FromBytes([]byte("datagram")))
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		s.udp.RLock()
		joined := s.udp.hasEstablishedLocked(s.udp.udpConns[udpFlowKey{src: s.source}], peer, false)
		s.udp.RUnlock()
		if joined {
			if len(s.started) != 0 {
				s.t.Fatalf("%v started a flow", peer)
			}
			return
		}
	}
	s.t.Fatalf("%v is in no flow", peer)
}

// lose ends flows as a lost connection does, and waits until the socket has let go of them.
func (s *numberedSocket) lose(flows ...*numberedFlow) {
	s.t.Helper()
	for _, flow := range flows {
		flow.end()
		<-flow.over
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
			s.udp.RLock()
			open := false
			for conn := s.udp.udpConns[udpFlowKey{src: s.source}]; conn != nil; conn = conn.former.Load() {
				open = open || conn.number == flow.number
			}
			s.udp.RUnlock()
			if !open {
				break
			}
			if time.Now().After(deadline) {
				s.t.Fatalf("the flow to %v does not end", flow.to)
			}
		}
	}
}

func peerOn(address string, port net.Port) net.Destination {
	return net.UDPDestination(net.ParseAddress(address), port)
}

// The only flow of a socket has the number 0, whatever peer starts it again: its id is made of the socket's
// address alone, as it was before flows had numbers.
func TestTheOnlyFlowOfASocketKeepsTheNumberZero(t *testing.T) {
	s := openNumbered(t)
	for port := net.Port(1000); port < 1004; port++ {
		flow := s.flowTo(peerOn("192.0.2.1", port))
		if flow.number != 0 {
			t.Fatalf("flow %d of the socket has the number %d", port-999, flow.number)
		}
		s.lose(flow)
	}
}

// A flow that starts has the number of the ended flow its peer was in last, and one that no other flow has or had
// when the socket's ended flows do not tell. DNS flows do not count.
func TestAFlowTakesTheNumberOfTheOneItsPeerWasIn(t *testing.T) {
	s := openNumbered(t)
	v4, more, v6 := peerOn("192.0.2.1", 1000), peerOn("192.0.2.2", 1000), peerOn("2001:db8::1", 1000)
	dns := s.flowTo(peerOn("192.0.2.1", 53))
	first := s.flowTo(v4)
	s.join(more)
	second := s.flowTo(v6)
	if dns.number == 0 || first.number != 0 || second.number == 0 || second.number == dns.number {
		t.Fatalf("numbers: DNS %d, first %d, second %d", dns.number, first.number, second.number)
	}

	s.lose(first, second)
	back := s.flowTo(v6)
	if back.number != second.number {
		t.Errorf("the second flow's peer came back as %d, it was %d", back.number, second.number)
	}
	if again := s.flowTo(more); again.number != 0 { // was in the first flow, but did not start it
		t.Errorf("the first flow's peer came back as %d", again.number)
	} else {
		s.lose(again)
	}
	s.lose(back)

	// more took the first flow's number again without v4, whose own time with it still counts.
	third := s.flowTo(v4)
	if third.number != 0 {
		t.Errorf("the peer that started the first flow came back as %d", third.number)
	}
	s.lose(third)

	// Nothing tells which of its flows a peer of none belongs to.
	stranger := s.flowTo(peerOn("192.0.2.3", 1000))
	if stranger.number == 0 || stranger.number == second.number || stranger.number == dns.number {
		t.Errorf("a peer of no ended flow took the number %d", stranger.number)
	}
}

// A peer that was in two flows, one after the other, knows the port of the last.
func TestAPeerComesBackToItsLastFlow(t *testing.T) {
	s := openNumbered(t)
	routed := func(alike bool) {
		s.udp.Lock()
		defer s.udp.Unlock()
		s.udp.alike = func(context.Context, *routing_session.FlowRoute, net.Destination) bool { return alike }
	}
	one, two := peerOn("192.0.2.1", 1000), peerOn("192.0.2.2", 1000)
	both := s.flowTo(one)
	s.join(two)
	s.lose(both)
	routed(false)
	first, second := s.flowTo(two), s.flowTo(one)
	if first.number != 0 || second.number == 0 {
		t.Fatalf("numbers: %d and %d", first.number, second.number)
	}
	s.lose(second, first)
	if back := s.flowTo(one); back.number != second.number {
		t.Errorf("came back as %d, the last flow was %d", back.number, second.number)
	}
}

// Two peers of one ended flow, which the rules send different ways by the time they come back: the first has the
// flow's number, and the other must not get it while that flow lives.
func TestLiveFlowsNeverShareANumber(t *testing.T) {
	s := openNumbered(t)
	one, two := peerOn("192.0.2.1", 1000), peerOn("192.0.2.2", 1000)
	first := s.flowTo(one)
	s.join(two)
	s.lose(first)
	s.udp.Lock()
	s.udp.alike = func(context.Context, *routing_session.FlowRoute, net.Destination) bool { return false }
	s.udp.Unlock()
	if back := s.flowTo(two); back.number != 0 {
		t.Errorf("the flow's peer came back as %d", back.number)
	}
	if apart := s.flowTo(one); apart.number == 0 {
		t.Error("two flows that live have the number 0")
	}
}

// A socket remembers as many ended flows as it can have open; the peers of older ones get new numbers.
func TestASocketForgetsItsOldestEndedFlows(t *testing.T) {
	s := openNumbered(t)
	peer := func(i int) net.Destination {
		return net.UDPDestination(net.DomainAddress(string(rune('a'+i))+".test"), 1000)
	}
	var flows []*numberedFlow
	for i := range maxSocketFlows {
		flows = append(flows, s.flowTo(peer(i)))
	}
	s.lose(flows...)
	extra := s.flowTo(peer(maxSocketFlows))
	s.lose(extra)
	if back := s.flowTo(peer(0)); back.number == flows[0].number {
		t.Error("the oldest flow is not forgotten")
	}
	if back := s.flowTo(peer(1)); back.number != flows[1].number {
		t.Errorf("a remembered peer came back as %d, it was %d", back.number, flows[1].number)
	}
}

// expect passes the flow an answer that the server gives as from, and checks who the app gets it from.
func (s *numberedSocket) expect(flow *numberedFlow, from, sender net.Destination) {
	s.t.Helper()
	answer := buf.FromBytes([]byte("answer"))
	answer.UDP = &from
	if err := flow.link.Writer.WriteMultiBuffer(buf.MultiBuffer{answer}); err != nil {
		s.t.Fatal(err)
	}
	if got := <-s.answers; got != sender {
		s.t.Errorf("the app gets an answer of %v from %v, want %v", from, got, sender)
	}
}

func namedPeer(name string, port net.Port) net.Destination {
	return net.UDPDestination(net.DomainAddress(name), port)
}

// The server gives a flow the socket it kept of the ended ones that had its number, whose peers send to it still.
func TestAnswersToAnEarlierFlowKeepTheirSender(t *testing.T) {
	pool, err := fakedns.NewFakeDNSHolder()
	if err != nil {
		t.Fatal(err)
	}
	var engine featuredns.FakeDNSEngineRev0 = pool
	s := openNumbered(t)
	s.flows.fakeDNS.Store(&engine)
	first := net.UDPDestination(pool.GetFakeIPForDomain("first.test")[0], 1000)
	second := net.UDPDestination(pool.GetFakeIPForDomain("second.test")[0], 1000)
	literal := peerOn("192.0.2.1", 1000)
	s.lose(s.flowTo(first))
	s.lose(s.flowTo(literal))
	flow := s.flowTo(second)
	if flow.number != 0 {
		t.Fatalf("the flow has the number %d", flow.number)
	}
	// The server names the first peer of the session that opened the socket; the others have their addresses.
	s.expect(flow, namedPeer("first.test", 1000), first)
	s.expect(flow, literal, literal)
	s.expect(flow, peerOn("192.0.2.2", 1000), second) // the first to answer from an address the app does not know
	s.expect(flow, literal, literal)
	// not a peer that the app has sent to: the flow's own, as ever
	s.expect(flow, namedPeer("first.test", 2000), second)
	s.expect(flow, namedPeer("unknown.test", 1000), second)
	s.lose(flow)
	s.expect(s.flowTo(literal), namedPeer("second.test", 1000), second)
}

// The core may send a flow to the name it found in the first datagram, which the app does not know its peer by.
func TestAnAnswerByANameOfNoPeerIsTheFlowsOwn(t *testing.T) {
	s := openNumbered(t) // without FakeDNS
	one, two := peerOn("192.0.2.1", 1000), peerOn("192.0.2.2", 1000)
	flow := s.flowTo(one)
	s.expect(flow, namedPeer("sniffed.test", 1000), one)
	s.lose(flow)
	s.expect(s.flowTo(two), namedPeer("sniffed.test", 1000), two)
}
