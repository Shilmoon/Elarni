package tun

import (
	"context"
	"sync/atomic"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/xudp"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/routing"
	routing_session "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/transport"
)

// SocketFlows serves app sockets that reach the core through another inbound, each as a stream of its own,
// the way the TUN serves the UDP of an app socket (Elarni): the Apple packet bridge opens one SOCKS5 UDP
// association per app socket and sends all of that socket's destinations through it. Each socket keeps one
// outbound flow, its FakeDNS names are looked up here, a name the rules send another way gets a flow of its
// own, and each reply gets the address the app sent to (udpConnectionHandler, udpConn). There is no
// admission, idle eviction or session count: a socket's flows end when their outbound ends its link, when
// the socket is closed, or when the context it was opened with ends.
type SocketFlows struct {
	// ctx carries the instance for FakeDNS lookups
	ctx     context.Context
	fakeDNS atomic.Pointer[dns.FakeDNSEngineRev0]
	// the core's own dispatcher, which tells which names go the way of a socket's flow. The dispatcher an
	// inbound is handed cannot: app/proxyman/inbound gives its workers a mux.Server that wraps it.
	dispatcher atomic.Pointer[routing.Dispatcher]
}

// NewSocketFlows is called while the instance is built, by an inbound's constructor, with its context.
func NewSocketFlows(ctx context.Context) *SocketFlows {
	f := &SocketFlows{ctx: core.ToBackgroundDetachedContext(ctx)}
	core.OptionalFeatures(ctx, func(engine dns.FakeDNSEngine) {
		if pool, ok := engine.(dns.FakeDNSEngineRev0); ok {
			f.fakeDNS.Store(&pool)
		}
	})
	// The callback cannot fail; it runs once the instance has its dispatcher.
	core.RequireFeatures(ctx, func(dispatcher routing.Dispatcher) {
		f.dispatcher.Store(&dispatcher)
	})
	return f
}

// rules returns the core's dispatcher, nil before the instance has one: every name then stays in its
// socket's flow.
func (f *SocketFlows) rules() routing.Dispatcher {
	if dispatcher := f.dispatcher.Load(); dispatcher != nil {
		return *dispatcher
	}
	return nil
}

// SocketFlow is one app socket's flows.
type SocketFlow struct {
	udp    *udpConnectionHandler
	source net.Destination
	stop   func() bool
}

// Open starts the flows of one app socket, named by source. They end with ctx, the context of the socket's
// association. serve runs one flow to its end, dispatching it with the caller's own dispatcher; reply hands
// the app one datagram with the sender the app knows the peer by. A datagram's buffer is the caller's again
// once reply returns.
func (f *SocketFlows) Open(ctx context.Context, source net.Destination,
	serve func(ctx context.Context, destination net.Destination, link *transport.Link),
	reply func(payload []byte, sender net.Destination),
) *SocketFlow {
	handle := func(conn net.Conn, destination net.Destination) {
		flow := conn.(*udpConn)
		defer conn.Close()
		if flow.route != nil {
			// whoever waits for this flow's route learns that it is over
			defer flow.route.End()
		}
		flowCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		if !flow.attachCancel(cancel) {
			return
		}
		if flow.route != nil {
			flowCtx = routing_session.ContextWithFlowRoute(flowCtx, flow.route)
		}
		if flow.number != 0 {
			flowCtx = session.ContextWithUDPFlow(flowCtx, flow.number)
		}
		serve(flowCtx, destination, &transport.Link{
			// the dispatcher's sniffing reads with a timeout
			Reader: &buf.TimeoutWrapperReader{Reader: buf.NewReader(conn)},
			Writer: buf.NewWriter(conn),
		})
	}
	write := func(data []byte, src, _ net.Destination) error {
		reply(data, src)
		return nil // a reply the app's side fails to take never ends a flow
	}
	udp := newUdpConnectionHandler(handle, write)
	udp.numbers = new(xudp.FlowNumbers)
	udp.checkPeers = true
	udp.fake = func(address net.Address) bool { return fakeDNSAddress(f.fakeDNS.Load(), address) }
	udp.real = func(ctx context.Context, fake net.Address) (net.Address, error) {
		return fakeDNSRealAddress(ctx, f.fakeDNS.Load(), fake)
	}
	udp.nameOf = func(address net.Address) string {
		if engine := f.fakeDNS.Load(); engine != nil {
			return (*engine).GetDomainFromFakeDNS(address)
		}
		return ""
	}
	udp.realDomain = domainRealAddress
	udp.alike = func(ctx context.Context, route *routing_session.FlowRoute, dst net.Destination) bool {
		return destinationSharesRoute(ctx, f.rules(), f.fakeDNS.Load(), route, dst)
	}
	udp.inUse = func() (context.Context, uint64) { return f.ctx, 0 }
	if rules, ok := f.rules().(routeFlowRules); ok {
		udp.moves = rules.RouteGeneration
		udp.inUse = func() (context.Context, uint64) { return rules.InUseRoute(f.ctx) }
	} else if rules, ok := f.rules().(flowRules); ok {
		udp.moves = rules.Moves
		udp.inUse = func() (context.Context, uint64) { return rules.InUse(f.ctx) }
	}
	if rules, ok := f.rules().(quicRules); ok {
		// ctx has the socket's address and what its inbound sniffs, as serve gives them to each flow
		udp.noteQUIC = func(_, dst net.Destination, packets buf.MultiBuffer) bool {
			return rules.NoteQUICPeer(ctx, dst, packets)
		}
	}
	return &SocketFlow{udp: udp, source: source, stop: context.AfterFunc(ctx, udp.Close)}
}

// Send hands the socket's flows a datagram the app sent to destination; it takes payload.
func (s *SocketFlow) Send(destination net.Destination, payload *buf.Buffer) {
	s.udp.HandlePacket(s.source, destination, payload)
}

// Close ends the socket's flows; datagrams sent after it are dropped.
func (s *SocketFlow) Close() {
	s.stop()
	s.udp.Close()
}
