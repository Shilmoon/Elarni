package proxy_test

import (
	"context"
	"errors"
	"io"
	"slices"
	"testing"
	"testing/synctest"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// carried is a flow in CarryPeers whose first peer is web, with the ends that the app and the server have.
type carried struct {
	t       *testing.T
	uplink  *pipe.Writer
	replies *pipe.Reader
	conns   []*carrier
	hang    bool // a connection stays when its reading has ended, as one does that is held up in a write
	result  error
	over    bool
}

// carrier is a connection of the flow: what it was opened for, what it carried, and the end the test gives it.
type carrier struct {
	target    net.Destination
	everyPeer bool
	got       []string
	link      *transport.Link
	fail      chan error
	ended     bool
}

var web = net.UDPDestination(net.ParseAddress("192.0.2.1"), 443)

func at(address string, port net.Port) *net.Destination {
	peer := net.UDPDestination(net.ParseAddress(address), port)
	return &peer
}

// silent takes the log. The core's own handler starts a goroutine that synctest.Wait waits for without end.
type silent struct{}

func (silent) Handle(log.Message) {}

func carry(t *testing.T) *carried {
	log.RegisterHandler(silent{})
	uplink, up := pipe.New(pipe.WithoutSizeLimit())
	down, replies := pipe.New(pipe.WithoutSizeLimit())
	f := &carried{t: t, uplink: up, replies: down}
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: web}})
	go func() {
		f.result = proxy.CarryPeers(ctx, &transport.Link{Reader: uplink, Writer: replies}, func(ctx context.Context, link *transport.Link, everyPeer bool) error {
			outbounds := session.OutboundsFromContext(ctx)
			c := &carrier{target: outbounds[len(outbounds)-1].Target, everyPeer: everyPeer, link: link, fail: make(chan error, 1)}
			f.conns = append(f.conns, c)
			read := make(chan error, 1)
			go func() {
				for {
					mb, err := link.Reader.ReadMultiBuffer()
					for _, b := range mb {
						to := "-"
						if b.UDP != nil {
							to = b.UDP.NetAddr()
						}
						c.got = append(c.got, b.String()+" "+to)
					}
					if err != nil {
						read <- err
						return
					}
				}
			}()
			defer func() { c.ended = true }()
			select {
			case err := <-c.fail:
				return err
			case err := <-read:
				if f.hang {
					return <-c.fail
				}
				if err == io.EOF {
					return nil
				}
				return err
			}
		})
		uplink.Interrupt() // as the outbound's handler does
		f.over = true
	}()
	return f
}

func (f *carried) send(peer *net.Destination, data string) {
	b := buf.FromBytes([]byte(data))
	b.UDP = peer
	if err := f.uplink.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
		f.t.Fatal(err)
	}
	synctest.Wait()
}

func (f *carried) expect(what string, conns ...carrier) {
	f.t.Helper()
	if len(f.conns) != len(conns) {
		f.t.Fatalf("%s: %d connections, want %d", what, len(f.conns), len(conns))
	}
	for i, want := range conns {
		if got := f.conns[i]; got.target != want.target || got.everyPeer != want.everyPeer || got.ended != want.ended || !slices.Equal(got.got, want.got) {
			f.t.Errorf("%s: connection %d is %v, %v, ended %v, carried %q", what, i, got.target, got.everyPeer, got.ended, got.got)
		}
	}
}

// The plain request carries the first peer alone. The others have one connection with their addresses.
func TestAPlainRequestCarriesOnlyItsPeer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := carry(t)
		f.send(nil, "a")
		f.send(at("192.0.2.1", 443), "b")
		f.expect("one peer", carrier{target: web, got: []string{"a -", "b 192.0.2.1:443"}})
		f.send(at("192.0.2.1", 3478), "c")
		f.send(at("192.0.2.2", 443), "d")
		f.send(nil, "e")
		f.expect("three peers", carrier{target: web, got: []string{"a -", "b 192.0.2.1:443", "e -"}},
			carrier{target: *at("192.0.2.1", 3478), everyPeer: true, got: []string{"c 192.0.2.1:3478", "d 192.0.2.2:443"}})
		for i, conn := range f.conns {
			if err := conn.link.Writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte{'0' + byte(i)})}); err != nil {
				t.Fatal(err)
			}
		}
		// A server may leave out who an answer is from: then it is the peer that the connection was opened for.
		if got, err := f.replies.ReadMultiBuffer(); got.String() != "01" || err != nil {
			t.Errorf("the app read %q, %v", got, err)
		} else if got[0].UDP != nil || got[1].UDP == nil || *got[1].UDP != *at("192.0.2.1", 3478) {
			t.Errorf("the answers are from %v and %v", got[0].UDP, got[1].UDP)
		}
		f.uplink.Close()
		synctest.Wait()
		if !f.over || f.result != nil {
			t.Errorf("the app's side ended, the flow is over: %v, %v", f.over, f.result)
		}
	})
}

// A flow with one peer ends with its connection, as without CarryPeers.
func TestAPlainRequestAloneEndsItsFlow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, broken := carry(t), errors.New("broken")
		f.send(nil, "a")
		f.conns[0].fail <- broken
		synctest.Wait()
		if !f.over || f.result != broken {
			t.Errorf("over: %v, %v", f.over, f.result)
		}

		f = carry(t)
		f.send(nil, "a")
		if err := f.conns[0].link.Writer.(io.Closer).Close(); err != nil { // the server has ended the connection
			t.Fatal(err)
		}
		if _, err := f.replies.ReadMultiBuffer(); err != io.EOF {
			t.Errorf("the app's side ends with %v", err)
		}
		f.conns[0].fail <- nil
		synctest.Wait()
		if !f.over || f.result != nil {
			t.Errorf("over: %v, %v", f.over, f.result)
		}
	})
}

// A call goes on when the peer it began with is silent for too long, and then carries that one, too.
func TestTheOtherPeersOutliveAPlainRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, broken := carry(t), errors.New("broken")
		f.send(nil, "a")
		f.send(at("192.0.2.2", 5000), "b")
		f.conns[0].fail <- nil
		synctest.Wait()
		f.send(nil, "c")
		f.send(at("192.0.2.2", 5000), "d")
		f.expect("the first has ended", carrier{target: web, got: []string{"a -"}, ended: true},
			carrier{target: *at("192.0.2.2", 5000), everyPeer: true, got: []string{"b 192.0.2.2:5000", "c 192.0.2.1:443", "d 192.0.2.2:5000"}})
		if f.over {
			t.Fatal("the flow ended with its first peer's connection")
		}
		f.conns[1].fail <- broken
		synctest.Wait()
		if !f.over || f.result != broken {
			t.Errorf("over: %v, %v", f.over, f.result)
		}
	})
}

// A server can end the flow of the other peers and keep the connection. Their next datagram opens another.
func TestAnEndedFlowOfTheOtherPeersIsOpenedAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := carry(t)
		f.send(nil, "a")
		f.send(at("192.0.2.2", 5000), "b")
		if err := common.Close(f.conns[1].link.Writer); err != nil { // as an outbound does then
			t.Fatal(err)
		}
		synctest.Wait()
		f.send(at("192.0.2.2", 5000), "c")
		f.send(nil, "d")
		f.expect("the second was ended", carrier{target: web, got: []string{"a -", "d -"}},
			carrier{target: *at("192.0.2.2", 5000), everyPeer: true, got: []string{"b 192.0.2.2:5000"}, ended: true},
			carrier{target: *at("192.0.2.2", 5000), everyPeer: true, got: []string{"c 192.0.2.2:5000"}})
		f.uplink.Close()
		synctest.Wait()
	})
}

// An empty datagram is never sent. The other peers' connection is that of the first one which is.
func TestAnEmptyDatagramOpensNoConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := carry(t)
		f.send(nil, "a")
		empty, c := buf.New(), buf.FromBytes([]byte("c"))
		empty.UDP, c.UDP = at("192.0.2.2", 5000), at("192.0.2.3", 5000)
		if err := f.uplink.WriteMultiBuffer(buf.MultiBuffer{empty, c}); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		f.expect("an empty one came first", carrier{target: web, got: []string{"a -"}},
			carrier{target: *at("192.0.2.3", 5000), everyPeer: true, got: []string{"c 192.0.2.3:5000"}})
		if err := f.conns[1].link.Writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("1"))}); err != nil {
			t.Fatal(err)
		}
		if got, err := f.replies.ReadMultiBuffer(); err != nil || got[0].UDP == nil || *got[0].UDP != *at("192.0.2.3", 5000) {
			t.Errorf("the answer is %v, %v", got, err)
		}
		f.uplink.Close()
		synctest.Wait()
	})
}

// Once the server has ended the other peers' flow, its connection gets no more datagrams, however long it stays.
func TestAnEndedConnectionOfTheOtherPeersIsLeftAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, broken := carry(t), errors.New("broken")
		f.hang = true
		f.send(nil, "a")
		f.send(at("192.0.2.2", 5000), "b")
		if err := common.Close(f.conns[1].link.Writer); err != nil {
			t.Fatal(err)
		}
		f.send(at("192.0.2.2", 5000), "c")
		f.conns[1].fail <- broken // its end is not that of the new one
		synctest.Wait()
		f.send(at("192.0.2.2", 5000), "d")
		f.expect("the second was ended", carrier{target: web, got: []string{"a -"}},
			carrier{target: *at("192.0.2.2", 5000), everyPeer: true, got: []string{"b 192.0.2.2:5000"}, ended: true},
			carrier{target: *at("192.0.2.2", 5000), everyPeer: true, got: []string{"c 192.0.2.2:5000", "d 192.0.2.2:5000"}})

		f.conns[0].fail <- nil
		synctest.Wait()
		if f.over {
			t.Fatal("the flow ended with its first peer's connection")
		}
		if err := common.Close(f.conns[2].link.Writer); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if !f.over || f.result != nil {
			t.Errorf("the server has ended both, the flow is over: %v, %v", f.over, f.result)
		}
		late := buf.FromBytes([]byte("e"))
		late.UDP = at("192.0.2.2", 5000)
		if err := f.uplink.WriteMultiBuffer(buf.MultiBuffer{late}); err == nil { // else its sender opens no new flow
			t.Error("the flow that is over took a datagram")
		}
		f.conns[2].fail <- broken
		synctest.Wait()
		if len(f.conns) != 3 || f.result != nil {
			t.Errorf("%d connections, %v", len(f.conns), f.result)
		}
	})
}

// The loss of the other peers' connection does not touch the first one's, and their next datagram opens another.
func TestAPlainRequestOutlivesTheOtherPeers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := carry(t)
		f.send(nil, "a")
		f.send(at("192.0.2.2", 5000), "b")
		f.conns[1].fail <- errors.New("broken")
		synctest.Wait()
		f.send(nil, "c")
		f.send(at("192.0.2.3", 5000), "d")
		f.expect("the second was lost", carrier{target: web, got: []string{"a -", "c -"}},
			carrier{target: *at("192.0.2.2", 5000), everyPeer: true, got: []string{"b 192.0.2.2:5000"}, ended: true},
			carrier{target: *at("192.0.2.3", 5000), everyPeer: true, got: []string{"d 192.0.2.3:5000"}})
		f.uplink.Close()
		synctest.Wait()
		if !f.over {
			t.Error("the app's side ended, the flow did not")
		}
	})
}
