package mux

import (
	"context"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

type pipeDispatcher struct{ routing.Dispatcher }

func (pipeDispatcher) Dispatch(context.Context, net.Destination) (*transport.Link, error) {
	reader, writer := pipe.New(pipe.WithoutSizeLimit())
	return &transport.Link{Reader: reader, Writer: writer}, nil
}

// The cleanup of the ended XUDP sessions reads the status of every session once a minute, while a flow starts.
// Under the race detector (scripts/check-tests race) this fails when the server sets the status without the lock.
func TestAnXUDPSessionStartsWhileTheCleanupReadsIt(t *testing.T) {
	up, client := pipe.New(pipe.WithoutSizeLimit())
	_, down := pipe.New(pipe.WithoutSizeLimit())
	server, err := NewServerWorker(context.Background(), pipeDispatcher{}, &transport.Link{Reader: up, Writer: down})
	if err != nil {
		t.Fatal(err)
	}
	id := [8]byte{'s', 't', 'a', 't', 'u', 's'}
	defer func() {
		server.Close()
		XUDPManager.Lock()
		delete(XUDPManager.Map, id)
		XUDPManager.Unlock()
	}()
	peer := net.UDPDestination(net.LocalHostIP, 9)
	hello := buf.FromBytes([]byte("hello"))
	hello.UDP = &peer // the frame carries the id only then
	flow := NewWriter(1, peer, client, protocol.TransferTypePacket, id, nil)
	if err := flow.WriteMultiBuffer(buf.MultiBuffer{hello}); err != nil {
		t.Fatal(err)
	}
	status := func() uint64 {
		XUDPManager.Lock()
		defer XUDPManager.Unlock()
		if x := XUDPManager.Map[id]; x != nil {
			return x.Status
		}
		return Initializing
	}
	for deadline := time.Now().Add(10 * time.Second); status() != Active; runtime.Gosched() {
		if time.Now().After(deadline) {
			t.Fatal("the flow did not start in 10 s")
		}
	}
}

// An app's flow comes back on a new connection while the server still starts it on the old one. Under the race detector
// this fails when the old connection's worker reads the flow's session again after the new one could replace it: it
// would send the new session's answers into its own connection.
func TestAnXUDPSessionIsTakenOverAsItStarts(t *testing.T) {
	peer := net.UDPDestination(net.LocalHostIP, 9)
	var flows sync.WaitGroup
	for flow := range byte(64) {
		id := [8]byte{'t', 'a', 'k', 'e', 'n', flow}
		var clients []*pipe.Writer
		for range 20 {
			up, client := pipe.New(pipe.WithoutSizeLimit())
			_, down := pipe.New(pipe.WithoutSizeLimit())
			server, err := NewServerWorker(context.Background(), pipeDispatcher{}, &transport.Link{Reader: up, Writer: down})
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			clients = append(clients, client)
		}
		defer func() {
			XUDPManager.Lock()
			if x := XUDPManager.Map[id]; x != nil && x.Status == Active {
				x.Interrupt() // ends the answers of a session that was closed before its worker added it
			}
			delete(XUDPManager.Map, id)
			XUDPManager.Unlock()
		}()
		flows.Go(func() {
			var last *Session
			for _, client := range clients {
				hello := buf.FromBytes([]byte("hello"))
				hello.UDP = &peer // the frame carries the id only then
				if err := NewWriter(1, peer, client, protocol.TransferTypePacket, id, nil).WriteMultiBuffer(buf.MultiBuffer{hello}); err != nil {
					t.Error(err)
					return
				}
				for deadline := time.Now().Add(10 * time.Second); ; runtime.Gosched() {
					XUDPManager.Lock()
					x := XUDPManager.Map[id]
					started := x != nil && x.Status == Active && x.Mux != last
					if started {
						last = x.Mux
					}
					XUDPManager.Unlock()
					if started {
						break
					}
					if time.Now().After(deadline) {
						t.Error("a connection did not take the flow over in 10 s")
						return
					}
				}
			}
		})
	}
	flows.Wait()
}
