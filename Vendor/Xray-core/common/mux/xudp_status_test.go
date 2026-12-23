package mux

import (
	"context"
	"runtime"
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
