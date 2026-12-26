package multiplex

import (
	"context"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// The cleanup of the ended XUDP sessions reads the status of every session once a minute, while a flow starts.
// Under the race detector (scripts/check-tests race) this fails when the server sets the status without the lock.
func TestAnXUDPSessionStartsWhileTheCleanupReadsIt(t *testing.T) {
	up, client := pipe.New(pipe.WithoutSizeLimit())
	_, down := pipe.New(pipe.WithoutSizeLimit())
	server := NewServerWorker(context.Background(), (&echoDispatcher{}).dispatch, &transport.Link{Reader: up, Writer: down})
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
	if err := writeFrames(&Session{ID: 1, target: peer, globalID: id, first: true}, client, buf.MultiBuffer{hello}); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); startedSession(id) == nil; runtime.Gosched() {
		sweepXUDP(time.Now())
		if time.Now().After(deadline) {
			t.Fatal("the flow did not start in 10 s")
		}
	}
}

// startedSession returns the session that has the XUDP flow with this id and has started, else nil.
func startedSession(id [8]byte) *Session {
	XUDPManager.Lock()
	defer XUDPManager.Unlock()
	x := XUDPManager.Map[id]
	if x == nil {
		return nil
	}
	x.access.Lock()
	defer x.access.Unlock()
	s := x.binding
	if s == nil {
		return nil
	}
	s.parent.RLock()
	defer s.parent.RUnlock()
	if s.phase != outputOpen {
		return nil
	}
	return s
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
			server := NewServerWorker(context.Background(), (&echoDispatcher{}).dispatch, &transport.Link{Reader: up, Writer: down})
			defer server.Close()
			clients = append(clients, client)
		}
		defer func() {
			XUDPManager.Lock()
			x := XUDPManager.Map[id]
			delete(XUDPManager.Map, id)
			XUDPManager.Unlock()
			if x != nil {
				x.expire() // ends its answers
			}
		}()
		flows.Go(func() {
			var last *Session
			for _, client := range clients {
				hello := buf.FromBytes([]byte("hello"))
				hello.UDP = &peer // the frame carries the id only then
				if err := writeFrames(&Session{ID: 1, target: peer, globalID: id, first: true}, client, buf.MultiBuffer{hello}); err != nil {
					t.Error(err)
					return
				}
				for deadline := time.Now().Add(10 * time.Second); ; runtime.Gosched() {
					if s := startedSession(id); s != nil && s != last {
						last = s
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
