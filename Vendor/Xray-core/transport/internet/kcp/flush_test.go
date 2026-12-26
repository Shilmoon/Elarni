package kcp

import (
	"sync/atomic"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

// nobody takes what a connection sends and never answers.
type nobody struct{}

func (nobody) Write(b []byte) (int, error) { return len(b), nil }
func (nobody) Close() error                { return nil }

// A packet arrives, or the state changes, while a flush runs: that is later than the time the flush took. The flush
// must take it for now, not for 49 days ago, when every limit has passed and the connection ends.
func TestAFlushEndsNothingForATimeAheadOfItsOwn(t *testing.T) {
	for name, state := range map[string]State{
		"active": StateActive, "closed here": StateReadyToClose, "ended here": StateTerminating, "ended by the peer": StatePeerTerminating,
	} {
		t.Run(name, func(t *testing.T) {
			address := &net.UDPAddr{IP: net.LocalHostIP.IP(), Port: 1}
			conn := NewConnection(ConnMetadata{LocalAddr: address, RemoteAddr: address, Conversation: 1}, nobody{}, nobody{}, NewConfig().(*Config))
			t.Cleanup(func() { conn.SetState(StateTerminated) })
			conn.sendingWorker.Push(buf.New()) // a closed connection stays until this is sent
			conn.SetState(state)
			for _, at := range []*uint32{&conn.lastIncomingTime, &conn.stateBeginTime, &conn.lastPingTime} {
				atomic.StoreUint32(at, conn.Elapsed()+1000)
			}
			conn.flush()
			if got := conn.State(); got != state {
				t.Fatalf("the flush took the connection from state %d to %d", state, got)
			}
		})
	}
}
