package net

import (
	"sync"
	"sync/atomic"
)

type socketFinder func(network, srcIP string, srcPort uint16, destIP string, destPort uint16) (int, string, string, error)

// SocketOwner is the program that owns the socket of one flow (Elarni). Android names
// only the owner of a socket that still exists, and routing asks after sniffing, up to
// 200 ms after the flow's first packet: by then a QUIC socket whose flows a Vision
// server refuses at once has often closed, and so has a TCP connection the app gave up
// on. So the TUN asks as the flow arrives, and the answer goes with the flow. It is no
// other flow's: the port is free for any app once the socket closes, so what one flow
// was found to be says nothing of the next one from that port.
type SocketOwner struct {
	find func() (int, string, string, error)

	asked chan struct{} // closed once the first lookup ended
	again sync.Once

	pid        int
	name, path string
	err        error
}

// NewSocketOwner starts find, the lookup of a flow's owner.
func NewSocketOwner(find func() (int, string, string, error)) *SocketOwner {
	o := &SocketOwner{find: find, asked: make(chan struct{})}
	go func() {
		defer close(o.asked)
		o.pid, o.name, o.path, o.err = find()
	}()
	return o
}

// Find returns the owner as FindProcess does, after waiting for the lookup made as the
// flow arrived. An owner that lookup did not find is asked for once more, and only once:
// per-app rules may block a flow for it.
func (o *SocketOwner) Find() (pid int, name, path string, err error) {
	<-o.asked
	o.again.Do(func() {
		if !o.found() {
			o.pid, o.name, o.path, o.err = o.find()
		}
	})
	return o.pid, o.name, o.path, o.err
}

func (o *SocketOwner) found() bool { return o.err == nil && o.pid >= 0 }

// Same reports whether both flows belong to one program, or neither has a known owner.
func (o *SocketOwner) Same(other *SocketOwner) bool {
	o.Find()
	other.Find()
	if !o.found() || !other.found() {
		return o.found() == other.found()
	}
	return o.pid == other.pid
}

var socketOwnerPrefetchers atomic.Int32

// HoldSocketOwnerPrefetch counts routers with process rules; while one has them,
// the TUN looks up each new flow's owner as it arrives (PrefetchSocketOwner).
func HoldSocketOwnerPrefetch(delta int32) { socketOwnerPrefetchers.Add(delta) }

func SocketOwnerPrefetchWanted() bool { return socketOwnerPrefetchers.Load() > 0 }

// prefetchSocketOwner is PrefetchSocketOwner with the system's lookup, find; nil without one.
func prefetchSocketOwner(source, destination Destination, find socketFinder) *SocketOwner {
	if find == nil || !SocketOwnerPrefetchWanted() || !source.IsValid() || !destination.IsValid() ||
		!source.Address.Family().IsIP() || !destination.Address.Family().IsIP() {
		return nil
	}
	network := destination.Network.SystemString()
	return NewSocketOwner(func() (int, string, string, error) {
		return find(network, source.Address.IP().String(), uint16(source.Port), destination.Address.IP().String(), uint16(destination.Port))
	})
}
