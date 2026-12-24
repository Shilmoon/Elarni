package proxy

import (
	"context"
	"io"
	"sync"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// Elarni: a UDP request of VLESS or VMess has one address, in its header. The packets after it carry none, and the
// server sends every one there, so they use XUDP instead, whose packets do. Port 443 and 53 keep the plain request,
// which is smaller, but the socket behind it may talk to other peers, too: a browser's to a TURN server on port 443
// and to the people in the call. Those peers' datagrams went to the first one.

// OnePeerRequest reports whether a UDP request to target is a plain one, which CarryPeers has to run.
func OnePeerRequest(target net.Destination, cone bool) bool {
	return target.Network == net.Network_UDP && (!cone || target.Port == 53 || target.Port == 443)
}

// othersLimit bounds what waits for the connection of the other peers, in bytes. More is dropped.
const othersLimit = 256 * 1024

// CarryPeers carries a UDP flow whose first peer, the target of ctx, gets a plain request. connect runs a connection
// to the server until it ends: that of a plain request for the first peer alone, or, with everyPeer, one whose
// packets have their addresses. The second kind is opened with the first datagram to another peer, for all of them.
//
// The two end on their own. Without the first, the second carries the first peer as well; the second is opened again
// for the next datagram that needs it. The flow is over when both have ended.
func CarryPeers(ctx context.Context, link *transport.Link, connect func(ctx context.Context, link *transport.Link, everyPeer bool) error) error {
	outbounds := session.OutboundsFromContext(ctx)
	f := &peerFlow{ctx: ctx, link: link, connect: connect, outbounds: outbounds, target: outbounds[len(outbounds)-1].Target, reading: make(chan struct{}, 1), over: make(chan struct{})}
	first := &transport.Link{Reader: targetReader{f}, Writer: targetWriter{f}}
	if timeout, ok := link.Reader.(buf.TimeoutReader); ok {
		first.Reader = targetTimeoutReader{targetReader{f}, timeout}
	}
	err := connect(ctx, first, false)
	if f.leaveTarget() {
		return err
	}
	go func() {
		for {
			if _, err := f.read(link.Reader.ReadMultiBuffer); err != nil {
				return
			}
		}
	}()
	<-f.over
	return f.err
}

type peerFlow struct {
	ctx       context.Context
	link      *transport.Link
	connect   func(ctx context.Context, link *transport.Link, everyPeer bool) error
	outbounds []*session.Outbound
	target    net.Destination

	reading chan struct{} // holds the one read of the link
	writing sync.Mutex    // one write of the link at a time

	mu     sync.Mutex
	others *pipe.Writer  // what goes to the connection of the other peers; nil while there is none
	left   bool          // the first peer's connection has ended
	over   chan struct{} // closed once both have
	err    error         // how the last one ended
}

// read takes the next datagrams from the link and returns those for the first peer's connection.
func (f *peerFlow) read(next func() (buf.MultiBuffer, error)) (buf.MultiBuffer, error) {
	f.reading <- struct{}{}
	defer func() { <-f.reading }()
	mb, err := next()
	f.mu.Lock()
	defer f.mu.Unlock()
	toTarget, toOthers := mb[:0], buf.MultiBuffer(nil)
	for _, b := range mb {
		if own := b.UDP == nil || b.UDP.Address == f.target.Address && b.UDP.Port == f.target.Port; own && !f.left {
			toTarget = append(toTarget, b)
			continue
		} else if b.IsEmpty() { // never sent, so the connection is not for its peer
			b.Release()
			continue
		} else if own {
			target := f.target
			b.UDP = &target
		}
		toOthers = append(toOthers, b)
	}
	if len(toOthers) != 0 {
		if f.others == nil && !f.isOver() {
			f.openOthers(*toOthers[0].UDP)
		}
		if f.others == nil {
			buf.ReleaseMulti(toOthers)
		} else {
			_ = f.others.WriteMultiBuffer(toOthers)
		}
	}
	if err != nil && err != buf.ErrReadTimeout && f.others != nil {
		_ = f.others.Close()
	}
	return toTarget, err
}

// openOthers starts the connection of the other peers, with peer as its first. Holds the lock.
func (f *peerFlow) openOthers(peer net.Destination) {
	uplink, others := pipe.New(pipe.WithSizeLimit(othersLimit), pipe.DiscardOverflow())
	f.others = others
	last := len(f.outbounds) - 1
	outbound := *f.outbounds[last]
	outbound.OriginalTarget, outbound.Target, outbound.RouteTarget = peer, peer, net.Destination{}
	ctx := session.ContextWithOutbounds(f.ctx, append(f.outbounds[:last:last], &outbound))
	go func() {
		err := f.connect(ctx, &transport.Link{Reader: uplink, Writer: othersWriter{f, peer, uplink, others}}, true)
		if err != nil {
			errors.LogInfoInner(ctx, err, "the connection of a socket's other peers ended")
		}
		f.endOthers(others, err)
		uplink.Interrupt()
	}()
}

// endOthers retires the connection that others feeds, unless it has been, and another may have taken its place.
func (f *peerFlow) endOthers(others *pipe.Writer, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.others != others {
		return
	}
	f.others = nil
	if f.left {
		f.err = err
		close(f.over)
	}
}

// leaveTarget notes that the first peer's connection has ended, and reports whether the flow is over with it.
func (f *peerFlow) leaveTarget() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.left {
		f.left = true
		if f.others == nil {
			close(f.over)
		}
	}
	return f.isOver()
}

func (f *peerFlow) isOver() bool {
	select {
	case <-f.over:
		return true
	default:
		return false
	}
}

func (f *peerFlow) write(mb buf.MultiBuffer) error {
	f.writing.Lock()
	defer f.writing.Unlock()
	return f.link.Writer.WriteMultiBuffer(mb)
}

// targetReader and targetWriter are the link of the first peer's connection.
type targetReader struct{ flow *peerFlow }

func (r targetReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	for {
		mb, err := r.flow.read(r.flow.link.Reader.ReadMultiBuffer)
		if err != nil || len(mb) != 0 {
			return mb, err
		}
		r.flow.mu.Lock()
		left := r.flow.left
		r.flow.mu.Unlock()
		if left {
			return nil, io.ErrClosedPipe
		}
	}
}

type targetTimeoutReader struct {
	targetReader
	timeout buf.TimeoutReader
}

func (r targetTimeoutReader) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	mb, err := r.flow.read(func() (buf.MultiBuffer, error) { return r.timeout.ReadMultiBufferTimeout(timeout) })
	if err == nil && len(mb) == 0 {
		return nil, buf.ErrReadTimeout
	}
	return mb, err
}

type targetWriter struct{ flow *peerFlow }

func (w targetWriter) WriteMultiBuffer(mb buf.MultiBuffer) error { return w.flow.write(mb) }

// Close comes once the server has ended the connection.
func (w targetWriter) Close() error {
	if w.flow.leaveTarget() {
		return common.Close(w.flow.link.Writer)
	}
	return nil
}

// othersWriter takes the answers of the other peers, from the connection opened for peer, whose datagrams go from
// others to uplink.
type othersWriter struct {
	flow   *peerFlow
	peer   net.Destination
	uplink *pipe.Reader
	others *pipe.Writer
}

func (w othersWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	for _, b := range mb {
		if b.UDP == nil { // the app would take it for the first peer's
			peer := w.peer
			b.UDP = &peer
		}
	}
	return w.flow.write(mb)
}

// Close comes once the server has ended the flow. The connection may stay for a while, and would take more datagrams.
func (w othersWriter) Close() error {
	w.flow.endOthers(w.others, nil)
	w.uplink.Interrupt()
	return nil
}
