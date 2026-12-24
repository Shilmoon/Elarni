package mux

import (
	"context"
	"io"
	"runtime"
	"sync"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/signal/done"
	"github.com/xtls/xray-core/transport/pipe"
)

type SessionManager struct {
	sync.RWMutex
	sessions map[uint16]*Session
	count    uint16
	closed   bool
	// Elarni: a retired manager takes no new session; when its last one ends it closes and drained
	// closes with it.
	retired bool
	drained *done.Instance
}

func NewSessionManager() *SessionManager {
	return &SessionManager{
		count:    0,
		sessions: make(map[uint16]*Session, 16),
		drained:  done.New(),
	}
}

// Retire stops m from taking new sessions (Elarni): its carrier may be on a path a network change left
// behind. The sessions it has keep it; it closes when the last one ends, at once when it has none.
func (m *SessionManager) Retire() {
	m.Lock()
	defer m.Unlock()

	if m.closed {
		return
	}
	m.retired = true
	m.closeIfDrainedLocked()
}

// Retired reports whether m was retired.
func (m *SessionManager) Retired() bool {
	m.RLock()
	defer m.RUnlock()

	return m.retired
}

func (m *SessionManager) closeIfDrainedLocked() {
	if !m.retired || m.closed || len(m.sessions) != 0 {
		return
	}
	m.closed = true
	m.sessions = nil
	m.drained.Close()
}

func (m *SessionManager) Closed() bool {
	m.RLock()
	defer m.RUnlock()

	return m.closed
}

func (m *SessionManager) Size() int {
	m.RLock()
	defer m.RUnlock()

	return len(m.sessions)
}

func (m *SessionManager) Count() int {
	m.RLock()
	defer m.RUnlock()

	return int(m.count)
}

func (m *SessionManager) Allocate(Strategy *ClientStrategy, input buf.Reader, output buf.Writer) *Session {
	m.Lock()
	defer m.Unlock()

	MaxConcurrency := int(Strategy.MaxConcurrency)
	MaxConnection := uint16(Strategy.MaxConnection)

	// Elarni: a worker picked before its retirement must refuse the session it would allocate after it.
	if m.closed || m.retired || (MaxConcurrency > 0 && len(m.sessions) >= MaxConcurrency) || (MaxConnection > 0 && m.count >= MaxConnection) {
		return nil
	}

	m.count++
	s := &Session{
		input:  input,
		output: output,
		ID:     m.count,
		parent: m,
		done:   done.New(),
	}
	m.sessions[s.ID] = s
	return s
}

func (m *SessionManager) Add(s *Session) bool {
	m.Lock()
	defer m.Unlock()

	if m.closed {
		return false
	}

	m.count++
	m.sessions[s.ID] = s
	return true
}

func (m *SessionManager) Remove(locked bool, id uint16) {
	if !locked {
		m.Lock()
		defer m.Unlock()
	}
	locked = true

	if m.closed {
		return
	}

	delete(m.sessions, id)
	m.closeIfDrainedLocked() // Elarni

	/*
		if len(m.sessions) == 0 {
			m.sessions = make(map[uint16]*Session, 16)
		}
	*/
}

func (m *SessionManager) Get(id uint16) (*Session, bool) {
	s, _ := m.lookup(id)
	return s, s != nil
}

// An ending session still counts toward retirement but must not accept more data.
func (m *SessionManager) lookup(id uint16) (s *Session, ending bool) {
	m.RLock()
	defer m.RUnlock()

	if m.closed {
		return nil, false
	}

	s = m.sessions[id]
	return s, s != nil && s.closed
}

func (m *SessionManager) CloseIfNoSessionAndIdle(checkSize int, checkCount int) bool {
	m.Lock()
	defer m.Unlock()

	if m.closed {
		return true
	}

	if len(m.sessions) != 0 || checkSize != 0 || checkCount != int(m.count) {
		return false
	}

	m.closed = true

	m.sessions = nil
	return true
}

func (m *SessionManager) takeOpenStreamsLocked() []*Session {
	streams := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		if !s.closed {
			s.closed = true
			if s.XUDP != nil {
				// Keep XUDP detach serialized under m.Lock() so a concurrent replacement
				// carrier calling x.Mux.Close(false) cannot reuse x before Status is updated.
				s.finishXUDPEnd()
				continue
			}
			streams = append(streams, s)
		}
	}
	m.sessions = nil
	return streams
}

func (m *SessionManager) Close() error {
	m.Lock()
	if m.closed {
		m.Unlock()
		return nil
	}
	m.closed = true
	streams := m.takeOpenStreamsLocked()
	m.Unlock()

	for _, s := range streams {
		s.finishStreamEnd(false)
	}
	return nil
}

// Interrupt ends the sessions of a carrier that ended under them (Elarni): their replies were cut, so
// their outputs are interrupted rather than closed as replies that ended.
func (m *SessionManager) Interrupt() {
	m.Lock()
	if m.closed {
		m.Unlock()
		return
	}
	m.closed = true
	streams := m.takeOpenStreamsLocked()
	m.Unlock()

	for _, s := range streams {
		s.finishStreamEnd(true)
	}
}

// Session represents a client connection in a Mux connection.
type Session struct {
	input        buf.Reader
	output       buf.Writer
	parent       *SessionManager
	ID           uint16
	transferType protocol.TransferType
	closed       bool
	done         *done.Instance
	XUDP         *XUDP
}

// Close closes all resources associated with this session.
func (s *Session) Close(locked bool) error {
	s.end(locked, false, false)
	return nil
}

// Interrupt ends a session whose carrier failed (Elarni): its output fails after what came (pipe.Fail), it is
// not closed.
func (s *Session) Interrupt(locked bool) {
	s.end(locked, true, false)
}

// drainingWriter is an output whose Close or Interrupt waits for what it queued to reach the app (Elarni:
// proxy/tun's async TCPWriter on Windows, behind an app whose receive window is closed);
// dispatcher.SizeStatWriter passes it on.
type drainingWriter interface {
	Draining() bool
}

// endOffReader ends s for a frame that the carrier's reader read (Elarni). A stream whose output still
// drains ends that output on a goroutine of its own, so that the reader shared by the carrier's sessions
// goes on to its next frame; the output still ends before s.done wakes the dispatch waiter, and s leaves
// the manager after both. Other sessions end as in end.
func (s *Session) endOffReader(interrupted bool) {
	s.end(false, interrupted, true)
}

func (s *Session) end(locked, interrupted, offReader bool) {
	if !locked {
		s.parent.Lock()
	}
	if s.closed {
		if !locked {
			s.parent.Unlock()
		}
		return
	}
	s.closed = true
	if s.XUDP != nil {
		// Keep XUDP detach serialized under its original session-manager lock.
		s.finishXUDPEnd()
		s.parent.Remove(true, s.ID)
		if !locked {
			s.parent.Unlock()
		}
		return
	}
	if !locked {
		// Release the manager lock before closing s.output (which may drain an async TUN
		// writer), while keeping output completion ordered before s.done wakes the waiter
		// and before removing the session from the manager.
		s.parent.Unlock()
	}
	if offReader {
		if d, ok := s.output.(drainingWriter); ok && d.Draining() {
			common.Interrupt(s.input)
			go func() {
				s.endOutput(interrupted)
				s.parent.Remove(false, s.ID)
			}()
			return
		}
	}
	s.finishStreamEnd(interrupted)
	s.parent.Remove(locked, s.ID)
}

func (s *Session) finishStreamEnd(interrupted bool) {
	common.Interrupt(s.input)
	s.endOutput(interrupted)
}

func (s *Session) endOutput(interrupted bool) {
	if interrupted {
		pipe.Fail(s.output) // Elarni: what the carrier had delivered is still read
	} else {
		common.Close(s.output)
	}
	// Elarni: the output ends before the dispatch waiter wakes; woken first, the inbound would close the
	// app's socket with a FIN before an interrupted output could reset it.
	if s.done != nil {
		s.done.Close()
	}
}

func (s *Session) finishXUDPEnd() {
	if s.done != nil {
		s.done.Close()
	}
	// Stop existing handle(), then trigger writer.Close().
	// Note that s.output may be dispatcher.SizeStatWriter.
	s.input.(*pipe.Reader).ReturnAnError(io.EOF)
	runtime.Gosched()
	// If the error set by ReturnAnError still exists, clear it.
	s.input.(*pipe.Reader).Recover()
	XUDPManager.Lock()
	if s.XUDP.Status == Active {
		s.XUDP.Expire = time.Now().Add(time.Minute)
		s.XUDP.Status = Expiring
		errors.LogDebug(context.Background(), "XUDP put ", s.XUDP.GlobalID)
	}
	XUDPManager.Unlock()
}

// NewReader creates a buf.Reader based on the transfer type of this Session.
func (s *Session) NewReader(reader *buf.BufferedReader, dest *net.Destination) buf.Reader {
	if s.transferType == protocol.TransferTypeStream {
		return NewStreamReader(reader)
	}
	return NewPacketReader(reader, dest)
}

const (
	Initializing = 0
	Active       = 1
	Expiring     = 2
)

type XUDP struct {
	GlobalID [8]byte
	Status   uint64
	Expire   time.Time
	Mux      *Session
}

func (x *XUDP) Interrupt() {
	common.Interrupt(x.Mux.input)
	common.Close(x.Mux.output)
}

var XUDPManager struct {
	sync.Mutex
	Map map[[8]byte]*XUDP
}

func init() {
	XUDPManager.Map = make(map[[8]byte]*XUDP)
	go func() {
		for {
			time.Sleep(time.Minute)
			now := time.Now()
			XUDPManager.Lock()
			for id, x := range XUDPManager.Map {
				if x.Status == Expiring && now.After(x.Expire) {
					x.Interrupt()
					delete(XUDPManager.Map, id)
					errors.LogDebug(context.Background(), "XUDP del ", id)
				}
			}
			XUDPManager.Unlock()
		}
	}()
}
