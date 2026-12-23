package mux

import (
	"context"
	goerrors "errors"
	"io"
	"runtime"
	"sync"
	"time"
	"weak"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal/done"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/common/xudp"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/pipe"
)

type ClientManager struct {
	Enabled bool // whether mux is enabled from user config
	Picker  WorkerPicker
}

func (m *ClientManager) Dispatch(ctx context.Context, link *transport.Link) error {
	for i := 0; i < 16; i++ {
		worker, err := m.pick(ctx)
		if err != nil {
			return err
		}
		if worker.Dispatch(ctx, link) {
			return nil
		}
	}

	return errors.New("unable to find an available mux client")
}

type WorkerPicker interface {
	PickAvailable() (*ClientWorker, error)
}

// pick is a worker for the flow of ctx. Elarni: a worker made for it connects by what that flow
// is pinned to (CreateFor).
func (m *ClientManager) pick(ctx context.Context) (*ClientWorker, error) {
	if picker, ok := m.Picker.(*IncrementalWorkerPicker); ok {
		return picker.pickFor(ctx)
	}
	return m.Picker.PickAvailable()
}

type IncrementalWorkerPicker struct {
	Factory ClientWorkerFactory

	access      sync.Mutex
	workers     []*ClientWorker
	cleanupTask *task.Periodic
	watching    bool // Elarni: retireWorkers runs on each socket path change
}

// Elarni: a network change may leave the connections of the workers on a dead path, where a new session
// waits for the connection's timeout. The workers this picker dialed take no new session after a change:
// new sessions go to a new connection while the open ones drain on the old.

// watchPathChanges registers retireWorkers once; under p.access. The listener holds p weakly and leaves
// when p is collected: a picker has no Close.
func (p *IncrementalWorkerPicker) watchPathChanges() {
	if p.watching {
		return
	}
	p.watching = true
	picker := weak.Make(p)
	remove := internet.OnSocketPathChange(func() {
		if p := picker.Value(); p != nil {
			p.retireWorkers()
		}
	})
	runtime.AddCleanup(p, func(remove func()) { remove() }, remove)
}

// retireWorkers retires the workers this picker dialed and lets go of the ones closed.
func (p *IncrementalWorkerPicker) retireWorkers() {
	p.access.Lock()
	defer p.access.Unlock()

	for _, w := range p.workers {
		if w.dialed {
			w.sessionManager.Retire()
		}
	}
	p.cleanup()
}

func (p *IncrementalWorkerPicker) cleanupFunc() error {
	p.access.Lock()
	defer p.access.Unlock()

	if len(p.workers) == 0 {
		return errors.New("no worker")
	}

	p.cleanup()
	return nil
}

func (p *IncrementalWorkerPicker) cleanup() {
	var activeWorkers []*ClientWorker
	for _, w := range p.workers {
		if !w.Closed() {
			activeWorkers = append(activeWorkers, w)
		}
	}
	p.workers = activeWorkers
}

func (p *IncrementalWorkerPicker) findAvailable(owner routing.FlowOwnerKey) int {
	for idx, w := range p.workers {
		if !w.IsFull() && !w.probe && w.owner == owner {
			return idx
		}
	}

	return -1
}

func (p *IncrementalWorkerPicker) pickInternal(flow context.Context) (*ClientWorker, bool, error) {
	isProbe := session.IsProbe(flow)
	owner, _ := routing.FlowOwnerFromContext(flow)

	// Elarni: probes use a dedicated, unpooled Mux worker carrying both logical owner and probe
	// identity so probe traffic never shares a carrier with application flows or mutates passive
	// health pools.
	if isProbe {
		if factory, ok := p.Factory.(*DialingWorkerFactory); ok {
			worker, err := factory.CreateFor(flow)
			return worker, false, err
		}
		worker, err := p.Factory.Create()
		return worker, false, err
	}

	p.access.Lock()
	defer p.access.Unlock()

	idx := p.findAvailable(owner)
	if idx >= 0 {
		n := len(p.workers)
		if n > 1 && idx != n-1 {
			p.workers[n-1], p.workers[idx] = p.workers[idx], p.workers[n-1]
		}
		return p.workers[n-1], false, nil
	}

	p.cleanup()
	p.watchPathChanges()

	var worker *ClientWorker
	var err error
	if factory, ok := p.Factory.(*DialingWorkerFactory); ok {
		worker, err = factory.CreateFor(flow)
	} else {
		worker, err = p.Factory.Create()
	}
	if err != nil {
		return nil, false, err
	}
	p.workers = append(p.workers, worker)

	if p.cleanupTask == nil {
		p.cleanupTask = &task.Periodic{
			Interval: time.Second * 30,
			Execute:  p.cleanupFunc,
		}
	}

	return worker, true, nil
}

func (p *IncrementalWorkerPicker) PickAvailable() (*ClientWorker, error) {
	return p.pickFor(context.Background())
}

func (p *IncrementalWorkerPicker) pickFor(flow context.Context) (*ClientWorker, error) {
	worker, start, err := p.pickInternal(flow)
	if start {
		common.Must(p.cleanupTask.Start())
	}

	return worker, err
}

type ClientWorkerFactory interface {
	Create() (*ClientWorker, error)
}

type DialingWorkerFactory struct {
	Proxy    proxy.Outbound
	Dialer   internet.Dialer
	Strategy ClientStrategy
}

func (f *DialingWorkerFactory) Create() (*ClientWorker, error) {
	return f.CreateFor(context.Background())
}

// CreateFor makes a worker for the flow of ctx (Elarni). The worker connects to its server
// outside any flow, and in a core that holds the rules of several tunnels the name of a server
// is resolved by the DNS of its tunnel (app/router/rule_sets.go): the worker's own context named
// none, so the name of a backup server was asked of the DNS of the tunnel's own rules. Its
// connection is pinned as the flow it is made for, to the server that flow goes by, and takes
// nothing else of the flow: it carries the later flows to that server as well.
func (f *DialingWorkerFactory) CreateFor(flow context.Context) (*ClientWorker, error) {
	opts := []pipe.Option{pipe.WithSizeLimit(64 * 1024)}
	uplinkReader, upLinkWriter := pipe.New(opts...)
	downlinkReader, downlinkWriter := pipe.New(opts...)

	c, err := NewClientWorker(transport.Link{
		Reader: downlinkReader,
		Writer: upLinkWriter,
	}, f.Strategy)
	if err != nil {
		return nil, err
	}
	owner, hasOwner := routing.FlowOwnerFromContext(flow)
	isProbe := session.IsProbe(flow)
	c.dialed = true // Elarni: a network change retires it, the picker dials its replacement
	c.owner = owner
	c.probe = isProbe

	go func(p proxy.Outbound, d internet.Dialer, c common.Closable) {
		outbounds := []*session.Outbound{{
			Target: net.TCPDestination(muxCoolAddress, muxCoolPort),
		}}
		ctx := session.ContextWithOutbounds(context.Background(), outbounds)
		if pinned := routing.PinnedFromContext(flow); pinned != nil {
			ctx = routing.ContextWithPinned(ctx, pinned)
		}
		if hasOwner {
			ctx = routing.ContextWithFlowOwner(ctx, owner)
		}
		if isProbe {
			ctx = session.ContextWithProbe(ctx)
		}
		if client := dns.FlowClient(flow, nil); client != nil {
			ctx = dns.ContextWithFlowClient(ctx, client)
		}
		if features := internet.SystemDialerFeatures(flow); features != nil {
			ctx = internet.ContextWithSystemDialerFeatures(ctx, features)
		}
		ctx, cancel := context.WithCancel(ctx)
		var stopProbe func() bool
		if isProbe {
			stopProbe = context.AfterFunc(flow, cancel)
		}
		defer func() {
			if stopProbe != nil {
				stopProbe()
			}
			cancel()
		}()

		defer common.Close(downlinkWriter)
		if errP := p.Process(ctx, &transport.Link{Reader: uplinkReader, Writer: downlinkWriter}, d); errP != nil {
			errC := errors.Cause(errP)
			if !(goerrors.Is(errC, io.EOF) || goerrors.Is(errC, io.ErrClosedPipe) || goerrors.Is(errC, context.Canceled)) {
				errors.LogInfoInner(ctx, errP, "failed to handler mux client connection")
			}
		}
		common.Must(c.Close())
	}(f.Proxy, f.Dialer, c.done)

	return c, nil
}

type ClientStrategy struct {
	MaxConcurrency uint32
	MaxConnection  uint32
}

type ClientWorker struct {
	sessionManager *SessionManager
	link           transport.Link
	done           *done.Instance
	timer          *time.Ticker
	strategy       ClientStrategy
	// Elarni: opened by DialingWorkerFactory, so a network change may retire it. A reverse portal's
	// worker is not: its picker cannot open another. owner and probe partition worker reuse so
	// incompatible owners and probes never share a carrier.
	dialed bool
	owner  routing.FlowOwnerKey
	probe  bool
}

var (
	muxCoolAddress = net.DomainAddress("v1.mux.cool")
	muxCoolPort    = net.Port(9527)
)

// NewClientWorker creates a new mux.Client.
func NewClientWorker(stream transport.Link, s ClientStrategy) (*ClientWorker, error) {
	stream.Writer = &MutexWriter{Writer: stream.Writer}
	c := &ClientWorker{
		sessionManager: NewSessionManager(),
		link:           stream,
		done:           done.New(),
		timer:          time.NewTicker(time.Second * 16),
		strategy:       s,
	}

	go c.fetchOutput()
	go c.monitor()

	return c, nil
}

func (m *ClientWorker) TotalConnections() uint32 {
	return uint32(m.sessionManager.Count())
}

func (m *ClientWorker) ActiveConnections() uint32 {
	return uint32(m.sessionManager.Size())
}

// Closed returns true if this Client is closed.
func (m *ClientWorker) Closed() bool {
	return m.done.Done()
}

func (m *ClientWorker) WaitClosed() <-chan struct{} {
	return m.done.Wait()
}

func (m *ClientWorker) Close() error {
	return m.done.Close()
}

func (m *ClientWorker) carrierWriter() buf.Writer {
	if w, ok := m.link.Writer.(*MutexWriter); ok {
		return w.Writer
	}
	return m.link.Writer
}

func (m *ClientWorker) monitor() {
	defer m.timer.Stop()

	drained := m.sessionManager.drained.Wait()
	for {
		checkSize := m.sessionManager.Size()
		checkCount := m.sessionManager.Count()
		select {
		case <-m.done.Wait():
			// Elarni: the sessions still open lost their carrier
			m.sessionManager.Interrupt()
			// Elarni: MutexWriter passes on only writes; the carrier below it is interrupted, so that the
			// outbound ends the connection now rather than at its idle timeout.
			common.Interrupt(m.carrierWriter())
			common.Interrupt(m.link.Reader)
			return
		case <-drained:
			// Elarni: retired by a network change, and its last session ended. Close the uplink rather
			// than interrupting it so frames still buffered in the pipe reach the server before EOF.
			common.Must(m.done.Close())
			common.Close(m.carrierWriter())
			return
		case <-m.timer.C:
			if !m.sessionManager.drained.Done() && m.sessionManager.CloseIfNoSessionAndIdle(checkSize, checkCount) {
				common.Must(m.done.Close())
			}
		}
	}
}

func writeFirstPayload(ctx context.Context, reader buf.Reader, writer *Writer, dest net.Destination) error {
	if session.SkipFirstPayloadWait(ctx, dest) { // Elarni: its client waits for the server's greeting
		return writer.WriteMultiBuffer(buf.MultiBuffer{})
	}
	err := buf.CopyOnceTimeout(reader, writer, time.Millisecond*100)
	if err == buf.ErrNotTimeoutReader || err == buf.ErrReadTimeout {
		return writer.WriteMultiBuffer(buf.MultiBuffer{})
	}

	if err != nil {
		return err
	}

	return nil
}

func fetchInput(ctx context.Context, s *Session, output buf.Writer) {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	transferType := protocol.TransferTypeStream
	if ob.Target.Network == net.Network_UDP {
		transferType = protocol.TransferTypePacket
	}
	s.transferType = transferType
	var inbound *session.Inbound
	if session.IsReverseMuxFromContext(ctx) {
		inbound = session.InboundFromContext(ctx)
	}
	carrier := &carrierWriter{Writer: output}
	writer := NewWriter(s.ID, ob.Target, carrier, transferType, xudp.GetGlobalID(ctx), inbound)
	defer func() {
		writer.Close()
		// Elarni: a carrier that failed under the session cut its reply as well
		if carrier.failed {
			s.Interrupt(false)
		} else {
			s.Close(false)
		}
	}()

	errors.LogInfo(ctx, "dispatching request to ", ob.Target)
	if err := writeFirstPayload(ctx, s.input, writer, ob.Target); err != nil {
		errors.LogInfoInner(ctx, err, "failed to write first payload")
		writer.hasError = true
		return
	}

	if err := buf.Copy(s.input, writer); err != nil {
		errors.LogInfoInner(ctx, err, "failed to fetch all input")
		writer.hasError = true
		return
	}
}

// carrierWriter notes that the carrier refused a session's frame (Elarni).
type carrierWriter struct {
	buf.Writer
	failed bool
}

func (w *carrierWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	err := w.Writer.WriteMultiBuffer(mb)
	if err != nil {
		w.failed = true
	}
	return err
}

func (m *ClientWorker) IsClosing() bool {
	sm := m.sessionManager
	if m.strategy.MaxConnection > 0 && sm.Count() >= int(m.strategy.MaxConnection) {
		return true
	}
	return false
}

// IsFull returns true if this ClientWorker is unable to accept more connections.
// it might be because it is closing, or the number of connections has reached the limit.
func (m *ClientWorker) IsFull() bool {
	if m.IsClosing() || m.Closed() || m.sessionManager.Retired() { // Elarni: retired by a network change
		return true
	}

	sm := m.sessionManager
	if m.strategy.MaxConcurrency > 0 && sm.Size() >= int(m.strategy.MaxConcurrency) {
		return true
	}
	return false
}

func (m *ClientWorker) Dispatch(ctx context.Context, link *transport.Link) bool {
	if m.IsFull() {
		return false
	}

	sm := m.sessionManager
	s := sm.Allocate(&m.strategy, link.Reader, link.Writer)
	if s == nil {
		return false
	}
	go fetchInput(ctx, s, m.link.Writer)
	if _, ok := link.Reader.(*pipe.Reader); !ok {
		select {
		case <-ctx.Done():
		case <-s.done.Wait():
		}
	}
	return true
}

func (m *ClientWorker) handleStatueKeepAlive(meta *FrameMetadata, reader *buf.BufferedReader) error {
	if meta.Option.Has(OptionData) {
		return buf.Copy(NewStreamReader(reader), buf.Discard)
	}
	return nil
}

func (m *ClientWorker) handleStatusNew(meta *FrameMetadata, reader *buf.BufferedReader) error {
	if meta.Option.Has(OptionData) {
		return buf.Copy(NewStreamReader(reader), buf.Discard)
	}
	return nil
}

func (m *ClientWorker) handleStatusKeep(meta *FrameMetadata, reader *buf.BufferedReader) error {
	if !meta.Option.Has(OptionData) {
		return nil
	}

	s, ending := m.sessionManager.lookup(meta.SessionID)
	if ending {
		return buf.Copy(NewStreamReader(reader), buf.Discard)
	}
	if s == nil {
		// Notify remote peer to close this session.
		closingWriter := NewResponseWriter(meta.SessionID, m.link.Writer, protocol.TransferTypeStream)
		closingWriter.Close()

		return buf.Copy(NewStreamReader(reader), buf.Discard)
	}

	rr := s.NewReader(reader, &meta.Target)
	err := buf.Copy(rr, s.output)
	if err != nil && buf.IsWriteError(err) {
		errors.LogInfoInner(context.Background(), err, "failed to write to downstream. closing session ", s.ID)
		s.Close(false)
		return buf.Copy(rr, buf.Discard)
	}

	return err
}

func (m *ClientWorker) handleStatusEnd(meta *FrameMetadata, reader *buf.BufferedReader) error {
	if s, found := m.sessionManager.Get(meta.SessionID); found {
		// Elarni: the server ends a session with its error option when its copy of the reply failed: the
		// reply was cut, so its output fails (the app gets what came, then a reset), not closed as a reply that ended.
		// An output that still drains ends off this reader, which the carrier's other sessions share.
		s.endOffReader(meta.Option.Has(OptionError))
	}
	if meta.Option.Has(OptionData) {
		return buf.Copy(NewStreamReader(reader), buf.Discard)
	}
	return nil
}

func (m *ClientWorker) fetchOutput() {
	defer func() {
		common.Must(m.done.Close())
	}()

	reader := &buf.BufferedReader{Reader: m.link.Reader}

	var meta FrameMetadata
	for {
		err := meta.Unmarshal(reader, false)
		if err != nil {
			if errors.Cause(err) != io.EOF {
				errors.LogInfoInner(context.Background(), err, "failed to read metadata")
			}
			break
		}

		switch meta.SessionStatus {
		case SessionStatusKeepAlive:
			err = m.handleStatueKeepAlive(&meta, reader)
		case SessionStatusEnd:
			err = m.handleStatusEnd(&meta, reader)
		case SessionStatusNew:
			err = m.handleStatusNew(&meta, reader)
		case SessionStatusKeep:
			err = m.handleStatusKeep(&meta, reader)
		default:
			status := meta.SessionStatus
			errors.LogError(context.Background(), "unknown status: ", status)
			return
		}

		if err != nil {
			errors.LogInfoInner(context.Background(), err, "failed to process data")
			return
		}
	}
}
