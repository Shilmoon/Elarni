package outbound

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
)

// Manager is to manage all outbound handlers.
type Manager struct {
	// Elarni: serializes lifecycle mutations (AddHandler, RemoveHandler, Close) with their
	// post-unlock notifyHandlerChange() calls so concurrent RemoveHandler + AddHandler cannot
	// overtake each other's reconciliation and suppress F5 generation updates.
	// Lock order: mutateMu -> access (released before notifyHandlerChange) -> router.mu -> access.RLock;
	// listenersMu is an isolated leaf lock never held across callbacks or other locks.
	mutateMu sync.Mutex

	access           sync.RWMutex
	defaultHandler   outbound.Handler
	taggedHandler    map[string]outbound.Handler
	untaggedHandlers []outbound.Handler
	running          bool
	// Elarni: strictly monotonic per-tag incarnation assigned on AddHandler and cleared on
	// RemoveHandler/Close under m.access so policy availability reconciliation always detects
	// handler replacements and remove/re-add cycles.
	nextIncarnation uint64
	tagIncarnations map[string]uint64
	// Elarni: Select reads the cache outside the lock that AddHandler and RemoveHandler replace
	// it under, for every connection a balancer routes.
	tagsCache atomic.Pointer[sync.Map]
	// Elarni: listeners notified strictly outside m.access after AddHandler, RemoveHandler, or Close.
	listenersMu  sync.Mutex
	nextListener uint64
	listeners    map[uint64]func()
}

// AddHandlerChangeListener registers fn to be invoked after AddHandler, RemoveHandler, or Close
// updates the manager's handlers (Elarni: automatic policy availability reconciliation). Callbacks
// always run after m.access and m.listenersMu are released. The returned function unregisters fn.
func (m *Manager) AddHandlerChangeListener(fn func()) func() {
	if fn == nil {
		return func() {}
	}
	m.listenersMu.Lock()
	if m.listeners == nil {
		m.listeners = make(map[uint64]func())
	}
	m.nextListener++
	id := m.nextListener
	m.listeners[id] = fn
	m.listenersMu.Unlock()
	return func() {
		m.listenersMu.Lock()
		delete(m.listeners, id)
		m.listenersMu.Unlock()
	}
}

func (m *Manager) notifyHandlerChange() {
	m.listenersMu.Lock()
	if len(m.listeners) == 0 {
		m.listenersMu.Unlock()
		return
	}
	fns := make([]func(), 0, len(m.listeners))
	for _, fn := range m.listeners {
		fns = append(fns, fn)
	}
	m.listenersMu.Unlock()
	for _, fn := range fns {
		fn()
	}
}

// New creates a new Manager.
func New(ctx context.Context, config *proxyman.OutboundConfig) (*Manager, error) {
	m := &Manager{
		taggedHandler:   make(map[string]outbound.Handler),
		tagIncarnations: make(map[string]uint64),
	}
	m.tagsCache.Store(&sync.Map{})
	return m, nil
}

// TagIncarnation returns the strictly monotonic incarnation assigned to the currently registered
// handler for tag, or (0, false) when tag is absent (Elarni: policy availability reconciliation).
func (m *Manager) TagIncarnation(tag string) (uint64, bool) {
	m.access.RLock()
	defer m.access.RUnlock()
	inc, ok := m.tagIncarnations[tag]
	return inc, ok
}

// Type implements common.HasType.
func (m *Manager) Type() interface{} {
	return outbound.ManagerType()
}

// Start implements core.Feature
func (m *Manager) Start() error {
	m.access.Lock()
	defer m.access.Unlock()

	m.running = true

	for _, h := range m.taggedHandler {
		if err := h.Start(); err != nil {
			return err
		}
	}

	for _, h := range m.untaggedHandlers {
		if err := h.Start(); err != nil {
			return err
		}
	}

	return nil
}

// Close implements core.Feature
func (m *Manager) Close() error {
	var handlers []outbound.Handler
	func() {
		m.mutateMu.Lock()
		defer m.mutateMu.Unlock()

		m.access.Lock()
		m.running = false
		handlers = make([]outbound.Handler, 0, len(m.taggedHandler)+len(m.untaggedHandlers))
		for _, h := range m.taggedHandler {
			handlers = append(handlers, h)
		}
		handlers = append(handlers, m.untaggedHandlers...)
		clear(m.taggedHandler)
		clear(m.tagIncarnations)
		m.untaggedHandlers = nil
		m.defaultHandler = nil
		m.tagsCache.Store(&sync.Map{})
		m.access.Unlock()

		m.notifyHandlerChange()
	}()

	// Close handlers outside m.mutateMu and m.access so workers shutting down (e.g. VLESS
	// testpre with dialerProxy) cannot deadlock waiting on Manager.GetHandler or lifecycle mutations.
	var errs []error
	for _, h := range handlers {
		errs = append(errs, h.Close())
	}

	return errors.Combine(errs...)
}

// GetDefaultHandler implements outbound.Manager.
func (m *Manager) GetDefaultHandler() outbound.Handler {
	m.access.RLock()
	defer m.access.RUnlock()

	if m.defaultHandler == nil {
		return nil
	}
	return m.defaultHandler
}

// GetHandler implements outbound.Manager.
func (m *Manager) GetHandler(tag string) outbound.Handler {
	m.access.RLock()
	defer m.access.RUnlock()
	if handler, found := m.taggedHandler[tag]; found {
		return handler
	}
	return nil
}

// AddHandler implements outbound.Manager.
func (m *Manager) AddHandler(ctx context.Context, handler outbound.Handler) error {
	m.mutateMu.Lock()
	defer m.mutateMu.Unlock()

	added, err := func() (bool, error) {
		m.access.Lock()
		defer m.access.Unlock()

		m.tagsCache.Store(&sync.Map{})

		if m.defaultHandler == nil {
			m.defaultHandler = handler
		}

		tag := handler.Tag()
		if len(tag) > 0 {
			if _, found := m.taggedHandler[tag]; found {
				return false, errors.New("existing tag found: " + tag)
			}
			m.taggedHandler[tag] = handler
			if m.tagIncarnations == nil {
				m.tagIncarnations = make(map[string]uint64)
			}
			m.nextIncarnation++
			m.tagIncarnations[tag] = m.nextIncarnation
		} else {
			m.untaggedHandlers = append(m.untaggedHandlers, handler)
		}

		if m.running {
			return true, handler.Start()
		}

		return true, nil
	}()
	if added {
		m.notifyHandlerChange()
	}
	return err
}

// RemoveHandler implements outbound.Manager.
func (m *Manager) RemoveHandler(ctx context.Context, tag string) error {
	if tag == "" {
		return common.ErrNoClue
	}
	m.mutateMu.Lock()
	defer m.mutateMu.Unlock()

	func() {
		m.access.Lock()
		defer m.access.Unlock()

		m.tagsCache.Store(&sync.Map{})

		delete(m.taggedHandler, tag)
		delete(m.tagIncarnations, tag)
		if m.defaultHandler != nil && m.defaultHandler.Tag() == tag {
			m.defaultHandler = nil
		}
	}()
	m.notifyHandlerChange()
	return nil
}

// ReplaceHandlers puts handlers in place in one step (Elarni): each takes the place of the handler
// of its tag, or is added where there is none, and starts as AddHandler's do. A connection routed
// meanwhile finds the handlers before or all of these. It updates tagIncarnations under m.access
// without calling notifyHandlerChange (callers invoke it from Router publish callbacks while
// Router.mu is held, preserving mutateMu -> access -> router.mu lock order). It returns the
// handlers removed or replaced, which the caller closes; with a handler without a tag nothing
// changes.
func (m *Manager) ReplaceHandlers(handlers []outbound.Handler, removed ...string) (replaced []outbound.Handler, err error) {
	for _, handler := range handlers {
		if handler.Tag() == "" {
			return nil, errors.New("a replaced outbound has no tag")
		}
	}
	m.access.Lock()
	defer m.access.Unlock()

	m.tagsCache.Store(&sync.Map{})
	for _, tag := range removed {
		if old, found := m.taggedHandler[tag]; found {
			replaced = append(replaced, old)
			delete(m.taggedHandler, tag)
			if m.defaultHandler == old {
				m.defaultHandler = nil
			}
		}
		delete(m.tagIncarnations, tag)
	}
	for _, handler := range handlers {
		tag := handler.Tag()
		if old, found := m.taggedHandler[tag]; found {
			replaced = append(replaced, old)
			if m.defaultHandler == old {
				m.defaultHandler = handler
			}
		}
		m.taggedHandler[tag] = handler
		if m.tagIncarnations == nil {
			m.tagIncarnations = make(map[string]uint64)
		}
		m.nextIncarnation++
		m.tagIncarnations[tag] = m.nextIncarnation
		if m.defaultHandler == nil {
			m.defaultHandler = handler
		}
	}
	if m.running {
		var errs []error
		for _, handler := range handlers {
			errs = append(errs, handler.Start())
		}
		return replaced, errors.Combine(errs...)
	}
	return replaced, nil
}

// ListHandlers implements outbound.Manager.
func (m *Manager) ListHandlers(ctx context.Context) []outbound.Handler {
	m.access.RLock()
	defer m.access.RUnlock()

	response := make([]outbound.Handler, len(m.untaggedHandlers))
	copy(response, m.untaggedHandlers)

	for _, v := range m.taggedHandler {
		response = append(response, v)
	}

	return response
}

// Select implements outbound.HandlerSelector.
func (m *Manager) Select(selectors []string) []string {
	encoded, _ := json.Marshal(selectors)
	key := string(encoded)
	if cache, ok := m.tagsCache.Load().Load(key); ok {
		return cache.([]string)
	}

	m.access.RLock()
	defer m.access.RUnlock()

	tags := make([]string, 0, len(selectors))

	for tag := range m.taggedHandler {
		for _, selector := range selectors {
			exact, isExact := strings.CutPrefix(selector, "elarni-exact:")
			if (isExact && tag == exact) || (!isExact && strings.HasPrefix(tag, selector)) {
				tags = append(tags, tag)
				break
			}
		}
	}

	sort.Strings(tags)
	m.tagsCache.Load().Store(key, tags)

	return tags
}

func init() {
	common.Must(common.RegisterConfig((*proxyman.OutboundConfig)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return New(ctx, config.(*proxyman.OutboundConfig))
	}))
	common.Must(common.RegisterConfig((*core.OutboundHandlerConfig)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return NewHandler(ctx, config.(*core.OutboundHandlerConfig))
	}))
}
