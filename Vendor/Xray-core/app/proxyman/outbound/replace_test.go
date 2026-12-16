package outbound

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/xtls/xray-core/features/outbound"
)

// startingHandler tells when it starts and waits for release.
type startingHandler struct {
	taggedHandler
	started, release chan struct{}
}

func (h startingHandler) Start() error {
	close(h.started)
	<-h.release
	return nil
}

// A reload puts the outbounds it adds and those it restores in place in one step: an outbound
// looked up meanwhile is the one before, and once one of them is new, all of them are.
func TestManagerReplacesHandlersInOneStep(t *testing.T) {
	manager, err := New(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Start(); err != nil {
		t.Fatal(err)
	}
	oldA, oldB := taggedHandler{tag: "a"}, taggedHandler{tag: "b"}
	for _, handler := range []outbound.Handler{oldA, oldB} {
		if err := manager.AddHandler(context.Background(), handler); err != nil {
			t.Fatal(err)
		}
	}
	newA := startingHandler{taggedHandler: taggedHandler{tag: "a"}, started: make(chan struct{}), release: make(chan struct{})}
	newB, added := taggedHandler{tag: "b"}, taggedHandler{tag: "c"}
	type replacement struct {
		replaced []outbound.Handler
		err      error
	}
	done := make(chan replacement, 1)
	go func() {
		replaced, err := manager.ReplaceHandlers([]outbound.Handler{newA, newB, added})
		done <- replacement{replaced, err}
	}()
	<-newA.started
	seen := make(chan []outbound.Handler, 1)
	go func() { seen <- manager.ListHandlers(context.Background()) }()
	select {
	case handlers := <-seen:
		t.Fatalf("outbounds seen while the replacement was under way: %v", handlers)
	case <-time.After(50 * time.Millisecond):
	}
	close(newA.release)
	result := <-done
	if result.err != nil {
		t.Fatal(result.err)
	}
	handlers := <-seen
	for _, want := range []outbound.Handler{newA, newB, added} {
		if !slices.ContainsFunc(handlers, func(handler outbound.Handler) bool { return handler == want }) {
			t.Fatalf("after the replacement: %v", handlers)
		}
	}
	if len(result.replaced) != 2 || !slices.Contains(result.replaced, outbound.Handler(oldA)) ||
		!slices.Contains(result.replaced, outbound.Handler(oldB)) {
		t.Fatalf("replaced: %v", result.replaced)
	}
	if tags := manager.Select([]string{"elarni-exact:c"}); len(tags) != 1 {
		t.Fatalf("the selector's cache kept the outbounds before: %v", tags)
	}
}

// A replacement with an outbound without a tag changes nothing.
func TestManagerReplacesNoHandlerWithoutATag(t *testing.T) {
	manager, err := New(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	old := taggedHandler{tag: "a"}
	if err := manager.AddHandler(context.Background(), old); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.ReplaceHandlers([]outbound.Handler{taggedHandler{tag: "a"}, taggedHandler{}}); err == nil {
		t.Fatal("an outbound without a tag was taken")
	}
	if manager.GetHandler("a") != outbound.Handler(old) || len(manager.ListHandlers(context.Background())) != 1 {
		t.Fatal("a replacement that failed changed the outbounds")
	}
}
