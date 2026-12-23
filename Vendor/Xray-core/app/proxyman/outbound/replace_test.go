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

func TestManagerReplaceHandlersUpdatesTagIncarnations(t *testing.T) {
	manager, err := New(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Start(); err != nil {
		t.Fatal(err)
	}
	for _, h := range []outbound.Handler{taggedHandler{tag: "a"}, taggedHandler{tag: "b"}} {
		if err := manager.AddHandler(context.Background(), h); err != nil {
			t.Fatal(err)
		}
	}
	incA1, okA1 := manager.TagIncarnation("a")
	incB1, okB1 := manager.TagIncarnation("b")
	if !okA1 || !okB1 || incA1 == 0 || incB1 <= incA1 {
		t.Fatalf("initial incarnations = a:(%d,%v) b:(%d,%v)", incA1, okA1, incB1, okB1)
	}

	// Replace "a", add "c", and remove "b" atomically.
	replaced, err := manager.ReplaceHandlers(
		[]outbound.Handler{taggedHandler{tag: "a"}, taggedHandler{tag: "c"}},
		"b",
	)
	if err != nil {
		t.Fatalf("ReplaceHandlers failed: %v", err)
	}
	if len(replaced) != 2 {
		t.Fatalf("replaced count = %d, want 2", len(replaced))
	}
	if incB, okB := manager.TagIncarnation("b"); okB || incB != 0 {
		t.Fatalf("removed tag b still has incarnation (%d, %v)", incB, okB)
	}
	incA2, okA2 := manager.TagIncarnation("a")
	incC1, okC1 := manager.TagIncarnation("c")
	if !okA2 || incA2 <= incB1 {
		t.Fatalf("replaced tag a incarnation = (%d, %v), want > %d", incA2, okA2, incB1)
	}
	if !okC1 || incC1 <= incA2 {
		t.Fatalf("added tag c incarnation = (%d, %v), want > %d", incC1, okC1, incA2)
	}

	// Re-adding "b" via ReplaceHandlers gets a strictly newer incarnation than its original one.
	if _, err := manager.ReplaceHandlers([]outbound.Handler{taggedHandler{tag: "b"}}); err != nil {
		t.Fatalf("re-add b failed: %v", err)
	}
	incB2, okB2 := manager.TagIncarnation("b")
	if !okB2 || incB2 <= incC1 || incB2 <= incB1 {
		t.Fatalf("re-added tag b incarnation = (%d, %v), want > %d", incB2, okB2, incC1)
	}
}
