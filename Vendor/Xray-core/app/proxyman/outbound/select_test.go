package outbound

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/transport"
)

type taggedHandler struct{ tag string }

func (h taggedHandler) Start() error                              { return nil }
func (h taggedHandler) Close() error                              { return nil }
func (h taggedHandler) Tag() string                               { return h.tag }
func (h taggedHandler) Dispatch(context.Context, *transport.Link) {}
func (h taggedHandler) SenderSettings() *serial.TypedMessage      { return nil }
func (h taggedHandler) ProxySettings() *serial.TypedMessage       { return nil }

// Every connection that a balancer routes asks Select for its outbounds, and a reload of the
// routing adds and removes outbounds meanwhile (Elarni: with failover in the core every profile
// routes through a balancer). Run with -race: the selector's cache is replaced under them.
func TestManagerSelectsWhileOutboundsChange(t *testing.T) {
	manager, err := New(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.AddHandler(context.Background(), taggedHandler{tag: "proxy"}); err != nil {
		t.Fatal(err)
	}
	var routed sync.WaitGroup
	stop := make(chan struct{})
	for range 4 {
		routed.Add(1)
		go func() {
			defer routed.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if tags := manager.Select([]string{"elarni-exact:proxy"}); len(tags) != 1 || tags[0] != "proxy" {
					t.Errorf("selected %v", tags)
					return
				}
			}
		}()
	}
	for i := range 200 {
		tag := fmt.Sprintf("app-%d", i)
		if err := manager.AddHandler(context.Background(), taggedHandler{tag: tag}); err != nil {
			t.Fatal(err)
		}
		if err := manager.RemoveHandler(context.Background(), tag); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	routed.Wait()
}
