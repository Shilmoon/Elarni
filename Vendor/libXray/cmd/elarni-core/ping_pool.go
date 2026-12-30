package main

import (
	"context"
	"encoding/json"
	"io"
	"sync"

	libxray "github.com/xtls/libxray"
)

// pingServer runs one test, with a core of its own, until it ends or ctx does.
type pingServer func(ctx context.Context, payload json.RawMessage) string

// maxPooledPings bounds the tests, and so the cores, of one process.
const maxPooledPings = 96

// pingReply is what the app reads of a finished test. A failure keeps the typed codes and stages of its
// diagnostics, never an endpoint or the core's text.
func pingReply(text string) string {
	var reply struct {
		Success bool                  `json:"success"`
		Data    *libxray.PingResponse `json:"data"`
	}
	if json.Unmarshal([]byte(text), &reply) == nil {
		if reply.Success {
			return text
		}
		if reply.Data != nil {
			encoded, _ := json.Marshal(map[string]any{"success": false, "error": "ping_failed", "data": reply.Data})
			return string(encoded)
		}
	}
	return `{"success":false,"error":"ping_failed"}`
}

// servePings runs the tests of many servers in one process, side by side, until the input closes. Each
// "ping" names an ID, which its reply carries and "cancelPing" ends it by; the cancelled one still replies,
// once its core is gone. A test that finds no room is answered "probe_busy", as one the core refuses is.
func servePings(requests <-chan string, closed <-chan struct{}, output io.Writer, ping pingServer) int {
	all, end := context.WithCancel(context.Background())
	defer end()
	var lock sync.Mutex // the output, and running
	running := map[string]context.CancelFunc{}
	failed := make(chan int, 1)
	reply := func(id, text string) {
		lock.Lock()
		defer lock.Unlock()
		if cancel := running[id]; cancel != nil {
			cancel()
			delete(running, id)
		}
		if code, ok := sendLine(closed, output, attachReplyID(text, id)); !ok {
			select {
			case failed <- code:
			default:
			}
		}
	}
	for {
		var raw string
		select {
		case <-closed:
			return 0
		case code := <-failed:
			return code
		case raw = <-requests:
		}
		var request struct {
			APIVersion int             `json:"apiVersion"`
			Method     string          `json:"method"`
			ID         string          `json:"id"`
			Payload    json.RawMessage `json:"payload"`
		}
		if json.Unmarshal([]byte(raw), &request) != nil || request.APIVersion != 1 || request.ID == "" || len(request.ID) > 64 {
			return 1
		}
		lock.Lock()
		cancel, count := running[request.ID], len(running)
		lock.Unlock()
		switch {
		case request.Method == "cancelPing":
			if cancel != nil {
				cancel()
			}
		case request.Method != "ping" || cancel != nil:
			return 1
		case count >= maxPooledPings:
			go reply(request.ID, `{"success":false,"error":"ping_failed","data":{"diagnostics":{"code":"probe_busy"}}}`)
		default:
			ctx, cancel := context.WithCancel(all)
			lock.Lock()
			running[request.ID] = cancel
			lock.Unlock()
			go func() {
				text := `{"success":false,"error":"core_failed"}`
				defer func() {
					_ = recover()
					reply(request.ID, text)
				}()
				text = ping(ctx, request.Payload)
			}()
		}
	}
}
