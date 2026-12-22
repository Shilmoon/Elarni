package splithttp

import (
	"context"
	"io"
	"net"
	"net/http"
	"runtime"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

func TestHTTP2DownloadsAdvertiseThePlatformsStreamWindow(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	transport := h2Transport(func(context.Context) (net.Conn, error) { return client, nil }, 0, nil)
	defer transport.CloseIdleConnections()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		request, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.test/", nil)
		if response, err := transport.RoundTrip(request); err == nil {
			response.Body.Close()
		}
	}()
	server.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(server, make([]byte, len(http2.ClientPreface))); err != nil {
		t.Fatal(err)
	}
	frame, err := http2.NewFramer(io.Discard, server).ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	settings, ok := frame.(*http2.SettingsFrame)
	if !ok {
		t.Fatalf("first frame %v", frame)
	}
	if window, _ := settings.Value(http2.SettingInitialWindowSize); int(window) != h2StreamWindow(runtime.GOOS) {
		t.Fatalf("stream window %d, want %d", window, h2StreamWindow(runtime.GOOS))
	}
}

// A stalled download holds its window: iOS kills the packet tunnel above about 50 MB, and phones have less memory than
// computers, where one stream may be faster.
func TestHTTP2StreamWindowFitsThePlatformsMemory(t *testing.T) {
	for goos, want := range map[string]int{"ios": 1 << 20, "android": 2 << 20, "darwin": 4 << 20, "windows": 4 << 20, "linux": 4 << 20} {
		if got := h2StreamWindow(goos); got != want {
			t.Errorf("%s: stream window %d, want %d", goos, got, want)
		}
	}
}
