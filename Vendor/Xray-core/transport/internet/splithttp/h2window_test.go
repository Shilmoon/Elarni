package splithttp

import (
	"context"
	gotls "crypto/tls"
	"io"
	gonet "net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/tls"
	"golang.org/x/net/http2"
)

func h2ParamsConfig(h2Params string) *internet.MemoryStreamConfig {
	return &internet.MemoryStreamConfig{
		ProtocolName:     "splithttp",
		ProtocolSettings: &Config{Mode: "packet-up", H2Params: []byte(h2Params)},
		SecurityType:     "tls",
		SecuritySettings: &tls.Config{ServerName: "localhost", AllowInsecure: true},
	}
}

func TestHTTP2DownloadsAdvertiseThePlatformsStreamWindow(t *testing.T) {
	certificates := httptest.NewUnstartedServer(nil)
	certificates.StartTLS()
	defer certificates.Close()
	platform := h2StreamWindow(runtime.GOOS)
	if platform == 0 {
		platform = 6 << 20 // Chromium's
	}
	for h2Params, want := range map[string]int{"": platform, `{"MaxReceiveBufferPerStream":524288}`: 512 << 10} {
		listener, err := gotls.Listen("tcp", "127.0.0.1:0", &gotls.Config{Certificates: certificates.TLS.Certificates, NextProtos: []string{"h2"}})
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		client := OpenDialer(t, h2ParamsConfig(h2Params))
		go func() {
			if conn, err := client.Dial(t.Context(), net.DestinationFromAddr(listener.Addr())); err == nil {
				conn.Close()
			}
		}()
		server, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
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
		if window, _ := settings.Value(http2.SettingInitialWindowSize); int(window) != want {
			t.Fatalf("h2Params %q: stream window %d, want %d", h2Params, window, want)
		}
		common.Close(client)
	}
}

// A stalled download holds its window: iOS kills the packet tunnel above about 50 MB, and phones have less memory than
// computers, where one stream may be faster. A profile may lower a phone's window but not raise it.
func TestHTTP2StreamWindowFitsThePlatformsMemory(t *testing.T) {
	for goos, want := range map[string]int{"ios": 1 << 20, "android": 2 << 20, "darwin": 0, "windows": 0, "linux": 0} {
		if got := h2StreamWindow(goos); got != want {
			t.Errorf("%s: stream window %d, want %d", goos, got, want)
		}
		limited := h2Limits(goos, nil)
		if want == 0 {
			if limited != nil {
				t.Errorf("%s: a computer without h2Params does not take the library's defaults: %+v", goos, limited)
			}
		} else if limited.MaxReceiveBufferPerStream != want {
			t.Errorf("%s without h2Params: stream window %d, want %d", goos, limited.MaxReceiveBufferPerStream, want)
		}
		for _, set := range []int{512 << 10, 0, -1, 8 << 20} {
			profile := &http.HTTP2Config{MaxReceiveBufferPerStream: set, MaxConcurrentStreams: 7}
			expected := set
			if want != 0 && (set <= 0 || set > want) {
				expected = want
			}
			got := h2Limits(goos, profile)
			if got.MaxReceiveBufferPerStream != expected || got.MaxConcurrentStreams != 7 {
				t.Errorf("%s with a window of %d: %+v, want a window of %d and the rest unchanged", goos, set, got, expected)
			}
			if profile.MaxReceiveBufferPerStream != set {
				t.Errorf("%s: the profile's shared settings changed to %d", goos, profile.MaxReceiveBufferPerStream)
			}
		}
	}
}

// The error of bad h2Params left the dialer locked, and the next dial waited forever.
func TestBadH2ParamsFailEveryDial(t *testing.T) {
	client := OpenDialer(t, h2ParamsConfig("{"))
	for range 2 {
		failed := make(chan error, 1)
		go func() {
			_, err := client.Dial(context.Background(), net.DestinationFromAddr(&gonet.TCPAddr{IP: gonet.IPv4(127, 0, 0, 1), Port: 1}))
			failed <- err
		}()
		select {
		case err := <-failed:
			if err == nil {
				t.Fatal("dialed with h2Params that do not parse")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a dial with h2Params that do not parse hangs")
		}
	}
}
