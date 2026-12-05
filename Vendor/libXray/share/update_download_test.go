package share

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/xtls/libxray/update"
)

// updateFeedHarness serves TLS on loopback while presenting a public address through socksFixture,
// so CheckUpdate runs its real HTTPS, TLS, redirect and risk checks without touching the network.
func updateFeedHarness(t *testing.T, handler http.HandlerFunc) (baseURL, proxy string, resolve func(context.Context, string, string) ([]netip.Addr, error), transport func() *http.Transport) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	targets := make(chan string, 32)
	proxy = "socks5://user:pass@" + socksFixture(t, targets, server.Listener.Addr().String())
	baseURL = "https://example.com:" + port
	resolve = func(_ context.Context, _, host string) ([]netip.Addr, error) {
		switch host {
		case "example.com":
			return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
		case "private.example":
			return []netip.Addr{netip.MustParseAddr("192.168.1.10")}, nil
		default:
			return nil, fmt.Errorf("unexpected host %q", host)
		}
	}
	transport = func() *http.Transport {
		return &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}
	}
	return baseURL, proxy, resolve, transport
}

func TestCheckUpdateRefusesHTTPFeedWithZeroRequests(t *testing.T) {
	var requests, resolutions atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte(`{"version":"9.0.0","url":"https://mirror.example/"}`))
	}))
	defer server.Close()
	resolve := func(_ context.Context, _, _ string) ([]netip.Addr, error) {
		resolutions.Add(1)
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	}
	transport := func() *http.Transport { return &http.Transport{} }
	for _, target := range []string{server.URL + "/feed.json", "http://example.com/feed.json"} {
		if _, err := checkUpdateUsing(context.Background(), target, "", "", resolve, transport); err == nil {
			t.Fatalf("%s: expected error", target)
		}
	}
	if requests.Load() != 0 || resolutions.Load() != 0 {
		t.Fatalf("http feed touched network: requests=%d resolutions=%d", requests.Load(), resolutions.Load())
	}
}

func TestCheckUpdateRefusesRedirectToHTTP(t *testing.T) {
	var httpRequests atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		httpRequests.Add(1)
		_, _ = w.Write([]byte(`{"version":"9.0.0","url":"https://mirror.example/"}`))
	}))
	defer plain.Close()
	_, plainPort, _ := net.SplitHostPort(plain.Listener.Addr().String())
	baseURL, proxy, resolve, transport := updateFeedHarness(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.com:"+plainPort+"/feed.json", http.StatusFound)
	})
	_, err := checkUpdateUsing(context.Background(), baseURL+"/start", "", proxy, resolve, transport)
	if err == nil || err.Error() != "approval_required" {
		t.Fatalf("redirect to http: got %v, want approval_required", err)
	}
	if httpRequests.Load() != 0 {
		t.Fatalf("http redirect target received %d requests", httpRequests.Load())
	}
}

func TestCheckUpdateRefusesPrivateTargets(t *testing.T) {
	// Direct private and loopback targets never dial and return approval_required.
	for name, ip := range map[string]string{
		"rfc1918":  "10.0.0.1",
		"loopback": "127.0.0.1",
	} {
		t.Run(name, func(t *testing.T) {
			resolve := func(_ context.Context, _, _ string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr(ip)}, nil
			}
			_, err := checkUpdateUsing(context.Background(), "https://example.com/feed.json", "", "", resolve, func() *http.Transport { return &http.Transport{} })
			if err == nil || err.Error() != "approval_required" {
				t.Fatalf("got %v, want approval_required", err)
			}
		})
	}

	// A redirect from a public https server onto a private address is also refused.
	baseURL, proxy, resolve, transport := updateFeedHarness(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://private.example/feed.json", http.StatusFound)
	})
	if _, err := checkUpdateUsing(context.Background(), baseURL+"/start", "", proxy, resolve, transport); err == nil || err.Error() != "approval_required" {
		t.Fatalf("redirect to private: got %v, want approval_required", err)
	}
}

func TestCheckUpdateRefusesBodyOverOneMiB(t *testing.T) {
	oversized := bytes.Repeat([]byte("a"), update.MaxFeedBytes+1)
	baseURL, proxy, resolve, transport := updateFeedHarness(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/chunked" {
			w.WriteHeader(http.StatusOK)
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
		}
		_, _ = w.Write(oversized)
	})
	for _, path := range []string{"/sized", "/chunked"} {
		if _, err := checkUpdateUsing(context.Background(), baseURL+path, "", proxy, resolve, transport); err == nil || err.Error() != "input_too_large" {
			t.Errorf("%s: got %v, want input_too_large", path, err)
		}
	}
}

func TestCheckUpdateAllowsFiveRedirectsAndRefusesSix(t *testing.T) {
	var baseURL string
	baseURL, proxy, resolve, transport := updateFeedHarness(t, func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
		if len(parts) != 2 {
			http.NotFound(w, r)
			return
		}
		remaining, err := strconv.Atoi(parts[1])
		if err != nil {
			http.NotFound(w, r)
			return
		}
		if remaining > 0 {
			http.Redirect(w, r, fmt.Sprintf("%s/hops/%d", baseURL, remaining-1), http.StatusFound)
			return
		}
		_, _ = w.Write([]byte(`{"version":"9.0.0","url":"https://mirror.example/9.0.0"}`))
	})
	got, err := checkUpdateUsing(context.Background(), baseURL+"/hops/5", "", proxy, resolve, transport)
	if err != nil || got.Version != "9.0.0" || !got.Newer {
		t.Fatalf("5 redirects: got %+v, err=%v", got, err)
	}
	if _, err := checkUpdateUsing(context.Background(), baseURL+"/hops/6", "", proxy, resolve, transport); err == nil || err.Error() != "fetch_failed" {
		t.Fatalf("6 redirects: got %v, want fetch_failed", err)
	}
}

func TestCheckUpdateRefusesNonLoopbackProxy(t *testing.T) {
	var resolutions atomic.Int32
	resolve := func(_ context.Context, _, _ string) ([]netip.Addr, error) {
		resolutions.Add(1)
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	}
	transport := func() *http.Transport { return &http.Transport{} }
	for _, bad := range []string{
		"socks5://192.0.2.1:1080",
		"socks5://10.0.0.1:1080",
		"http://127.0.0.1:1080",
		"socks5://localhost:1080",
		"socks5://127.0.0.1",
	} {
		if _, err := checkUpdateUsing(context.Background(), "https://example.com/feed.json", "", bad, resolve, transport); err == nil || err.Error() != "invalid_fetch_options" {
			t.Errorf("%s: got %v, want invalid_fetch_options", bad, err)
		}
	}
	if resolutions.Load() != 0 {
		t.Fatalf("bad proxy still resolved %d times", resolutions.Load())
	}
}

func TestCheckUpdateSendsPlainUserAgentAndNoHWID(t *testing.T) {
	headers := make(chan http.Header, 1)
	baseURL, proxy, resolve, transport := updateFeedHarness(t, func(w http.ResponseWriter, r *http.Request) {
		headers <- r.Header.Clone()
		_, _ = w.Write([]byte(`{"tag_name":"v9.2.0+7","html_url":"https://github.com/o/elarni/releases/tag/v9.2.0","assets":[{"name":"SHA256SUMS","browser_download_url":"https://github.com/o/elarni/releases/download/v9.2.0/SHA256SUMS"}]}`))
	})
	got, err := checkUpdateUsing(context.Background(), baseURL+"/latest", "9.1.0", proxy, resolve, transport)
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != "9.2.0" || !got.Newer || !got.NewerThanHeld || len(got.Assets) != 1 {
		t.Fatalf("unexpected release: %+v", got)
	}
	sent := <-headers
	if sent.Get("User-Agent") != "Elarni" {
		t.Errorf("User-Agent = %q, want Elarni", sent.Get("User-Agent"))
	}
	for _, forbidden := range []string{"X-HWID", "X-Device-OS", "X-Ver-OS", "X-Device-Model"} {
		if value := sent.Get(forbidden); value != "" {
			t.Errorf("%s = %q, want absent", forbidden, value)
		}
	}
}
