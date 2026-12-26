package tls

import (
	"bytes"
	"fmt"
	gonet "net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/cache"
	"golang.org/x/net/http2"
)

// freshECHCaches gives the test caches of its own.
func freshECHCaches(t *testing.T) {
	configs, clients := GlobalECHConfigCache, clientForECHDOH
	GlobalECHConfigCache, clientForECHDOH = cache.NewLru(maxECHCacheEntries), cache.NewLru(maxECHDOHClients)
	t.Cleanup(func() { GlobalECHConfigCache, clientForECHDOH = configs, clients })
}

func TestECHCacheAndClientMapsAreBounded(t *testing.T) {
	freshECHCaches(t)
	kept := func(c cache.Lru, name string, asked int) (n int) {
		for i := range asked {
			if _, ok := c.Get(fmt.Sprintf(name, i)); ok {
				n++
			}
		}
		return n
	}

	for i := range maxECHCacheEntries + 20 {
		loadOrCreateECHCache(fmt.Sprintf("test-cache-key-%d", i))
	}
	if n := kept(GlobalECHConfigCache, "test-cache-key-%d", maxECHCacheEntries+20); n != maxECHCacheEntries {
		t.Fatalf("%d ECH configurations kept, want %d", n, maxECHCacheEntries)
	}

	for i := range maxECHDOHClients + 10 {
		loadOrCreateECHDOHClient(fmt.Sprintf("test-client-key-%d", i), func() *http.Client {
			return &http.Client{Timeout: time.Second}
		})
	}
	if n := kept(clientForECHDOH, "test-client-key-%d", maxECHDOHClients+10); n != maxECHDOHClients {
		t.Fatalf("%d ECH DoH clients kept, want %d", n, maxECHDOHClients)
	}
}

func TestECHDoHRejectsOversizedResponseBody(t *testing.T) {
	ln, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	h2s := &http2.Server{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("A"), maxECHDOHResponseBytes+1024))
	})
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go h2s.ServeConn(conn, &http2.ServeConnOpts{Handler: handler})
		}
	}()

	server := "h2c://" + ln.Addr().String() + "/dns-query"
	freshECHCaches(t)
	t.Cleanup(func() {
		if c, ok := clientForECHDOH.Get(ECHCacheKey(server, "", nil)); ok {
			c.(*http.Client).CloseIdleConnections()
		}
	})

	_, _, err = dnsQuery(server, "example.test", nil)
	if err == nil {
		t.Fatal("expected oversized DoH response to fail")
	}
	if !strings.Contains(err.Error(), "too large") {
		t.Fatalf("unexpected error: %v", err)
	}
}
