package tls

import (
	"bytes"
	"fmt"
	gonet "net"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

func TestECHCacheAndClientMapsAreBounded(t *testing.T) {
	// Reset global maps/orders after test to avoid polluting other tests.
	echCacheMu.Lock()
	origCacheOrder := append([]string(nil), echCacheOrder...)
	echCacheMu.Unlock()
	echClientMu.Lock()
	origClientOrder := append([]string(nil), echClientOrder...)
	echClientMu.Unlock()
	t.Cleanup(func() {
		echCacheMu.Lock()
		for _, k := range echCacheOrder {
			GlobalECHConfigCache.Delete(k)
		}
		echCacheOrder = origCacheOrder
		echCacheMu.Unlock()

		echClientMu.Lock()
		for _, k := range echClientOrder {
			clientForECHDOH.Delete(k)
		}
		echClientOrder = origClientOrder
		echClientMu.Unlock()
	})

	for i := 0; i < maxECHCacheEntries+20; i++ {
		loadOrCreateECHCache(fmt.Sprintf("test-cache-key-%d", i))
	}
	echCacheMu.Lock()
	gotCacheLen := len(echCacheOrder)
	echCacheMu.Unlock()
	if gotCacheLen > maxECHCacheEntries {
		t.Fatalf("echCacheOrder len = %d, want <= %d", gotCacheLen, maxECHCacheEntries)
	}

	for i := 0; i < maxECHDOHClients+10; i++ {
		loadOrCreateECHDOHClient(fmt.Sprintf("test-client-key-%d", i), func() *http.Client {
			return &http.Client{Timeout: time.Second}
		})
	}
	echClientMu.Lock()
	gotClientLen := len(echClientOrder)
	echClientMu.Unlock()
	if gotClientLen > maxECHDOHClients {
		t.Fatalf("echClientOrder len = %d, want <= %d", gotClientLen, maxECHDOHClients)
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
	t.Cleanup(func() {
		key := ECHCacheKey(server, "", nil)
		echClientMu.Lock()
		if c, ok := clientForECHDOH.LoadAndDelete(key); ok && c != nil {
			c.CloseIdleConnections()
		}
		for i, k := range echClientOrder {
			if k == key {
				echClientOrder = append(echClientOrder[:i], echClientOrder[i+1:]...)
				break
			}
		}
		echClientMu.Unlock()
	})

	_, _, err = dnsQuery(server, "example.test", nil)
	if err == nil {
		t.Fatal("expected oversized DoH response to fail")
	}
	if !strings.Contains(err.Error(), "too large") {
		t.Fatalf("unexpected error: %v", err)
	}
}
