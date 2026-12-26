package splithttp_test

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport/internet/splithttp"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// Over HTTP/3, flows share a QUIC connection. Three downloads the app stopped reading held
// the connection window with their unread bytes, so every other flow on it froze.
func TestH3StalledDownloadsLeaveTheConnectionUsable(t *testing.T) {
	server := xhttpServer(t, true, nil, func(conn stat.Connection) { // the client's byte starts an endless download
		defer conn.Close()
		if _, err := conn.Read(make([]byte, 1)); err != nil {
			return
		}
		chunk := make([]byte, 64<<10)
		for {
			if _, err := conn.Write(chunk); err != nil {
				return
			}
		}
	})
	client := xhttpClient(t, true, `{"path":"/x","mode":"stream-one","xmux":{"maxConcurrency":16}}`)
	dest := destination(t, server)
	for range 3 {
		stalled, err := splithttp.Dial(context.Background(), dest, client)
		if err != nil {
			t.Fatal(err)
		}
		defer stalled.Close()
		stalled.Write([]byte{1})
	}
	time.Sleep(time.Second) // the server fills what the stalled downloads may hold
	fresh, err := splithttp.Dial(context.Background(), dest, client)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	fresh.Write([]byte{1})
	got := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(fresh, make([]byte, 1<<20))
		got <- err
	}()
	select {
	case err := <-got:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a fresh download got no megabyte in 5 s")
	}
}
