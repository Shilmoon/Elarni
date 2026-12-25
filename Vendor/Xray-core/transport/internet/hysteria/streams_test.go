package hysteria

import (
	"context"
	"testing"
	"time"

	"github.com/apernet/quic-go"
)

// A connection beyond the server's stream limit failed at once instead of waiting
// for the credit of a closed stream (360 of 1500 sequential connections failed).
func TestStreamsBeyondTheServerLimitWaitForCredit(t *testing.T) {
	listener := listenQUIC(t, "t", &quic.Config{MaxIncomingStreams: 1})
	go func() {
		conn, err := listener.Accept(context.Background())
		if err != nil {
			return
		}
		for {
			stream, err := conn.AcceptStream(context.Background())
			if err != nil {
				return
			}
			go func() {
				buffer := make([]byte, 1)
				stream.Read(buffer) // the client's byte ends the stream
				stream.CancelRead(0)
				stream.Close()
			}()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c := dialQUIC(t, ctx, listener.Addr(), "t", &quic.Config{})

	first, err := c.tcp(ctx)
	if err != nil {
		t.Fatal(err)
	}
	opened := make(chan error, 1)
	go func() {
		_, err := c.tcp(ctx)
		opened <- err
	}()
	time.Sleep(100 * time.Millisecond)
	first.Write([]byte{1})
	first.Close()
	if err := <-opened; err != nil {
		t.Fatalf("second stream: %v", err)
	}
}
