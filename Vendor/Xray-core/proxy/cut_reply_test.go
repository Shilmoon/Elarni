package proxy_test

import (
	"errors"
	"fmt"
	"io"
	stdnet "net"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/internal/coretest"
)

// cutting forwards one connection to server, and resets the client's side once cut is closed.
func cutting(t *testing.T, server string, cut chan struct{}) int {
	t.Helper()
	listener, err := stdnet.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		out, err := stdnet.Dial("tcp4", server)
		if err != nil {
			conn.Close()
			return
		}
		go func() { _, _ = io.Copy(out, conn) }()
		go func() { _, _ = io.Copy(conn, out) }()
		<-cut
		_ = conn.(*stdnet.TCPConn).SetLinger(0)
		conn.Close()
		out.Close()
	}()
	return listener.Addr().(*stdnet.TCPAddr).Port
}

// A profile may give an upload no time once the reply has ended (uplinkOnly 0). A reply that was cut in the middle
// is still not a whole one: the app gets a reset, which the local proxy has only from the outbound's error.
func TestACutReplyIsNotAWholeOneWithoutTimeForTheUpload(t *testing.T) {
	const id = "00000000-0000-4000-8000-000000000001"
	for name, connect := range map[string]string{
		"socks": "\x05\x01\x00" + "\x05\x01\x00\x01\xc0\x00\x02\x01\x00\x50",
		"http":  "CONNECT 192.0.2.1:80 HTTP/1.1\r\nHost: 192.0.2.1:80\r\n\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			target, err := stdnet.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer target.Close()
			go func() {
				conn, err := target.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				_, _ = conn.Write([]byte("part"))
				_, _ = io.Copy(io.Discard, conn)
			}()
			serverPort := coretest.FreePort(t)
			coretest.Start(t, fmt.Sprintf(`{"log":{"loglevel":"none"},
				"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"clients":[{"id":"%s"}],"decryption":"none"}}],
				"outbounds":[{"protocol":"freedom","settings":{"redirect":"%s","finalRules":[{"action":"allow"}]}}]}`, serverPort, id, target.Addr()))
			cut := make(chan struct{})
			relay := cutting(t, fmt.Sprintf("127.0.0.1:%d", serverPort), cut)
			proxyPort := coretest.FreePort(t)
			coretest.Start(t, fmt.Sprintf(`{"log":{"loglevel":"none"},"policy":{"levels":{"0":{"uplinkOnly":0}}},
				"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"%s"}],
				"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":%d,"users":[{"id":"%s","encryption":"none"}]}]}}]}`,
				proxyPort, name, relay, id))

			app, err := stdnet.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", proxyPort))
			if err != nil {
				t.Fatal(err)
			}
			defer app.Close()
			_ = app.SetDeadline(time.Now().Add(20 * time.Second))
			if _, err := app.Write([]byte(connect)); err != nil {
				t.Fatal(err)
			}
			if _, err := app.Write([]byte("request")); err != nil {
				t.Fatal(err)
			}
			for got, b := "", make([]byte, 256); !strings.HasSuffix(got, "part"); {
				n, err := app.Read(b)
				if err != nil {
					t.Fatalf("the app read %q, %v", got, err)
				}
				got += string(b[:n])
			}
			close(cut)
			rest, err := io.ReadAll(app)
			if len(rest) != 0 || !errors.Is(err, syscall.ECONNRESET) && !errors.Is(err, syscall.Errno(10054)) { // WSAECONNRESET
				t.Errorf("after a cut the app read %q, %v; want a reset", rest, err)
			}
		})
	}
}
