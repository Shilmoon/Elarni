package proxy_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	stdnet "net"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/internal/refusaltest"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/pipe"
)

func startCore(t *testing.T, config string) *core.Instance {
	t.Helper()
	parsed, err := serial.LoadJSONConfig(strings.NewReader(config))
	if err != nil {
		t.Fatal(err)
	}
	instance, err := core.New(parsed)
	if err != nil {
		t.Fatal(err)
	}
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { instance.Close() })
	return instance
}

// answers is a server that answers a part of an upload, ends its side once given is closed, and reads no more.
func answers(t *testing.T, given chan struct{}) string {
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
		t.Cleanup(func() { conn.Close() })
		_, _ = io.ReadFull(conn, make([]byte, refusaltest.Part))
		_, _ = conn.Write([]byte(refusaltest.Answer))
		<-given
		_ = conn.(*stdnet.TCPConn).CloseWrite()
	}()
	return listener.Addr().String()
}

// givenPorts are the ports freePort returned: tests that run at once would share one that is given twice.
var givenPorts sync.Map

// freePort picks a port below the ephemeral ranges: one that the system handed out could go to another process
// before the core listens on it.
func freePort(t *testing.T) int {
	t.Helper()
	for range 64 {
		port := 20000 + rand.IntN(12000)
		address := fmt.Sprintf("127.0.0.1:%d", port)
		tcp, err := stdnet.Listen("tcp4", address)
		if err != nil {
			continue
		}
		udp, err := stdnet.ListenPacket("udp4", address)
		tcp.Close()
		if err != nil {
			continue
		}
		udp.Close()
		if _, given := givenPorts.LoadOrStore(port, true); !given {
			return port
		}
	}
	t.Fatal("no free port")
	return 0
}

// A proxy server closes the connection with the upload unread once the answer has gone through.
// proxy/{freedom,tuic,shadowquic,wireguard} have tests of their own.
func TestARefusedUploadAndAWholeReply(t *testing.T) {
	const id, key = "00000000-0000-4000-8000-000000000001", "MDEyMzQ1Njc4OWFiY2RlZg=="
	certificate, sum := cert.MustGenerate(nil, cert.CommonName("localhost"), cert.DNSNames("localhost"))
	certPEM, keyPEM := certificate.ToPEM()
	lines := func(pem []byte) string {
		list, _ := json.Marshal(strings.Split(strings.TrimSpace(string(pem)), "\n"))
		return string(list)
	}
	serverTLS := fmt.Sprintf(`"security":"tls","tlsSettings":{"certificates":[{"certificate":%s,"key":%s}]}`, lines(certPEM), lines(keyPEM))
	clientTLS := fmt.Sprintf(`"security":"tls","tlsSettings":{"serverName":"localhost","pinnedPeerCertSha256":"%s"}`, hex.EncodeToString(sum[:]))
	const quic = `"network":"hysteria","hysteriaSettings":{"version":2,"auth":"fixture"},`

	for _, test := range []struct{ name, protocol, server, client, stream string }{
		{"VLESS", "vless", `{"clients":[{"id":"` + id + `"}],"decryption":"none"}`,
			`{"vnext":[{"address":"127.0.0.1","port":%d,"users":[{"id":"` + id + `","encryption":"none"}]}]}`, ""},
		{"VLESS with Vision", "vless", `{"clients":[{"id":"` + id + `","flow":"xtls-rprx-vision"}],"decryption":"none"}`,
			`{"vnext":[{"address":"127.0.0.1","port":%d,"users":[{"id":"` + id + `","encryption":"none","flow":"xtls-rprx-vision"}]}]}`, `"network":"tcp",`},
		{"VMess", "vmess", `{"clients":[{"id":"` + id + `"}]}`,
			`{"vnext":[{"address":"127.0.0.1","port":%d,"users":[{"id":"` + id + `","security":"aes-128-gcm"}]}]}`, ""},
		{"Trojan", "trojan", `{"clients":[{"password":"fixture"}]}`,
			`{"servers":[{"address":"127.0.0.1","port":%d,"password":"fixture"}]}`, `"network":"tcp",`},
		{"Shadowsocks", "shadowsocks", `{"method":"aes-128-gcm","password":"fixture","network":"tcp"}`,
			`{"servers":[{"address":"127.0.0.1","port":%d,"method":"aes-128-gcm","password":"fixture"}]}`, ""},
		{"Shadowsocks 2022", "shadowsocks", `{"method":"2022-blake3-aes-128-gcm","password":"` + key + `","network":"tcp"}`,
			`{"servers":[{"address":"127.0.0.1","port":%d,"method":"2022-blake3-aes-128-gcm","password":"` + key + `"}]}`, ""},
		{"VLESS over gRPC", "vless", `{"clients":[{"id":"` + id + `"}],"decryption":"none"}`,
			`{"vnext":[{"address":"127.0.0.1","port":%d,"users":[{"id":"` + id + `","encryption":"none"}]}]}`, `"network":"grpc",`},
		{"VLESS over gRPC in multi mode", "vless", `{"clients":[{"id":"` + id + `"}],"decryption":"none"}`,
			`{"vnext":[{"address":"127.0.0.1","port":%d,"users":[{"id":"` + id + `","encryption":"none"}]}]}`, `"network":"grpc","grpcSettings":{"multiMode":true},`},
		{"HTTP", "http", `{}`, `{"servers":[{"address":"127.0.0.1","port":%d}]}`, ""},
		{"SOCKS", "socks", `{}`, `{"servers":[{"address":"127.0.0.1","port":%d}]}`, ""},
		{"Hysteria2", "hysteria", `{"version":2}`, `{"version":2,"address":"127.0.0.1","port":%d}`, quic},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			inStream, outStream := "{}", "{}"
			if test.stream != "" {
				inStream, outStream = "{"+test.stream+serverTLS+"}", "{"+test.stream+clientTLS+"}"
			}
			refusaltest.Run(t, func(t *testing.T, given chan struct{}) (net.Destination, func(context.Context, *transport.Link) error) {
				port := freePort(t)
				startCore(t, fmt.Sprintf(`{"log":{"loglevel":"none"},"policy":{"levels":{"0":{"uplinkOnly":0}}},
				"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"%s","settings":%s,"streamSettings":%s}],
				"outbounds":[{"protocol":"freedom","settings":{"redirect":"%s","finalRules":[{"action":"allow"}]}}]}`,
					port, test.protocol, test.server, inStream, answers(t, given)))
				client := startCore(t, fmt.Sprintf(`{"log":{"loglevel":"none"},"policy":{"levels":{"0":{"uplinkOnly":0,"downlinkOnly":0}}},
				"outbounds":[{"tag":"out","protocol":"%s","settings":%s,"streamSettings":%s}]}`, test.protocol, fmt.Sprintf(test.client, port), outStream))
				handler := client.GetFeature(outbound.ManagerType()).(outbound.Manager).GetHandler("out").(*proxyman.Handler)
				return net.TCPDestination(net.ParseAddress("192.0.2.1"), 80), func(ctx context.Context, link *transport.Link) error {
					return handler.GetOutbound().Process(ctx, link, handler)
				}
			})
		})
	}
}

// refusingDialer dials connections that take nothing more once refuses is closed.
type refusingDialer struct {
	internet.Dialer
	refuses chan struct{}
	refused chan struct{} // closed with the first write that fails
}

type refusingConn struct {
	stat.Connection
	dialer *refusingDialer
	once   sync.Once
}

func (d *refusingDialer) Dial(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	conn, err := d.Dialer.Dial(ctx, dest)
	return &refusingConn{Connection: conn, dialer: d}, err
}

func (c *refusingConn) Write(b []byte) (int, error) {
	select {
	case <-c.dialer.refuses:
		c.once.Do(func() { close(c.dialer.refused) })
		return 0, syscall.EPIPE
	default:
		return c.Connection.Write(b)
	}
}

// VMess tells the server that the app has ended its side. A server that takes no more by then still has its reply
// read.
func TestARefusedEndOfAnUploadStillHasItsReply(t *testing.T) {
	const id = "00000000-0000-4000-8000-000000000001"
	target, err := stdnet.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	port := freePort(t)
	startCore(t, fmt.Sprintf(`{"log":{"loglevel":"none"},
		"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"vmess","settings":{"clients":[{"id":"%s"}]}}],
		"outbounds":[{"protocol":"freedom","settings":{"redirect":"%s","finalRules":[{"action":"allow"}]}}]}`, port, id, target.Addr()))
	client := startCore(t, fmt.Sprintf(`{"log":{"loglevel":"none"},"policy":{"levels":{"0":{"uplinkOnly":0,"downlinkOnly":0}}},
		"outbounds":[{"tag":"out","protocol":"vmess","settings":{"vnext":[{"address":"127.0.0.1","port":%d,"users":[{"id":"%s","security":"aes-128-gcm"}]}]}}]}`, port, id))
	handler := client.GetFeature(outbound.ManagerType()).(outbound.Manager).GetHandler("out").(*proxyman.Handler)
	dialer := &refusingDialer{Dialer: handler, refuses: make(chan struct{}), refused: make(chan struct{})}

	uplink, upload := pipe.New()
	reply, output := pipe.New()
	ended := make(chan error, 1)
	go func() {
		ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: net.TCPDestination(net.ParseAddress("192.0.2.1"), 80)}})
		err := handler.GetOutbound().Process(ctx, &transport.Link{Reader: uplink, Writer: output}, dialer)
		pipe.FailReply(ctx, output) // as the outbound's handler does
		ended <- err
	}()
	if err := upload.WriteMultiBuffer(buf.MergeBytes(nil, []byte("upload"))); err != nil {
		t.Fatal(err)
	}
	conn, err := target.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := io.ReadFull(conn, make([]byte, len("upload"))); err != nil {
		t.Fatal(err)
	}
	close(dialer.refuses)
	if err := upload.Close(); err != nil {
		t.Fatal(err)
	}
	<-dialer.refused
	select { // an outbound that does not wait for the reply ends now
	case err := <-ended:
		t.Fatalf("the outbound ended before the reply: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if _, err := conn.Write([]byte(refusaltest.Answer)); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if got, err := reply.ReadMultiBufferTimeout(20 * time.Second); got.String() != refusaltest.Answer || err != nil {
		t.Errorf("the app read %q, %v", got, err)
	}
	if _, err := reply.ReadMultiBufferTimeout(20 * time.Second); err != io.EOF {
		t.Errorf("a whole reply ended with %v", err)
	}
	if err := <-ended; !errors.Is(err, syscall.EPIPE) {
		t.Errorf("the outbound ended with %v", err)
	}
}

// A WebSocket with early data and an XMC mask shake hands with the first write. A server that ends the connection
// then has failed it: an app must not take that for an empty reply.
func TestAServerThatEndsTheHandshakeGivesNoEmptyReply(t *testing.T) {
	listener, err := stdnet.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.(*stdnet.TCPConn).CloseWrite()
			go func() { _, _ = io.Copy(io.Discard, conn); conn.Close() }()
		}
	}()
	for name, stream := range map[string]string{
		"WebSocket with early data": `"network":"ws","wsSettings":{"path":"/?ed=2048"},"security":"tls","tlsSettings":{"serverName":"localhost"}`,
		"XMC": `"network":"tcp","finalmask":{"tcp":[{"type":"xmc","settings":{"password":"fixture","profiles":[{"username":"fixture",
			"uuid":"00000000-0000-4000-8000-000000000001","texturesValue":"fixture","texturesSignature":"fixture"}]}}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			client := startCore(t, fmt.Sprintf(`{"log":{"loglevel":"none"},"policy":{"levels":{"0":{"downlinkOnly":0}}},
				"outbounds":[{"tag":"out","protocol":"vless","streamSettings":{%s},"settings":{"vnext":[{"address":"127.0.0.1","port":%d,
				"users":[{"id":"00000000-0000-4000-8000-000000000001","encryption":"none"}]}]}}]}`, stream, listener.Addr().(*stdnet.TCPAddr).Port))
			handler := client.GetFeature(outbound.ManagerType()).(outbound.Manager).GetHandler("out")
			uplink, upload := pipe.New()
			if err := upload.WriteMultiBuffer(buf.MergeBytes(nil, []byte("upload"))); err != nil {
				t.Fatal(err)
			}
			reply, output := pipe.New()
			ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: net.TCPDestination(net.ParseAddress("192.0.2.1"), 80)}})
			go handler.Dispatch(ctx, &transport.Link{Reader: uplink, Writer: output})
			if got, err := reply.ReadMultiBufferTimeout(20 * time.Second); err != io.ErrClosedPipe {
				t.Errorf("the app read %q, %v; want %v", got, err, io.ErrClosedPipe)
			}
		})
	}
}

// A connection that carries the flows of many apps ends with its upload, whatever still comes back on it: they
// would be stuck on it.
func TestOnlyTheConnectionOfOneAppWaitsForTheReply(t *testing.T) {
	for _, test := range []struct {
		target net.Destination
		stays  time.Duration
	}{
		{net.TCPDestination(net.DomainAddress("example.com"), 80), proxy.RefusedUploadReplyIdle},
		{net.TCPDestination(net.DomainAddress("v1.mux.cool"), 9527), 0},
	} {
		synctest.Test(t, func(t *testing.T) {
			timeouts := policy.SessionDefault().Timeouts
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			timer := signal.CancelAfterInactivity(ctx, cancel, timeouts.ConnectionIdle)
			refused := errors.New("refused")
			_, reply := pipe.New()
			began := time.Now()
			err := proxy.NewExchange(ctx, timer, timeouts, test.target).Run(ctx, reply,
				func() error { return buf.WriteError(refused) },
				func() error { <-ctx.Done(); return ctx.Err() })
			if took := time.Since(began); took != test.stays || !errors.Is(err, refused) {
				t.Errorf("%v ended after %v with %v; want %v with %v", test.target, took, err, test.stays, refused)
			}
		})
	}
}
