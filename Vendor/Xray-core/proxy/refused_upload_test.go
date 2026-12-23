package proxy_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	stdnet "net"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/internal/refusaltest"
	"github.com/xtls/xray-core/transport"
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

func freePort(t *testing.T, network string) int {
	t.Helper()
	if network == "udp" {
		conn, err := stdnet.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		return conn.LocalAddr().(*stdnet.UDPAddr).Port
	}
	listener, err := stdnet.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().(*stdnet.TCPAddr).Port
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
		{"HTTP", "http", `{}`, `{"servers":[{"address":"127.0.0.1","port":%d}]}`, ""},
		{"SOCKS", "socks", `{}`, `{"servers":[{"address":"127.0.0.1","port":%d}]}`, ""},
		{"Hysteria2", "hysteria", `{"version":2}`, `{"version":2,"address":"127.0.0.1","port":%d}`, quic},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			inStream, outStream, network := "{}", "{}", "tcp"
			if test.stream != "" {
				inStream, outStream = "{"+test.stream+serverTLS+"}", "{"+test.stream+clientTLS+"}"
			}
			if test.stream == quic {
				network = "udp"
			}
			refusaltest.Run(t, func(t *testing.T, given chan struct{}) (net.Destination, func(context.Context, *transport.Link) error) {
				port := freePort(t, network)
				startCore(t, fmt.Sprintf(`{"log":{"loglevel":"none"},"policy":{"levels":{"0":{"uplinkOnly":0}}},
				"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"%s","settings":%s,"streamSettings":%s}],
				"outbounds":[{"protocol":"freedom","settings":{"redirect":"%s","finalRules":[{"action":"allow"}]}}]}`,
					port, test.protocol, test.server, inStream, answers(t, given)))
				client := startCore(t, fmt.Sprintf(`{"log":{"loglevel":"none"},"policy":{"levels":{"0":{"uplinkOnly":0}}},
				"outbounds":[{"tag":"out","protocol":"%s","settings":%s,"streamSettings":%s}]}`, test.protocol, fmt.Sprintf(test.client, port), outStream))
				handler := client.GetFeature(outbound.ManagerType()).(outbound.Manager).GetHandler("out").(*proxyman.Handler)
				return net.TCPDestination(net.ParseAddress("192.0.2.1"), 80), func(ctx context.Context, link *transport.Link) error {
					return handler.GetOutbound().Process(ctx, link, handler)
				}
			})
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
