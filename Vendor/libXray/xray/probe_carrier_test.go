package xray

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/sagernet/sing-quic"
	"github.com/sagernet/sing-quic/tuic"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	ST "github.com/sagernet/sing/common/tls"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
)

// lossyPath is the way to a UDP server at a fixed address, which can lose a client's port for good.
type lossyPath struct {
	net.PacketConn
	mu    sync.Mutex
	ports map[string]net.Conn // by the client's address; nil once the port is lost
}

func newLossyPath(t *testing.T, server string) *lossyPath {
	t.Helper()
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &lossyPath{PacketConn: socket, ports: map[string]net.Conn{}}
	t.Cleanup(func() { _ = socket.Close(); p.loseThePorts() })
	go func() {
		packet := make([]byte, 65535)
		for {
			n, client, err := socket.ReadFrom(packet)
			if err != nil {
				return
			}
			p.mu.Lock()
			up, known := p.ports[client.String()]
			if !known {
				if up, err = net.Dial("udp4", server); err != nil {
					p.mu.Unlock()
					return
				}
				p.ports[client.String()] = up
				go p.answers(up, client)
			}
			if up != nil {
				_, _ = up.Write(packet[:n])
			}
			p.mu.Unlock()
		}
	}()
	return p
}

func (p *lossyPath) answers(up net.Conn, client net.Addr) {
	packet := make([]byte, 65535)
	for {
		n, err := up.Read(packet)
		if err != nil {
			return
		}
		_, _ = p.WriteTo(packet[:n], client)
	}
}

func (p *lossyPath) loseThePorts() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for client, up := range p.ports {
		if up != nil {
			_ = up.Close()
			p.ports[client] = nil
		}
	}
}

// quicServerTLS is what the TUIC service takes for its TLS settings.
type quicServerTLS struct {
	ST.ServerConfig
	config *tls.Config
}

func (c *quicServerTLS) STDConfig() (*tls.Config, error) { return c.config, nil }
func (c *quicServerTLS) HandshakeTimeout() time.Duration { return 10 * time.Second }

// tuicToServer has the flows of a TUIC service answered by a server.
type tuicToServer struct{ server *failoverServer }

func (h tuicToServer) NewConnectionEx(_ context.Context, conn net.Conn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	h.server.answer(conn)
	_ = conn.Close()
}

func (tuicToServer) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	_ = conn.Close()
}

func tuicOutbound(t *testing.T, site *failoverServer) (map[string]any, *lossyPath) {
	t.Helper()
	generated, _ := cert.MustGenerate(nil, cert.DNSNames("localhost"))
	certPEM, keyPEM := generated.ToPEM()
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	const user = "00000000-0000-4000-8000-000000000001"
	service, err := tuic.NewService[int](tuic.ServiceOptions{Context: t.Context(), Logger: logger.NOP(), Handler: tuicToServer{site},
		QUICOptions: qtls.QUICOptions{IdleTimeout: time.Second}, // the client gives a lost connection up as soon
		TLSConfig:   &quicServerTLS{config: &tls.Config{Certificates: []tls.Certificate{pair}, NextProtos: []string{"h3"}}}})
	if err != nil {
		t.Fatal(err)
	}
	service.UpdateUsers([]int{1}, [][16]byte{uuid.MustParse(user)}, []string{"p"})
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Close(); _ = socket.Close() })
	if err := service.Start(socket); err != nil {
		t.Fatal(err)
	}
	path := newLossyPath(t, socket.LocalAddr().String())
	return map[string]any{"tag": "b", "protocol": "tuic",
		"settings": map[string]any{"address": "127.0.0.1", "port": path.LocalAddr().(*net.UDPAddr).Port, "uuid": user, "password": "p"},
		"streamSettings": map[string]any{"security": "tls", "tlsSettings": map[string]any{"serverName": "localhost", "alpn": []string{"h3"}, "disableSystemRoot": true,
			"certificates": []any{map[string]any{"usage": "verify", "certificate": []string{string(certPEM)}}}}}}, path
}

// wireGuardOutbound is a tunnel to an inbound of the same core, which is returned too.
func wireGuardOutbound(t *testing.T) (outbound, inbound map[string]any, path *lossyPath) {
	t.Helper()
	var private, public [2]string
	for i := range private {
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		private[i], public[i] = base64.StdEncoding.EncodeToString(key.Bytes()), base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
	}
	port := freePort(t)
	path = newLossyPath(t, xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(port)).NetAddr())
	inbound = map[string]any{"tag": "tunnel", "listen": "127.0.0.1", "port": port, "protocol": "wireguard", "settings": map[string]any{
		"secretKey": private[0], "noKernelTun": true, "peers": []any{map[string]any{"publicKey": public[1], "allowedIPs": []string{"10.0.0.2/32"}}}}}
	outbound = map[string]any{"tag": "b", "protocol": "wireguard", "settings": map[string]any{"secretKey": private[1], "noKernelTun": true, "address": []string{"10.0.0.2/32"},
		"peers": []any{map[string]any{"publicKey": public[0], "endpoint": path.LocalAddr().String()}}}}
	return outbound, inbound, path
}

// A server that a probe asked first is one like any other afterwards: when the socket or the connection the
// probe opened is lost, its outbound opens another. The outbound keeps the context of its first flow for that, and
// the scheduler refused every dial made with a probe's once the probe was over, so that a backup worked until the
// first loss and never again.
func TestAnOutboundThatAProbeOpenedDialsAgain(t *testing.T) {
	for _, protocol := range []string{"wireguard", "tuic"} {
		t.Run(protocol, func(t *testing.T) {
			first, site := newFailoverServer(t, "a"), newFailoverServer(t, "b")
			var backup map[string]any
			var path *lossyPath
			inbounds := []any{}
			var lost func()
			if protocol == "wireguard" {
				var inbound map[string]any
				backup, inbound, path = wireGuardOutbound(t)
				inbounds = append(inbounds, inbound)
				lost = internet.SocketPathChanged // has the tunnel open another socket at once
			} else {
				backup, path = tuicOutbound(t, site)
				// Its idle timeout and more: a flow that meets the lost connection has it replaced with one of its own.
				lost = func() { time.Sleep(2 * time.Second) }
			}
			exit := redirectTo("site", site.address)
			exit["settings"].(map[string]any)["finalRules"] = []any{map[string]any{"action": "allow"}} // the site is on loopback
			if err := RunXrayFromJSON(marshal(t, map[string]any{"log": map[string]any{"loglevel": "none"}, "inbounds": inbounds,
				"outbounds": []any{redirectTo("a", first.address), backup, exit},
				"routing": map[string]any{
					"rules": []any{map[string]any{"type": "field", "inboundTag": []string{"tunnel"}, "outboundTag": "site"},
						map[string]any{"type": "field", "network": "tcp,udp", "balancerTag": "elarni-failover"}},
					"balancers": []any{map[string]any{"tag": "elarni-failover", "selector": []string{"elarni-exact:a"}}}}})); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = StopXray() })
			timings := testFailoverTimings()
			timings.probe = 10 * time.Second
			f := detachedFailover(t, FailoverSpec{Balancer: "elarni-failover", Members: []string{"a", "b"}, Targets: []FailoverTarget{{URL: "http://192.0.2.1/"}}}, timings)
			if outcome := f.probe(context.Background(), f.members[1], ProbePriorityOutage, false); outcome != ProbeOutcomeSuccess {
				t.Fatalf("the probe came to %v", outcome)
			}
			ask := func(within time.Duration) error {
				ctx, cancel := context.WithTimeout(context.Background(), within)
				defer cancel()
				conn, err := core.Dial(session.SetForcedOutboundTagToContext(ctx, "b"), f.server, xnet.TCPDestination(xnet.ParseAddress("192.0.2.1"), 80))
				if err != nil {
					return err
				}
				defer conn.Close()
				defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
				request, _ := http.NewRequest(http.MethodGet, "http://192.0.2.1/", nil)
				if err := request.Write(conn); err != nil {
					return err
				}
				_, err = io.ReadFull(conn, make([]byte, 1))
				return err
			}
			if err := ask(10 * time.Second); err != nil {
				t.Fatal("the outbound carries nothing after the probe: ", err)
			}
			path.loseThePorts()
			lost()
			var err error
			for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
				if err = ask(2 * time.Second); err == nil {
					return
				}
			}
			t.Fatal("the outbound stays dead: ", err)
		})
	}
}

// The dial behind a dialerProxy hop goes on when its flow ends, so that the last bytes of the flow drain. That of a
// probe which was given up while the dial waited for its turn is not made: it would go out past the scheduler's limits.
func TestAChainedProbeThatIsGivenUpConnectsNowhere(t *testing.T) {
	first, site := newFailoverServer(t, "a"), newFailoverServer(t, "b")
	chained := redirectTo("b", site.address)
	chained["streamSettings"] = map[string]any{"sockopt": map[string]any{"dialerProxy": "hop"}}
	runFailoverOutbounds(t, redirectTo("a", first.address), chained, map[string]any{"tag": "hop", "protocol": "freedom"})
	timings := roundTimings()
	timings.memberKeys = map[string][]string{"a": {"a.example"}, "b": {"b.example"}}
	timings.scheduler = NewProbeScheduler(ProbeSchedulerOptions{MaxGlobalConcurrency: 8, MaxPerKeyConcurrency: 1, AllowZeroSpacing: true})
	defer timings.scheduler.Stop()
	f := detachedFailover(t, FailoverSpec{Balancer: "elarni-failover", Members: []string{"a", "b"}, Targets: []FailoverTarget{{URL: "http://probe.test/"}}}, timings)
	timings.scheduler.Run(t.Context(), ProbeRequest{Keys: []string{"other.example"}, TrackDialStart: true, BypassCoalesce: true}, func(ctx context.Context, adm ProbeAdmission) ProbeRunResult {
		if err := adm.MarkDialStart(ctx, site.address); err != nil { // the address is taken from now on
			t.Error(err)
		}
		probe, giveUp := context.WithCancel(ctx)
		outcome := make(chan ProbeOutcome, 1)
		go func() { outcome <- f.probe(probe, f.members[1], ProbePriorityOutage, false) }()
		waitCondition(t, 5*time.Second, "the probe's dial waits", func() bool { return timings.scheduler.Stats().DynamicWaiting == 1 })
		giveUp()
		if got := <-outcome; got != ProbeOutcomeCancelled {
			t.Errorf("the probe came to %v", got)
		}
		time.Sleep(300 * time.Millisecond) // a dial that went out has arrived
		return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
	})
	if n := site.accepted.Load(); n != 0 {
		t.Errorf("%d connections came from the probe that was given up", n)
	}
}
