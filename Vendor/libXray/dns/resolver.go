package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

const resolverTimeout = 16 * time.Second

var errProtectDNSConnection = errors.New("protect DNS connection failed")

type protectSocket func(fd uintptr) bool

func newResolver(server string, protect protectSocket) (*net.Resolver, error) {
	resolver, _, err := newConfigurableResolver(server, protect, 1500*time.Millisecond)
	return resolver, err
}

type resolverConfig struct {
	current atomic.Pointer[resolverUpstreams]
}

type resolverUpstreams struct {
	servers   []string
	cache     *answerCache
	preferred atomic.Int32
}

func (c *resolverConfig) update(addresses string) error {
	servers := strings.Split(addresses, ",")
	for _, server := range servers {
		if err := validateServer(server); err != nil {
			return err
		}
	}
	c.current.Store(&resolverUpstreams{servers: servers, cache: newAnswerCache()})
	return nil
}

func newConfigurableResolver(addresses string, protect protectSocket, stagger time.Duration) (*net.Resolver, *resolverConfig, error) {
	config := &resolverConfig{}
	if err := config.update(addresses); err != nil {
		return nil, nil, err
	}
	dialer := &net.Dialer{Timeout: resolverTimeout}
	if protect != nil {
		dialer.Control = func(_, _ string, connection syscall.RawConn) error {
			var protectErr error
			if err := connection.Control(func(fd uintptr) {
				if !protect(fd) {
					protectErr = errProtectDNSConnection
				}
			}); err != nil {
				return err
			}
			return protectErr
		}
	}

	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			// Android may report a loopback resolver to Go. Always use the DNS
			// endpoints selected by the VPN configuration instead.
			upstreams := config.current.Load()
			dial := func(ctx context.Context) (net.Conn, error) {
				return dialer.DialContext(ctx, network, upstreams.servers[0])
			}
			if network == "udp" {
				conn := &cachedConn{cache: upstreams.cache, ctx: ctx, address: address, dial: dial}
				if len(upstreams.servers) > 1 {
					conn.exchange = func(ctx context.Context, query []byte, key question, id uint16) ([]byte, error) {
						return upstreams.exchangeUDP(ctx, dialer, stagger, query, key, id)
					}
				}
				return conn, nil
			}
			if len(upstreams.servers) == 1 {
				return dial(ctx)
			}
			return upstreams.dialTCP(ctx, dialer, network, stagger)
		},
	}, config, nil
}

func (u *resolverUpstreams) dialTCP(ctx context.Context, dialer *net.Dialer, network string, timeout time.Duration) (net.Conn, error) {
	first := int(u.preferred.Load())
	var lastErr error
	for offset := range u.servers {
		index := (first + offset) % len(u.servers)
		attempt, cancel := context.WithTimeout(ctx, timeout)
		conn, err := dialer.DialContext(attempt, network, u.servers[index])
		cancel()
		if err == nil {
			// Like a UDP answer, a server that took the connection is asked first next time.
			u.preferred.Store(int32(index))
			return conn, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

func (u *resolverUpstreams) exchangeUDP(ctx context.Context, dialer *net.Dialer, stagger time.Duration, query []byte, key question, id uint16) ([]byte, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		index int
		reply []byte
		err   error
	}
	results := make(chan result, len(u.servers))
	first := int(u.preferred.Load())
	launch := func(offset int) {
		index := (first + offset) % len(u.servers)
		go func() {
			reply, err := queryUDP(ctx, dialer, u.servers[index], query, key, id)
			results <- result{index, reply, err}
		}()
	}
	launch(0)
	started, pending := 1, 1
	timer := time.NewTimer(stagger)
	defer timer.Stop()
	var lastErr error
	for pending > 0 || started < len(u.servers) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case result := <-results:
			if result.err == nil {
				u.preferred.Store(int32(result.index))
				return result.reply, nil
			}
			lastErr = result.err
			pending--
			if pending > 0 || started == len(u.servers) {
				continue
			}
		case <-timer.C:
			if started == len(u.servers) {
				continue
			}
		}
		launch(started)
		started++
		pending++
		if started < len(u.servers) {
			timer.Reset(stagger)
		}
	}
	return nil, lastErr
}

func queryUDP(ctx context.Context, dialer *net.Dialer, address string, query []byte, key question, id uint16) ([]byte, error) {
	conn, err := dialer.DialContext(ctx, "udp", address)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	// Go's resolver accepts UDP DNS replies up to 1232 bytes.
	reply := make([]byte, 1232)
	for {
		n, err := conn.Read(reply)
		if err != nil {
			return nil, err
		}
		if _, matched := replyTTL(key, id, reply[:n]); matched {
			return reply[:n], nil
		}
	}
}

func validateServer(server string) error {
	host, portText, err := net.SplitHostPort(server)
	if err != nil {
		return fmt.Errorf("invalid DNS server %q: %w", server, err)
	}
	if zoneIndex := strings.LastIndexByte(host, '%'); zoneIndex >= 0 {
		host = host[:zoneIndex]
	}
	if net.ParseIP(host) == nil {
		return fmt.Errorf("invalid DNS server IP %q", host)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid DNS server port %q", portText)
	}
	return nil
}
