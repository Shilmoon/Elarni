package grpc

import (
	"context"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	c "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/utils"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/grpc/encoding"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"
)

type dialer struct {
	ctx      context.Context
	settings *internet.MemoryStreamConfig

	mu      sync.Mutex
	closed  bool
	clients map[net.Destination]*client
	retired map[*client]struct{} // these close once their flows end: left at a socket path change, or a probe's
	unwatch func()
}

// client is a gRPC connection of a dialer.
type client struct {
	*grpc.ClientConn
	dialer  *dialer
	streams atomic.Int32 // flows on it
	retired atomic.Bool  // set after a socket path change: it closes once its flows end
}

// probeBound is how long a connection kept after a socket path change may take to answer.
var probeBound = 5 * time.Second

func NewDialer(ctx context.Context, streamSettings *internet.MemoryStreamConfig) (internet.Dialer, error) {
	return &dialer{
		ctx:      ctx,
		settings: streamSettings,
		clients:  make(map[net.Destination]*client),
		retired:  make(map[*client]struct{}),
	}, nil
}

// Close closes the connections of the dialer, including those with streams in use.
func (d *dialer) Close() error {
	d.mu.Lock()
	d.closed = true
	clients, retired, unwatch := d.clients, d.retired, d.unwatch
	d.clients, d.retired, d.unwatch = nil, nil, nil
	d.mu.Unlock()
	if unwatch != nil {
		unwatch()
	}

	var errs []error
	for _, conn := range clients {
		if err := conn.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	for conn := range retired {
		conn.Close() // its last flow may have closed it at the same time: no error to report
	}
	return errors.Combine(errs...)
}

func (c *client) closeAndForget() {
	c.dialer.mu.Lock()
	delete(c.dialer.retired, c)
	c.dialer.mu.Unlock()
	c.Close()
}

func (c *client) release() {
	if c.streams.Add(-1) == 0 && c.retired.Load() {
		c.closeAndForget()
	}
}

// answers reports whether the server replies to a request within bound. A client ping
// below the server's 5 min minimum would get the connection closed (too_many_pings),
// so the probe is a health check, which servers answer even when they lack it.
func (c *client) answers(bound time.Duration) bool {
	ctx, cancel := context.WithTimeout(context.Background(), bound)
	defer cancel()
	err := c.Invoke(ctx, "/grpc.health.v1.Health/Check", &encoding.Hunk{}, &encoding.Hunk{})
	return status.Code(err) != codes.DeadlineExceeded && c.GetState() == connectivity.Ready
}

// moved retires every pooled connection after the socket path changed: new flows dial on the
// new path, and an old connection closes once its flows end, or at once if it stopped answering.
func (d *dialer) moved() {
	d.mu.Lock()
	retired := make([]*client, 0, len(d.clients))
	for dest, c := range d.clients {
		delete(d.clients, dest)
		c.retired.Store(true)
		d.retired[c] = struct{}{}
		retired = append(retired, c)
	}
	d.mu.Unlock()
	for _, c := range retired {
		go func() {
			if c.streams.Load() == 0 || !c.answers(probeBound) {
				c.closeAndForget()
			}
		}()
	}
}

func (d *dialer) Dial(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	errors.LogInfo(ctx, "creating connection to ", dest)

	conn, err := d.dialgRPC(ctx, dest)
	if err != nil {
		return nil, errors.New("failed to dial gRPC").Base(err)
	}
	return stat.Connection(conn), nil
}

func (d *dialer) dialgRPC(ctx context.Context, dest net.Destination) (net.Conn, error) {
	grpcSettings := d.settings.ProtocolSettings.(*Config)

	conn, err := d.getGrpcClient(ctx, dest)
	if err != nil {
		return nil, errors.New("Cannot dial gRPC").Base(err)
	}
	release := sync.OnceFunc(conn.release)
	client := encoding.NewGRPCServiceClient(conn.ClientConn)
	if grpcSettings.MultiMode {
		errors.LogDebug(ctx, "using gRPC multi mode service name: `"+grpcSettings.getServiceName()+"` stream name: `"+grpcSettings.getTunMultiStreamName()+"`")
		grpcService, err := client.(encoding.GRPCServiceClientX).TunMultiCustomName(ctx, grpcSettings.getServiceName(), grpcSettings.getTunMultiStreamName())
		if err != nil {
			release()
			return nil, errors.New("Cannot dial gRPC").Base(err)
		}
		return encoding.NewMultiHunkConn(grpcService, release, nil), nil
	}

	errors.LogDebug(ctx, "using gRPC tun mode service name: `"+grpcSettings.getServiceName()+"` stream name: `"+grpcSettings.getTunStreamName()+"`")
	grpcService, err := client.(encoding.GRPCServiceClientX).TunCustomName(ctx, grpcSettings.getServiceName(), grpcSettings.getTunStreamName())
	if err != nil {
		release()
		return nil, errors.New("Cannot dial gRPC").Base(err)
	}

	return encoding.NewHunkConn(grpcService, release, nil), nil
}

// getGrpcClient returns the pooled connection for dest, counting the caller's flow on it.
// Scheduled probes use dedicated, unshared clients that propagate ProbeDialObserver and IsProbe
// and close immediately when the probe stream ends so probes never share or poison user pools.
func (d *dialer) getGrpcClient(ctx context.Context, dest net.Destination) (*client, error) {
	isProbe := session.IsProbe(ctx)
	dialObs := session.ProbeDialObserverFromContext(ctx)
	unshared := isProbe || dialObs != nil

	d.mu.Lock()
	defer d.mu.Unlock()

	if err := d.ctx.Err(); err != nil {
		return nil, err
	}
	if d.closed {
		return nil, errors.New("gRPC dialer closed")
	}

	tlsConfig := tls.ConfigFromStreamSettings(d.settings)
	realityConfig := reality.ConfigFromStreamSettings(d.settings)
	grpcSettings := d.settings.ProtocolSettings.(*Config)

	if !unshared {
		if client, found := d.clients[dest]; found && client.GetState() != connectivity.Shutdown {
			client.streams.Add(1)
			return client, nil
		}
		if d.unwatch == nil {
			d.unwatch = internet.WatchSocketPath(probeBound, d.moved)
		}
	}

	// Reconnects need the dial metadata, not the first stream's context.
	id := c.IDFromContext(ctx)
	chain := session.OutboundsFromContext(ctx)
	outbounds := make([]*session.Outbound, len(chain))
	for i, ob := range chain {
		snapshot := *ob
		outbounds[i] = &snapshot
	}
	var probeDialed atomic.Bool
	dialOptions := []grpc.DialOption{
		grpc.WithConnectParams(grpc.ConnectParams{
			Backoff: backoff.Config{
				BaseDelay:  500 * time.Millisecond,
				Multiplier: 1.5,
				Jitter:     0.2,
				MaxDelay:   19 * time.Second,
			},
			MinConnectTimeout: 5 * time.Second,
		}),
		grpc.WithContextDialer(func(gctx context.Context, s string) (net.Conn, error) {
			select {
			case <-gctx.Done():
				return nil, gctx.Err()
			default:
			}
			if unshared && !probeDialed.CompareAndSwap(false, true) {
				return nil, errors.New("probe gRPC dial single attempt exhausted")
			}

			rawHost, rawPort, err := net.SplitHostPort(s)
			if err != nil {
				return nil, err
			}
			if len(rawPort) == 0 {
				rawPort = "443"
			}
			port, err := net.PortFromString(rawPort)
			if err != nil {
				return nil, err
			}
			address := net.ParseAddress(rawHost)

			gctx = c.ContextWithID(gctx, id)
			gctx = session.ContextWithOutbounds(gctx, outbounds)
			// dialerProxy and domain lookups need this core's DNS and outbounds, not the
			// process-wide ones that the last started core installed.
			gctx = internet.ContextWithSystemDialerFeatures(gctx, internet.SystemDialerFeatures(d.ctx))
			if isProbe {
				gctx = session.ContextWithProbe(gctx)
			}
			if dialObs != nil {
				gctx = session.ContextWithProbeDialObserver(gctx, dialObs)
			}

			c, err := d.settings.FinalMask.DialTCP(gctx, net.TCPDestination(address, port))
			if err == nil {
				if tlsConfig != nil {
					config := tlsConfig.GetTLSConfig(tls.WithDestination(dest))
					if fingerprint := tls.GetFingerprint(tlsConfig.Fingerprint); fingerprint != nil {
						// Elarni: gRPC gives a dial up to 23 s after repeated failures, more than the other transports.
						handshakeCtx, cancel := context.WithTimeout(gctx, tls.HandshakeTimeout)
						defer cancel()
						conn := tls.UClient(c, config, fingerprint).(*tls.UConn)
						if err := conn.HandshakeContext(handshakeCtx); err != nil {
							c.Close()
							return nil, err
						}
						return conn, nil
					}
					return tls.Client(c, config), nil
				}
				if realityConfig != nil {
					return reality.UClient(c, realityConfig, gctx, dest)
				}
			}
			return c, err
		}),
	}

	dialOptions = append(dialOptions, grpc.WithTransportCredentials(insecure.NewCredentials()))

	authority := ""
	if grpcSettings.Authority != "" {
		authority = grpcSettings.Authority
	} else if tlsConfig != nil && tlsConfig.ServerName != "" {
		authority = tlsConfig.ServerName
	} else if realityConfig == nil && dest.Address.Family().IsDomain() {
		authority = dest.Address.Domain()
	}
	dialOptions = append(dialOptions, grpc.WithAuthority(authority))

	if grpcSettings.IdleTimeout > 0 || grpcSettings.HealthCheckTimeout > 0 || grpcSettings.PermitWithoutStream {
		dialOptions = append(dialOptions, grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time:                time.Second * time.Duration(grpcSettings.IdleTimeout),
			Timeout:             time.Second * time.Duration(grpcSettings.HealthCheckTimeout),
			PermitWithoutStream: grpcSettings.PermitWithoutStream,
		}))
	}

	if grpcSettings.InitialWindowsSize > 0 {
		dialOptions = append(dialOptions, grpc.WithInitialWindowSize(grpcSettings.InitialWindowsSize))
	}

	var grpcDestHost string
	if dest.Address.Family().IsDomain() {
		grpcDestHost = dest.Address.Domain()
	} else {
		grpcDestHost = dest.Address.IP().String()
	}

	conn, err := grpc.NewClient(
		"passthrough:///"+net.JoinHostPort(grpcDestHost, dest.Port.String()),
		dialOptions...,
	)
	if err != nil {
		return nil, err
	}
	userAgent := grpcSettings.UserAgent
	// It's NOT recommended to set the UA of gRPC connections to that of real browsers, as they are fundamentally incapable of initiating real gRPC connections.
	switch userAgent {
	case "chrome", "":
		userAgent = utils.ChromeUA
	case "firefox":
		userAgent = utils.FirefoxUA
	case "edge":
		userAgent = utils.MSEdgeUA
	case "golang":
		userAgent = ""
	}
	setUserAgent(conn, userAgent)
	conn.Connect()
	c := &client{ClientConn: conn, dialer: d}
	c.streams.Add(1)
	if unshared {
		c.retired.Store(true)
		d.retired[c] = struct{}{}
		return c, nil
	}
	d.clients[dest] = c
	return c, nil
}

// setUserAgent overrides the user-agent on a ClientConn to remove the
// "grpc-go/version" suffix that grpc.WithUserAgent unconditionally appends.
func setUserAgent(conn *grpc.ClientConn, ua string) {
	if f := reflect.ValueOf(conn).Elem().FieldByName("dopts").FieldByName("copts").FieldByName("UserAgent"); f.IsValid() {
		*(*string)(f.Addr().UnsafePointer()) = ua
	}
}
