package outbound

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"hash/crc64"
	"io"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/app/policy"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/retry"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/xudp"
	"github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/vless/multiplex"
	"github.com/xtls/xray-core/proxy/vmess"
	"github.com/xtls/xray-core/proxy/vmess/encoding"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// Handler is an outbound connection handler for VMess protocol.
type Handler struct {
	parent        *proxyman.Handler
	server        *protocol.ServerSpec
	policyManager *policy.Instance
	multiplex     *multiplex.Client
	stopMultiplex context.CancelFunc
}

// New creates a new VMess outbound handler.
func New(ctx context.Context, config *Config) (*Handler, error) {
	parent := proxyman.FromContext(ctx)
	instance := runtime.MustFromContext(ctx)
	if config.Receiver == nil {
		return nil, errors.New(`no vnext found`)
	}
	server, err := protocol.NewServerSpecFromPB(config.Receiver)
	if err != nil {
		return nil, errors.New("failed to get server spec").Base(err)
	}

	handler := &Handler{
		parent:        parent,
		server:        server,
		policyManager: instance.Policy,
	}
	if config.Multiplex != nil {
		poolCtx, stop := context.WithCancel(ctx)
		handler.stopMultiplex = stop
		handler.multiplex = multiplex.NewClient(poolCtx, config.Multiplex, func(ctx context.Context) (context.Context, *buf.Link, error) {
			return handler.process(ctx, nil, protocol.RequestCommandMux, false)
		})
	}

	return handler, nil
}

func (h *Handler) Close() error {
	if h.stopMultiplex != nil {
		h.stopMultiplex()
	}
	return nil
}

// Process implements proxy.Outbound.Process().
func (h *Handler) Process(ctx context.Context, link *buf.Link) error {
	if handled, err := h.multiplex.Dispatch(ctx, link); handled {
		return err
	}
	outbounds := session.OutboundsFromContext(ctx)
	if !proxy.OnePeerRequest(outbounds[len(outbounds)-1].Target) {
		_, _, err := h.process(ctx, link, 0, true)
		return err
	}
	return proxy.CarryPeers(ctx, link, func(ctx context.Context, link *buf.Link, everyPeer bool) error {
		_, _, err := h.process(ctx, link, 0, everyPeer)
		return err
	})
}

// process runs one connection, or with a command returns the link of a carrier. The packets of a UDP one carry their
// addresses with everyPeer (proxy/one_peer.go).
func (h *Handler) process(ctx context.Context, link *buf.Link, command protocol.RequestCommand, everyPeer bool) (_ context.Context, _ *buf.Link, err error) {
	native := command == protocol.RequestCommandMux
	if native {
		ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: h.server.Destination}})
	}
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return nil, nil, errors.New("target not specified")
	}
	ob.Name = "vmess"
	ob.CanSpliceCopy = 3

	rec := h.server
	account := rec.User.Account.(*vmess.MemoryAccount)
	if account.AuthenticatedLengthExperiment {
		return nil, nil, errors.New("VMess AuthenticatedLength option is disabled due to AEAD nonce reuse")
	}
	var conn stat.Connection

	err = retry.ExponentialBackoff(5, 200).OnContext(ctx, func() error {
		var err error
		conn, err = h.parent.Dial(ctx, rec.Destination)
		return err
	})
	if err != nil {
		return nil, nil, errors.New("failed to find an available destination").Base(err)
	}
	if !native {
		defer conn.Close()
	}

	target := ob.Target
	errors.LogInfo(ctx, "tunneling request to ", target, " via ", rec.Destination.NetAddr())

	singleXUDP := target.Network == net.Network_UDP && everyPeer
	request := &protocol.RequestHeader{
		Version: encoding.Version,
		User:    rec.User,
		Command: protocol.RequestCommandTCP,
		Address: target.Address,
		Port:    target.Port,
		Option:  protocol.RequestOptionChunkStream,
	}
	switch {
	case native || singleXUDP:
		request.Command = protocol.RequestCommandMux
	case target.Network == net.Network_UDP:
		request.Command = protocol.RequestCommandUDP
	}

	request.Security = account.Security

	if request.Security == protocol.SecurityType_AES128_GCM || request.Security == protocol.SecurityType_CHACHA20_POLY1305 {
		request.Option.Set(protocol.RequestOptionChunkMasking)
	}
	if shouldEnablePadding(request.Security) && request.Option.Has(protocol.RequestOptionChunkMasking) {
		request.Option.Set(protocol.RequestOptionGlobalPadding)
	}

	hashkdf := hmac.New(sha256.New, []byte("VMessBF"))
	hashkdf.Write(account.ID.Bytes())

	behaviorSeed := crc64.Checksum(hashkdf.Sum(nil), crc64.MakeTable(crc64.ISO))

	clientSession := encoding.NewClientSession(ctx, int64(behaviorSeed))
	sessionPolicy := h.policyManager.ForLevel(request.User.Level)
	ctx, cancel := context.WithCancel(ctx)
	timer := signal.CancelAfterInactivity(ctx, cancel, sessionPolicy.Timeouts.ConnectionIdle)
	if native { // Elarni: any other connection ends with ctx through the exchange. One closed under it would pass for a server that refused the upload
		context.AfterFunc(ctx, func() { conn.Close() }) // with its wrapper, for the account of the server (health.go)
	}
	exchange := proxy.NewExchange(ctx, timer, sessionPolicy.Timeouts, target)
	defer func() {
		if err != nil {
			timer.SetTimeout(0)
		}
	}()

	writer := buf.NewBufferedWriter(buf.NewWriter(conn))
	if err := clientSession.EncodeRequestHeader(request, writer); err != nil {
		return nil, nil, errors.New("failed to encode request").Base(err)
	}

	bodyWriter, err := clientSession.EncodeRequestBody(request, writer)
	if err != nil {
		return nil, nil, errors.New("failed to start encoding").Base(err)
	}
	openResponse := func() (buf.Reader, error) {
		reader := &buf.BufferedReader{Reader: buf.NewReader(conn)}
		if _, err := clientSession.DecodeResponseHeader(reader); err != nil {
			return nil, errors.New("failed to read header").Base(err)
		}
		return clientSession.DecodeResponseBody(request, reader)
	}

	if native {
		if err := writer.SetBuffered(false); err != nil {
			return nil, nil, err
		}
		physical, err := multiplex.OpenLink(ctx, cancel, bodyWriter, timer, openResponse)
		return ctx, physical, err
	}

	requestDone := func() error {
		stream := bodyWriter
		if singleXUDP {
			stream = xudp.NewPacketWriter(bodyWriter, target, xudp.GetGlobalID(ctx))
		}
		// Elarni: no wait where the client waits for the server's greeting. One that half-closed without data still
		// waits for the server to speak.
		if !session.SkipFirstPayloadWait(ctx, target) {
			if err := buf.CopyOnceTimeout(link.Reader, stream, time.Millisecond*100); err != nil && err != io.EOF && err != buf.ErrNotTimeoutReader && err != buf.ErrReadTimeout {
				return errors.New("failed to write first payload").Base(err)
			}
		}

		if err := writer.SetBuffered(false); err != nil {
			return err
		}

		err := buf.Copy(link.Reader, stream, buf.UpdateActivity(timer))
		if err != nil || account.NoTerminationSignal {
			return err
		}
		return buf.WriteError(bodyWriter.WriteMultiBuffer(buf.MultiBuffer{})) // Elarni: a server may refuse this, too, and still reply
	}

	responseDone := func() error {
		bodyReader, err := openResponse()
		if err != nil {
			return err
		}
		if singleXUDP {
			bodyReader = xudp.NewPacketReader(&buf.BufferedReader{Reader: bodyReader})
		}

		return buf.Copy(bodyReader, link.Writer, buf.UpdateActivity(timer))
	}

	if err := exchange.Run(ctx, link.Writer, requestDone, responseDone); err != nil {
		return nil, nil, errors.New("connection ends").Base(err)
	}

	return nil, nil, nil
}

var enablePadding atomic.Bool

func shouldEnablePadding(s protocol.SecurityType) bool {
	return enablePadding.Load() || s == protocol.SecurityType_AES128_GCM || s == protocol.SecurityType_CHACHA20_POLY1305 || s == protocol.SecurityType_AUTO
}

func reloadEnvSettings() error {
	const defaultFlagValue = "NOT_DEFINED_AT_ALL"
	paddingValue := platform.NewEnvFlag(platform.UseVmessPadding).GetValue(func() string { return defaultFlagValue })
	enablePadding.Store(paddingValue != defaultFlagValue)
	return nil
}

func init() {
	platform.RegisterEnvReload(reloadEnvSettings)
}
