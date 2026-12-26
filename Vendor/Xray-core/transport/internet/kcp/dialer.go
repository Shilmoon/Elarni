package kcp

import (
	"context"
	"io"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/dice"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

var globalConv = uint32(dice.RollUint16())

func fetchInput(input io.Reader, reader PacketReader, conn *Connection) {
	cache := make(chan *buf.Buffer, 1024)
	go func() {
		for {
			payload := buf.New()
			if _, err := payload.ReadFrom(input); err != nil {
				payload.Release()
				close(cache)
				return
			}
			select {
			case cache <- payload:
			default:
				payload.Release()
			}
		}
	}()

	for payload := range cache {
		segments := reader.Read(payload.Bytes())
		payload.Release()
		if len(segments) > 0 {
			conn.Input(segments)
		}
	}
}

// NewDialer returns the mKCP dialer of an outbound.
func NewDialer(_ context.Context, streamSettings *internet.MemoryStreamConfig) (internet.Dialer, error) {
	return &dialer{settings: streamSettings, overDNS: make(map[*Connection]struct{})}, nil
}

// dialer keeps the XDNS connections of its outbound until they terminate, to orphan them when it closes (Elarni).
type dialer struct {
	settings *internet.MemoryStreamConfig

	mu      sync.Mutex
	closed  bool
	overDNS map[*Connection]struct{}
}

// Dial dials a new KCP connections to the specific destination.
func (d *dialer) Dial(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	streamSettings := d.settings
	dest.Network = net.Network_UDP
	// Elarni: the server of an XDNS stream is logical, a name only its resolvers carry questions to
	overDNS := internet.LogicalDestination(streamSettings.FinalMask.UDPMasks())
	if !overDNS {
		errors.LogInfo(ctx, "dialing mKCP to ", dest)
	}

	conn, err := streamSettings.FinalMask.DialUDP(ctx, dest)
	if err != nil {
		return nil, errors.New("failed to dial to dest: ", err).Base(err)
	}

	kcpSettings := streamSettings.ProtocolSettings.(*Config)
	mtu, err := kcpSettings.dialMTU(conn)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	reader := &KCPPacketReader{}

	conv := uint16(atomic.AddUint32(&globalConv, 1))
	session := newConnection(ConnMetadata{
		LocalAddr:    conn.LocalAddr(),
		RemoteAddr:   conn.RemoteAddr(),
		Conversation: conv,
	}, conn, conn, kcpSettings, mtu)
	if overDNS {
		d.keep(session)
	}

	go fetchInput(conn, reader, session)

	var iConn stat.Connection = session

	if config := tls.ConfigFromStreamSettings(streamSettings); config != nil {
		iConn = tls.Client(iConn, config.GetTLSConfig(tls.WithDestination(dest)))
	}

	return iConn, nil
}

// keep notes an XDNS connection until it terminates. One whose dial ends after the dialer closed is orphaned
// at once (Elarni).
func (d *dialer) keep(conn *Connection) {
	d.mu.Lock()
	closed := d.closed
	if !closed {
		d.overDNS[conn] = struct{}{}
		conn.dialer.Store(d)
	}
	d.mu.Unlock()
	if closed {
		conn.orphan()
	}
}

func (d *dialer) forget(conn *Connection) {
	d.mu.Lock()
	delete(d.overDNS, conn)
	d.mu.Unlock()
}

// Close lets the XDNS connections of the closed outbound end as soon as they are closed (Elarni). The closing
// exchange with the server goes on for up to 23 s when the resolvers are silent, and its questions count
// against the limits of the process: the server chosen next had none left to ask.
func (d *dialer) Close() error {
	d.mu.Lock()
	d.closed = true
	orphans := d.overDNS
	d.overDNS = nil
	d.mu.Unlock()
	for conn := range orphans {
		conn.orphan()
	}
	return nil
}
