package kcp

import (
	"context"
	"io"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/dice"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

var globalConv = uint32(dice.RollUint16())

func fetchInput(_ context.Context, input io.Reader, reader PacketReader, conn *Connection) {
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

// DialKCP dials a new KCP connections to the specific destination.
func DialKCP(ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig) (stat.Connection, error) {
	dest.Network = net.Network_UDP
	// Elarni: the server of an XDNS stream is logical, a name only its resolvers carry questions to
	overDNS := streamSettings.FinalMask != nil && finalmask.LogicalDestination(streamSettings.FinalMask.UDPMasks())
	if !overDNS {
		errors.LogInfo(ctx, "dialing mKCP to ", dest)
	}

	var conn net.Conn
	var err error
	if streamSettings.FinalMask != nil {
		conn, err = streamSettings.FinalMask.DialUDP(ctx, dest)
	} else {
		conn, err = internet.DialSystem(ctx, dest, streamSettings.SocketSettings)
	}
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
		dialedOverDNS.Lock()
		dialedOverDNS.of[session] = streamSettings
		released := streamSettings.Released
		dialedOverDNS.Unlock()
		if released { // while this dialed
			session.orphan()
		}
	}

	go fetchInput(ctx, conn, reader, session)

	var iConn stat.Connection = session

	if config := tls.ConfigFromStreamSettings(streamSettings); config != nil {
		iConn = tls.Client(iConn, config.GetTLSConfig(tls.WithDestination(dest)))
	}

	return iConn, nil
}

// dialedOverDNS has the stream config of each XDNS connection until it terminates, and guards the Released of
// those configs (Elarni).
var dialedOverDNS = struct {
	sync.Mutex
	of map[*Connection]*internet.MemoryStreamConfig
}{of: make(map[*Connection]*internet.MemoryStreamConfig)}

// orphanOverDNS lets the XDNS connections of a closed outbound end as soon as they are closed (Elarni). The
// closing exchange with the server goes on for up to 23 s when the resolvers are silent, and its questions
// count against the limits of the process: the server chosen next had none left to ask.
func orphanOverDNS(streamSettings *internet.MemoryStreamConfig) {
	var orphans []*Connection
	dialedOverDNS.Lock()
	streamSettings.Released = true
	for conn, of := range dialedOverDNS.of {
		if of == streamSettings {
			orphans = append(orphans, conn)
		}
	}
	dialedOverDNS.Unlock()
	for _, conn := range orphans {
		conn.orphan()
	}
}

func init() {
	common.Must(internet.RegisterTransportDialer(ProtocolName, DialKCP))
	common.Must(internet.RegisterTransportReleaser(ProtocolName, orphanOverDNS))
}
