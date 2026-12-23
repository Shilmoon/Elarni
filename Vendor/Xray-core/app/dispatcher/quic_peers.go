package dispatcher

import (
	"context"
	"slices"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/protocol/quic"
	"github.com/xtls/xray-core/common/session"
)

// NoteQUICPeer reads the QUIC connection that an app's socket begins with a new peer, for SharesOutbound to
// compare the peer by its name and not by its address alone (Elarni). The socket and what it wants sniffed are
// those of ctx's inbound, and packets are the datagrams it has sent to destination so far. It is true when they
// begin a ClientHello whose rest has not come, or are 0-RTT data without one: nothing tells yet where the rules
// send them, not even the name of an earlier connection between the two, which may be another. An inbound that
// sniffs for more than routing sends a connection to its name, which no flow to an address can do: not read here.
func (d *DefaultDispatcher) NoteQUICPeer(ctx context.Context, destination net.Destination, packets buf.MultiBuffer) bool {
	content := session.ContentFromContext(ctx)
	if content == nil {
		return false
	}
	request := content.SniffingRequest
	if !request.Enabled || !request.RouteOnly || request.MetadataOnly || !slices.Contains(request.OverrideDestinationForProtocol, "quic") {
		return false
	}
	payload := buf.NewWithSize(32767) // the sniffer decrypts in place
	defer payload.Release()
	packets.Copy(payload.Extend(min(packets.Len(), payload.Cap())))
	result, err := quic.SniffQUIC(payload.Bytes())
	switch {
	case err == nil:
		// What followQUIC remembers of a flow's first datagrams: a FakeDNS address and a SOCKS domain have a
		// name, and a ClientHello may have none, but a rule may ask for the protocol.
		name := destination.Address.String()
		if d.shouldOverride(ctx, result, request, destination) {
			name = result.Domain()
		}
		d.quic.remember(sourceOf(ctx), destination, name)
		return false
	case err == protocol.ErrProtoNeedMoreData:
		return true
	case len(packets) == 1:
		return false
	}
	// A later datagram that cannot be read does not complete the ClientHello that the first one begins.
	return d.NoteQUICPeer(ctx, destination, packets[:1])
}
