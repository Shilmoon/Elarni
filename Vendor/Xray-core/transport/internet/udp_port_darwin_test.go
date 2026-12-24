package internet

import (
	"context"
	stdnet "net"
	"syscall"
	"testing"

	"github.com/xtls/xray-core/common/net"
)

// The attempt with a picked port gives that port back before the system chooses one: it can be the last free one.
func TestUDPPortIsGivenBackBeforeTheSystemChooses(t *testing.T) {
	var picked string
	lc := net.ListenConfig{Control: func(_, address string, _ syscall.RawConn) error {
		if picked == "" {
			_, picked, _ = stdnet.SplitHostPort(address)
			return syscall.EADDRINUSE
		}
		holder, err := stdnet.ListenPacket("udp4", "0.0.0.0:"+picked)
		if err != nil {
			return err
		}
		return holder.Close()
	}}
	conn, err := listenAnyUDPPort(context.Background(), &lc, &net.UDPAddr{IP: stdnet.IPv4zero})
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if picked == "" || picked == "0" {
		t.Fatalf("no port was picked first: %q", picked)
	}
}
