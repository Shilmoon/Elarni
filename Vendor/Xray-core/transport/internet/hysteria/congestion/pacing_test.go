package congestion

import (
	"testing"
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion/bbr"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion/brutal"
)

type fixedRTT struct{}

func (fixedRTT) MinRTT() time.Duration        { return 100 * time.Millisecond }
func (fixedRTT) LatestRTT() time.Duration     { return 100 * time.Millisecond }
func (fixedRTT) SmoothedRTT() time.Duration   { return 100 * time.Millisecond }
func (fixedRTT) MeanDeviation() time.Duration { return 0 }
func (fixedRTT) MaxAckDelay() time.Duration   { return 0 }
func (fixedRTT) PTO(bool) time.Duration       { return 300 * time.Millisecond }
func (fixedRTT) UpdateRTT(_, _ time.Duration) {}
func (fixedRTT) SetMaxAckDelay(time.Duration) {}
func (fixedRTT) SetInitialRTT(time.Duration)  {}

// A client that only downloads sends thousands of acknowledgements a second. Charged to the pacer, they left no
// budget for its flow control updates, and a masked Hysteria2 download stood still for a round trip at a time.
func TestAcknowledgementsLeaveThePacerItsBudget(t *testing.T) {
	const packetSize = 1200
	for name, sender := range map[string]congestion.CongestionControl{
		"bbr":    bbr.NewBbrSender(bbr.DefaultClock{}, packetSize, bbr.ProfileStandard),
		"brutal": brutal.NewBrutalSender(65536, true),
	} {
		sender.SetRTTStatsProvider(fixedRTT{})
		now, number := monotime.Now(), congestion.PacketNumber(0)
		send := func(bytes congestion.ByteCount, retransmittable bool) {
			number++
			sender.OnPacketSent(now, 0, number, bytes, retransmittable)
		}
		for range 10000 {
			send(40, false)
		}
		if !sender.HasPacingBudget(now) {
			t.Errorf("%s: acknowledgements used up the pacing budget", name)
		}
		for range 1000 {
			send(packetSize, true)
		}
		if sender.HasPacingBudget(now) {
			t.Errorf("%s: data is not paced", name)
		}
	}
}
