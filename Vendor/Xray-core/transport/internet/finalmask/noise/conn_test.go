package noise

import "testing"

func TestNoiseConnBuildPacketGuardsNegativeAndOversizedLengths(t *testing.T) {
	c := &noiseConn{}

	// Negative / inverted RandMin/RandMax should never panic.
	if pkt := c.buildPacket(&Item{RandMin: -10, RandMax: -1}); pkt != nil {
		t.Fatalf("expected nil for negative RandMax, got %d bytes", len(pkt))
	}
	if pkt := c.buildPacket(&Item{RandMin: 20, RandMax: 10}); len(pkt) != 10 {
		t.Fatalf("expected clamped length 10, got %d", len(pkt))
	}
	if pkt := c.buildPacket(&Item{RandMin: 1, RandMax: 1 << 30}); len(pkt) == 0 || len(pkt) > 65536 {
		t.Fatalf("expected clamped positive packet <= 65536, got %d", len(pkt))
	}

	// Segment with negative or inverted bounds should not panic.
	for _, seg := range []*Segment{
		{Kind: Segment_RANDOM, MinSize: -5, MaxSize: -1},
		{Kind: Segment_RANDOM_ASCII, MinSize: 10, MaxSize: 5},
		{Kind: Segment_RANDOM_DIGIT, MinSize: 0, MaxSize: 0},
	} {
		if out := c.buildSegment(seg); len(out) != 0 {
			t.Fatalf("expected empty segment for %+v, got %d bytes", seg, len(out))
		}
	}
}
