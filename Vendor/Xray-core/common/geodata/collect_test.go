package geodata

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"runtime/metrics"
	"testing"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/geodata/strmatcher"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/platform/filesystem"
	"github.com/xtls/xray-core/common/utils"
	"google.golang.org/protobuf/proto"
)

func forcedCollections() uint64 {
	sample := []metrics.Sample{{Name: "/gc/cycles/forced:gc-cycles"}}
	metrics.Read(sample)
	return sample[0].Value.Uint64()
}

// Every matcher forced two or three collections of the whole heap, however small it was: a live reload with 2,000
// rules of one address each took 10 to 40 s, most of it collections.
func TestSmallMatchersShareACollection(t *testing.T) {
	const rules = 300
	mph := &MphDomainMatcherFactory{shared: utils.NewWeakCacheMap[string, strmatcher.MphValueMatcher]()}
	for name, build := range map[string]func(i int) error{
		"addresses": func(i int) error {
			_, err := buildOptimizedIPMatcher(newIPSetFactory(), common.Must2(ParseIPRules([]string{fmt.Sprintf("10.0.%d.%d", i/256, i%256)})))
			return err
		},
		"names": func(i int) error {
			_, err := mph.BuildMatcher(common.Must2(ParseDomainRules([]string{fmt.Sprintf("domain:site%d.example", i)}, Domain_Substr)))
			return err
		},
		"names with keywords": func(i int) error {
			_, err := mph.BuildMatcher(common.Must2(ParseDomainRules([]string{fmt.Sprintf("domain:site%d.example", i), "keyword:ads"}, Domain_Substr)))
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			before := forcedCollections()
			for i := range rules {
				if err := build(i); err != nil {
					t.Fatal(err)
				}
			}
			if got := forcedCollections() - before; got > rules/10 {
				t.Fatalf("%d matchers forced %d collections", rules, got)
			}
		})
	}
}

// A list from a geofile leaves megabytes behind, which iOS counts against its 50 MB: they still go before the next one is read.
func TestALargeListIsCollected(t *testing.T) {
	const networks = 40_000
	list := &GeoIP{Code: "LARGE"}
	for i := range networks {
		list.Cidr = append(list.Cidr, &CIDR{Ip: binary.BigEndian.AppendUint32(nil, uint32(i)<<13), Prefix: 24})
	}
	served, err := proto.Marshal(&GeoIPList{Entry: []*GeoIP{list}})
	if err != nil {
		t.Fatal(err)
	}
	previous := filesystem.NewAssetReader
	filesystem.NewAssetReader = func(string) (io.ReadCloser, error) {
		return filesystem.MemoryAsset{Reader: bytes.NewReader(served)}, nil
	}
	t.Cleanup(func() { filesystem.NewAssetReader = previous })
	before := forcedCollections()
	set, err := newIPSetFactory().GetOrCreateFromGeoIPRules([]*GeoIPRule{{File: "geoip.dat", Code: "LARGE"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := forcedCollections() - before; got < 2 {
		t.Fatalf("reading %d networks forced %d collections", networks, got)
	}
	matcher := &HeuristicIPMatcher{ipset: set}
	for i := range networks {
		in := netip.AddrFrom4([4]byte(binary.BigEndian.AppendUint32(nil, uint32(i)<<13|7)))
		out := netip.AddrFrom4([4]byte(binary.BigEndian.AppendUint32(nil, uint32(i)<<13|0x1000)))
		if !matcher.Match(net.IP(in.AsSlice())) || matcher.Match(net.IP(out.AsSlice())) {
			t.Fatalf("wrong answer for %v or %v", in, out)
		}
	}
}
