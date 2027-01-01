package geodata

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"runtime"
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

// serveNetworks serves a geoip.dat with one list for each of sizes, L0, L1 and so on, of /24 networks that lie step addresses
// apart, and calls opened each time the file is opened.
func serveNetworks(t *testing.T, step uint32, opened func(), sizes ...int) []*GeoIPRule {
	var file GeoIPList
	var rules []*GeoIPRule
	next := uint32(0)
	for i, size := range sizes {
		list := &GeoIP{Code: fmt.Sprintf("L%d", i)}
		for range size {
			list.Cidr = append(list.Cidr, &CIDR{Ip: binary.BigEndian.AppendUint32(nil, next), Prefix: 24})
			next += step
		}
		file.Entry = append(file.Entry, list)
		rules = append(rules, &GeoIPRule{File: "geoip.dat", Code: list.Code})
	}
	served, err := proto.Marshal(&file)
	if err != nil {
		t.Fatal(err)
	}
	previous := filesystem.NewAssetReader
	filesystem.NewAssetReader = func(string) (io.ReadCloser, error) {
		opened()
		return filesystem.MemoryAsset{Reader: bytes.NewReader(served)}, nil
	}
	t.Cleanup(func() { filesystem.NewAssetReader = previous })
	return rules
}

// A list from a geofile leaves megabytes behind, which iOS counts against its 50 MB: they still go before the next one is read.
func TestALargeListIsCollected(t *testing.T) {
	const networks = 40_000
	rules := serveNetworks(t, 1<<13, func() {}, networks)
	before := forcedCollections()
	set, err := newIPSetFactory().GetOrCreateFromGeoIPRules(rules)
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

// The networks of a list are alive when it has been decoded and are dropped once the builder has them. The builder may have
// room for them, so that nothing is allocated meanwhile: they must go before the next file is read all the same.
func TestTheNetworksOfAListAreCollectedBeforeTheNextOneIsRead(t *testing.T) {
	var at []uint64
	rules := serveNetworks(t, 1<<13, func() { at = append(at, forcedCollections()) }, 80_000, 15_000, 10)
	if _, err := newIPSetFactory().GetOrCreateFromGeoIPRules(rules); err != nil {
		t.Fatal(err)
	}
	if len(at) != 3 {
		t.Fatalf("the file was opened %d times, want 3", len(at))
	}
	// One after the second list was decoded, with its networks alive, and one after they were dropped.
	if got := at[2] - at[1]; got < 2 {
		t.Fatalf("%d collections between the second file and the third, want 2", got)
	}
}

// Neighbouring networks merge into a set of one range. The builder, which held them all, was alive at the last collection too
// and must not stay behind.
func TestTheBuilderOfAMergedListIsCollected(t *testing.T) {
	rules := serveNetworks(t, 1<<8, func() {}, 20_000)
	set, err := newIPSetFactory().GetOrCreateFromGeoIPRules(rules)
	if err != nil {
		t.Fatal(err)
	}
	sample := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
	metrics.Read(sample)
	left := sample[0].Value.Uint64()
	runtime.GC()
	metrics.Read(sample)
	if left -= min(left, sample[0].Value.Uint64()); left > 1<<20 {
		t.Fatalf("%d KiB of garbage are left behind", left>>10)
	}
	if ranges := len(set.ipv4.Ranges()); ranges != 1 {
		t.Fatalf("%d ranges, want 1", ranges)
	}
}
