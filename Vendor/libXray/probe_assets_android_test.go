//go:build android

package libXray

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/platform/filesystem"
	"google.golang.org/protobuf/proto"
)

func androidRevision(t *testing.T, prefix byte) string {
	t.Helper()
	directory := t.TempDir()
	data, err := proto.Marshal(&geodata.GeoIPList{Entry: []*geodata.GeoIP{{Code: "TEST", Cidr: []*geodata.CIDR{{Ip: []byte{prefix, 0, 2, 0}, Prefix: 24}}}}})
	if err == nil {
		err = os.WriteFile(filepath.Join(directory, "geoip.dat"), data, 0o644)
	}
	if err != nil {
		t.Fatal(err)
	}
	return directory
}

// The probes of a batch start one after another while all their timeouts run (32 servers on a route
// with a country's networks took longer than 5 s on a slow phone, and the last ones failed): the
// batch reads its files once and its probes share what is built from them. Then nothing stays loaded.
func TestAndroidProbeBatchReadsGeofilesOnce(t *testing.T) {
	linger := heldFilesLinger
	if linger <= 5*time.Second {
		t.Fatalf("the files stay for %v, less than a server's name may take between its mappings and its ping", linger)
	}
	heldFilesLinger = 200 * time.Millisecond
	t.Cleanup(func() { heldFilesLinger = linger })
	directory := androidRevision(t, 198)
	start := func() (uint64, error) {
		restore, err := prepareProbeAssets(&directory)
		if err != nil {
			return 0, err
		}
		defer restore()
		return filesystem.AssetGeneration.Load(), nil
	}
	first, second := holdProbeAssets(&directory), holdProbeAssets(&directory)
	idle := filesystem.AssetGeneration.Load()
	generation, err := start()
	if err != nil || generation == idle {
		t.Fatalf("the probe did not get its route's files: %v", err)
	}
	if filesystem.AssetGeneration.Load() != idle {
		t.Fatal("the files in use before the probe did not come back as the same content")
	}
	if err := os.WriteFile(filepath.Join(directory, "geoip.dat"), []byte("not geodata"), 0o644); err != nil {
		t.Fatal(err)
	}
	first()
	if next, err := start(); err != nil || next != generation {
		t.Fatalf("the next probe of the batch read the files again: generation %d, not %d: %v", next, generation, err)
	}
	second()
	// A probe that starts a while after the others ended: their servers share an address, or its name was looked up.
	time.Sleep(heldFilesLinger / 4)
	third := holdProbeAssets(&directory)
	time.Sleep(2 * heldFilesLinger)
	if next, err := start(); err != nil || next != generation {
		t.Fatalf("a later probe of the batch read the files again: generation %d, not %d: %v", next, generation, err)
	}
	third()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		androidAssets.RLock()
		_, held := androidAssets.held[directory]
		androidAssets.RUnlock()
		if !held {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the files stayed loaded after the batch")
		}
	}
	if _, err := start(); err == nil {
		t.Fatal("a new batch did not read its files")
	}
}

// Two routes with the same geofiles have a revision directory each; what a batch builds from one
// serves the other.
func TestAndroidProbeRoutesWithEqualGeofilesShareThem(t *testing.T) {
	var generations []uint64
	for _, directory := range []string{androidRevision(t, 198), androidRevision(t, 198), androidRevision(t, 203)} {
		defer holdProbeAssets(&directory)()
		restore, err := prepareProbeAssets(&directory)
		if err != nil {
			t.Fatal(err)
		}
		generations = append(generations, filesystem.AssetGeneration.Load())
		restore()
	}
	if generations[0] != generations[1] || generations[1] == generations[2] {
		t.Fatalf("generations %v, want the first two equal and the third its own", generations)
	}
}

// A probe of a server on another route serves that route's files, then restores the
// active ones; matchers built after the restore must not reuse the probe's geodata. The
// loaded revision directory is served as is, without reading and checking it again.
func TestAndroidProbeRestoreRefreshesGeodata(t *testing.T) {
	probe := func(directory string) geodata.IPMatcher {
		restore, err := prepareProbeAssets(&directory)
		if err != nil {
			t.Fatal(err)
		}
		defer restore()
		rules, err := geodata.ParseIPRules([]string{"geoip:test"})
		if err != nil {
			t.Fatal(err)
		}
		matcher, err := geodata.IPReg.BuildIPMatcher(rules)
		if err != nil {
			t.Fatal(err)
		}
		return matcher
	}
	active, other := androidRevision(t, 192), androidRevision(t, 198)
	if err := UseAndroidAssets(active); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = UseAndroidAssets("") })
	for range 2 {
		if !probe(other).Match(net.ParseAddress("198.0.2.1").IP()) {
			t.Fatal("the other route's probe did not use its geodata")
		}
	}
	matcher := probe(active)
	if !matcher.Match(net.ParseAddress("192.0.2.1").IP()) || matcher.Match(net.ParseAddress("198.0.2.1").IP()) {
		t.Fatal("the active route's probe reused the other route's geodata")
	}
	generation := filesystem.AssetGeneration.Load()
	if err := os.WriteFile(filepath.Join(active, "geoip.dat"), []byte("not geodata"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := UseAndroidAssets(active); err != nil || filesystem.AssetGeneration.Load() != generation {
		t.Fatalf("the loaded directory was read again: %v", err)
	}
}
