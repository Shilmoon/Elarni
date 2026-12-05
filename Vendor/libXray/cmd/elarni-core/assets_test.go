package main

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/xtls/libxray/geo"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/platform/filesystem"
	"google.golang.org/protobuf/proto"
)

// A reused helper installs each tunnel's route files under the same names.
func TestReinstalledAssetsReplaceTheCachedGeodata(t *testing.T) {
	previous := filesystem.NewAssetReader
	defer func() { filesystem.NewAssetReader = previous }()
	for _, ip := range [][]byte{{192, 0, 2, 0}, {198, 51, 100, 0}} {
		data, _ := proto.Marshal(&geodata.GeoIPList{Entry: []*geodata.GeoIP{{Code: "TEST", Cidr: []*geodata.CIDR{{Ip: ip, Prefix: 24}}}}})
		if err := installAssets(map[string][]byte{"geoip.dat": data}); err != nil {
			t.Fatal(err)
		}
		rules, _ := geodata.ParseIPRules([]string{"geoip:test"})
		matcher, err := geodata.IPReg.BuildIPMatcher(rules)
		if err != nil {
			t.Fatal(err)
		}
		if !matcher.Match(append(slices.Clone(ip[:3]), 1)) {
			t.Fatalf("route files for %v matched the previous route's geoip", ip)
		}
	}
}

// A revision whose prepared file is gone while the download it was made from is still there is a lost
// cache, which the app prepares again, not a route without geodata.
func TestRevisionWithoutItsPreparedFileIsMissing(t *testing.T) {
	root := t.TempDir()
	original, _ := proto.Marshal(&geodata.GeoSiteList{Entry: []*geodata.GeoSite{
		{Code: "TEST", Domain: []*geodata.Domain{{Value: "example.com", Type: geodata.Domain_Full}}},
	}})
	fetch := func(_ context.Context, _, _ string, _ geo.Validators, destination string) (bool, geo.Validators, error) {
		return true, geo.Validators{}, os.WriteFile(destination, original, 0o600)
	}
	request := geo.PrepareRequest{Files: map[string]string{"geosite": "https://example.invalid/geosite.dat"}, Selectors: []string{"geosite:test"}, Reduce: true}
	prepared, err := geo.Prepare(context.Background(), root, request, fetch)
	if err != nil {
		t.Fatal(err)
	}
	revision := prepared.AssetRevision
	if assets, err := readAssets(root, revision); err != nil || len(assets) != 1 {
		t.Fatalf("assets %d, %v", len(assets), err)
	}
	if err := os.Remove(filepath.Join(root, revision, "geosite.dat")); err != nil {
		t.Fatal(err)
	}
	if _, err := readAssets(root, revision); err == nil || err.Error() != "assets_missing" {
		t.Fatalf("err = %v, want assets_missing", err)
	}
}

func TestPrepareKeepsUnreferencedGeoIPReadableByCore(t *testing.T) {
	root := t.TempDir()
	ipData, _ := proto.Marshal(&geodata.GeoIPList{Entry: []*geodata.GeoIP{{Code: "US", Cidr: []*geodata.CIDR{{Ip: []byte{192, 0, 2, 0}, Prefix: 24}}}}})
	siteData, _ := proto.Marshal(&geodata.GeoSiteList{Entry: []*geodata.GeoSite{{Code: "TEST", Domain: []*geodata.Domain{{Value: "example.com", Type: geodata.Domain_Full}}}}})
	files := map[string][]byte{"geoip": ipData, "geosite": siteData}
	fetch := func(_ context.Context, name, _ string, _ geo.Validators, dst string) (bool, geo.Validators, error) {
		return true, geo.Validators{}, os.WriteFile(dst, files[name], 0o600)
	}
	prepared, err := geo.Prepare(context.Background(), root, geo.PrepareRequest{
		Files: map[string]string{"geoip": "https://example.invalid/geoip.dat", "geosite": "https://example.invalid/geosite.dat"}, Selectors: []string{"geosite:test"}, Reduce: true,
	}, fetch)
	if err != nil {
		t.Fatal(err)
	}
	if assets, err := readAssets(root, prepared.AssetRevision); err != nil || len(assets) != 2 || len(assets["geoip.dat"]) == 0 {
		t.Fatalf("readAssets failed for unreferenced geoip: len=%d err=%v", len(assets), err)
	}
}
