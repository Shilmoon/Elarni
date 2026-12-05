//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Proves the Windows trust boundary: encrypted disk data, atomic publication,
// stale-writer rejection and preservation of unreadable user data.
func TestCatalogEncryptedPublication(t *testing.T) {
	root := filepath.Join(t.TempDir(), "data with spaces")
	load := func() catalogEnvelope {
		t.Helper()
		value, err := catalogOperation(root, "loadCatalog", nil)
		if err != nil {
			t.Fatal(err)
		}
		return value.(catalogEnvelope)
	}
	if load().Revision != "" {
		t.Fatal("new store was not empty")
	}
	payload := []byte(`{"revision":"","catalog":{"secret":"synthetic-private-profile"}}`)
	result, err := catalogOperation(root, "saveCatalog", payload)
	if err != nil {
		t.Fatal(err)
	}
	loaded := load()
	if loaded.Revision != result.(map[string]any)["revision"] || !bytes.Contains(loaded.Catalog, []byte("synthetic-private-profile")) {
		t.Fatal("published data did not round trip")
	}
	path := filepath.Join(root, "catalog.dpapi")
	ciphertext, err := os.ReadFile(path)
	if err != nil || bytes.Contains(ciphertext, []byte("synthetic-private-profile")) || json.Valid(ciphertext) {
		t.Fatal("plaintext reached the catalog file")
	}
	if _, err := catalogOperation(root, "saveCatalog", payload); err == nil || err.Error() != "storage_conflict" {
		t.Fatal("stale instance overwrote the catalog")
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, ciphertext) {
		t.Fatal("failed publication changed the catalog")
	}
	ciphertext[len(ciphertext)/2] ^= 0x80
	if err := os.WriteFile(path, ciphertext, 0600); err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{"loadCatalog", "saveCatalog"} {
		if _, err := catalogOperation(root, method, payload); err == nil || err.Error() != "storage_corrupt" {
			t.Fatal("corrupt data was accepted or replaced")
		}
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, ciphertext) {
		t.Fatal("unreadable user data was overwritten")
	}
}

// A profile whose DPAPI keys changed cannot decrypt the catalog again; Reset
// moves it aside, never deleting it, so the app can start empty.
func TestCatalogSetAsideKeepsUnreadableData(t *testing.T) {
	testCatalogSetAside(t, filepath.Join(t.TempDir(), "data with spaces"), "catalog.dpapi")
}

// Elevated desktop helpers always derive their asset root and ignore any root in the payload.
func TestWindowsHelperIgnoresRootInAssetPayload(t *testing.T) {
	cache := t.TempDir()
	t.Setenv("LocalAppData", cache)
	derived := filepath.Join(cache, "Elarni", "assets")
	evil := t.TempDir()
	evilRev := strings.Repeat("d", 64)
	if err := os.Mkdir(filepath.Join(evil, evilRev), 0o700); err != nil {
		t.Fatal(err)
	}
	prepPayload, _ := json.Marshal(map[string]any{"root": evil, "files": map[string]string{}})
	data, err, handled := platformRequest("prepareRoutingAssets", prepPayload)
	if !handled || err != nil {
		t.Fatalf("prepareRoutingAssets: handled=%v err=%v", handled, err)
	}
	encoded, _ := json.Marshal(data)
	var prepared struct {
		AssetRevision string `json:"assetRevision"`
	}
	if json.Unmarshal(encoded, &prepared) != nil || prepared.AssetRevision == "" {
		t.Fatalf("unexpected prepared data: %s", encoded)
	}
	if _, err := os.Stat(filepath.Join(derived, prepared.AssetRevision)); err != nil {
		t.Fatalf("revision not created in derived root: %v", err)
	}
	if entries, _ := os.ReadDir(evil); len(entries) != 1 {
		t.Fatalf("prepareRoutingAssets touched payload root: %d entries", len(entries))
	}
	retPayload, _ := json.Marshal(map[string]any{"root": evil, "keep": []string{}})
	retData, err, handled := platformRequest("retireRoutingAssets", retPayload)
	if !handled || err != nil || retData.(map[string]any)["root"] != derived {
		t.Fatalf("retireRoutingAssets: handled=%v data=%v err=%v", handled, retData, err)
	}
	if _, err := os.Stat(filepath.Join(derived, prepared.AssetRevision)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("derived root revision was not retired")
	}
	if _, err := os.Stat(filepath.Join(evil, evilRev)); err != nil {
		t.Fatal("retireRoutingAssets deleted from payload root")
	}
}
