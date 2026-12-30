package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type errReader struct{ err error }

func (r errReader) Read([]byte) (int, error) { return 0, r.err }

func assertAllZero(t *testing.T, buf []byte) {
	t.Helper()
	for i, b := range buf {
		if b != 0 {
			t.Fatalf("plaintext byte %d was not cleared: %#x", i, b)
		}
	}
}

func assertNoCatalogTempFiles(t *testing.T, root string) {
	t.Helper()
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".catalog-") {
			t.Fatalf("leaked temp file: %s", entry.Name())
		}
	}
}

func TestReadCatalogBounded(t *testing.T) {
	if data, err := readBoundedCatalog(strings.NewReader("ciphertext")); err != nil || string(data) != "ciphertext" {
		t.Fatalf("small read = (%q, %v)", data, err)
	}
	if _, err := readBoundedCatalog(errReader{err: errors.New("boom")}); err == nil || err.Error() != "storage_unavailable" {
		t.Fatalf("read error = %v, want storage_unavailable", err)
	}
	bounded, err := readBoundedCatalog(bytes.NewReader(bytes.Repeat([]byte{'a'}, maxCatalogMessage+8192)))
	if err != nil || len(bounded) != maxCatalogMessage+4097 {
		t.Fatalf("bounded read = (len=%d, err=%v), want %d", len(bounded), err, maxCatalogMessage+4097)
	}
}

func TestCatalogEnvelopeParse(t *testing.T) {
	rev := strings.Repeat("a", 64)
	plain := []byte(`{"version":1,"revision":"` + rev + `","catalog": {"servers":["s1"]}}`)
	envelope, err := parseCatalogEnvelope(plain)
	if err != nil {
		t.Fatalf("valid envelope rejected: %v", err)
	}
	clear(plain)
	if envelope.Version != 1 || envelope.Revision != rev || string(envelope.Catalog) != `{"servers":["s1"]}` {
		t.Fatalf("unexpected envelope after clearing plain: %+v (%s)", envelope, envelope.Catalog)
	}
	for name, raw := range map[string]string{
		"empty":          ``,
		"invalid json":   `{`,
		"wrong version":  `{"version":2,"revision":"` + rev + `","catalog":{}}`,
		"zero version":   `{"version":0,"revision":"` + rev + `","catalog":{}}`,
		"short revision": `{"version":1,"revision":"` + strings.Repeat("a", 63) + `","catalog":{}}`,
		"long revision":  `{"version":1,"revision":"` + strings.Repeat("a", 65) + `","catalog":{}}`,
		"missing cat":    `{"version":1,"revision":"` + rev + `"}`,
		"null cat":       `{"version":1,"revision":"` + rev + `","catalog":null}`,
		"array cat":      `{"version":1,"revision":"` + rev + `","catalog":[]}`,
		"string cat":     `{"version":1,"revision":"` + rev + `","catalog":"{}"}`,
		"number cat":     `{"version":1,"revision":"` + rev + `","catalog":42}`,
		"bad cat json":   `{"version":1,"revision":"` + rev + `","catalog":{bad}}`,
		"trailing token": `{"version":1,"revision":"` + rev + `","catalog":{}}{}`,
	} {
		if _, err := parseCatalogEnvelope([]byte(raw)); err == nil || err.Error() != "storage_corrupt" {
			t.Errorf("parseCatalogEnvelope(%s) err = %v, want storage_corrupt", name, err)
		}
	}
}

func TestCatalogSavePayloadValidation(t *testing.T) {
	current := catalogEnvelope{Version: 1}
	for name, raw := range map[string]string{
		"empty":            ``,
		"invalid json":     `{`,
		"unknown field":    `{"revision":"","catalog":{},"extra":true}`,
		"trailing object":  `{"revision":"","catalog":{}}{}`,
		"trailing null":    `{"revision":"","catalog":{}} null`,
		"trailing garbage": `{"revision":"","catalog":{}} garbage`,
		"missing catalog":  `{"revision":""}`,
		"null catalog":     `{"revision":"","catalog":null}`,
		"array catalog":    `{"revision":"","catalog":[]}`,
		"string catalog":   `{"revision":"","catalog":"{}"}`,
		"wrong rev type":   `{"revision":123,"catalog":{}}`,
	} {
		if _, plain, err := prepareCatalogSave(current, json.RawMessage(raw)); err == nil || err.Error() != "invalid_catalog" || plain != nil {
			t.Errorf("prepareCatalogSave(%s) = (plain=%v, err=%v), want invalid_catalog", name, plain != nil, err)
		}
	}
	next, plain, err := prepareCatalogSave(current, json.RawMessage("{\"revision\":\"\",\"catalog\": {\"ok\":true}} \n\t"))
	if err != nil {
		t.Fatalf("valid payload with whitespace rejected: %v", err)
	}
	defer clear(plain)
	if next.Version != 1 || len(next.Revision) != 64 || string(next.Catalog) != `{"ok":true}` {
		t.Fatalf("unexpected next envelope: %+v (%s)", next, next.Catalog)
	}
}

// The size of a catalog has its own answer, since the user can delete something.
func TestCatalogSizeLimit(t *testing.T) {
	save := func(pad string) error {
		catalog := `{"pad":"` + pad + `"}`
		_, plain, err := prepareCatalogSave(catalogEnvelope{Version: 1}, json.RawMessage(`{"revision":"","catalog":`+catalog+`}`))
		if err != nil && plain != nil {
			t.Error("a refused save returned its text")
		}
		return err
	}
	if err := save(strings.Repeat("x", maxCatalogBytes-10)); err != nil {
		t.Errorf("a catalog at the limit: %v", err)
	}
	if err := save(strings.Repeat("x", maxCatalogBytes-9)); err == nil || err.Error() != "catalog_limit" {
		t.Errorf("a catalog one byte over the limit: %v, want catalog_limit", err)
	}
	// Escaped, it would be saved and then be too large to load.
	if err := save(strings.Repeat("&", maxCatalogBytes/2)); err == nil || err.Error() != "catalog_limit" {
		t.Errorf("a catalog that grows past the reply: %v, want catalog_limit", err)
	}
}

func TestSaveCatalogLockedConflict(t *testing.T) {
	root := t.TempDir()
	revA, revB := strings.Repeat("1", 64), strings.Repeat("2", 64)
	for _, tc := range [][2]string{{revA, revB}, {revA, ""}, {"", revA}} {
		sealed, replaced := false, false
		payload := json.RawMessage(`{"revision":"` + tc[1] + `","catalog":{"k":1}}`)
		res, err := saveCatalogLocked(root, catalogEnvelope{Version: 1, Revision: tc[0]}, payload,
			func([]byte) ([]byte, error) { sealed = true; return nil, nil },
			func(string) error { replaced = true; return nil })
		if err == nil || err.Error() != "storage_conflict" || res != nil || sealed || replaced {
			t.Fatalf("conflict (%q vs %q): res=%#v err=%v sealed=%v replaced=%v", tc[0], tc[1], res, err, sealed, replaced)
		}
		if encoded := nativeResponse(res, err); strings.Contains(encoded, `"data"`) {
			t.Fatalf("conflict response included data field: %s", encoded)
		}
		assertNoCatalogTempFiles(t, root)
	}
}

func TestSaveCatalogLockedSealFailure(t *testing.T) {
	root := t.TempDir()
	for _, wantErr := range []error{errors.New("storage_locked"), errors.New("storage_unavailable"), errors.New("storage_corrupt")} {
		var capturedPlain []byte
		replaced := false
		_, err := saveCatalogLocked(root, catalogEnvelope{Version: 1},
			json.RawMessage(`{"revision":"","catalog":{"secret":"synthetic-token"}}`),
			func(plain []byte) ([]byte, error) {
				capturedPlain = plain
				if !bytes.Contains(plain, []byte("synthetic-token")) {
					t.Fatal("seal did not receive marshaled plaintext")
				}
				return nil, wantErr
			},
			func(string) error { replaced = true; return nil })
		if !errors.Is(err, wantErr) || replaced || len(capturedPlain) == 0 {
			t.Fatalf("seal failure %v: err=%v replaced=%v plainLen=%d", wantErr, err, replaced, len(capturedPlain))
		}
		assertAllZero(t, capturedPlain)
		assertNoCatalogTempFiles(t, root)
	}
}

func TestSaveCatalogLockedReplaceFailure(t *testing.T) {
	root := t.TempDir()
	ciphertext := []byte("encrypted-catalog-bytes")
	var capturedPlain []byte
	var seenTemp string
	_, err := saveCatalogLocked(root, catalogEnvelope{Version: 1}, json.RawMessage(`{"revision":"","catalog":{"k":1}}`),
		func(plain []byte) ([]byte, error) { capturedPlain = plain; return ciphertext, nil },
		func(tempPath string) error {
			seenTemp = tempPath
			if filepath.Dir(tempPath) != root || !strings.HasPrefix(filepath.Base(tempPath), ".catalog-") {
				t.Fatalf("unexpected tempPath: %s", tempPath)
			}
			if got, readErr := os.ReadFile(tempPath); readErr != nil || !bytes.Equal(got, ciphertext) {
				t.Fatalf("temp file = (%q, %v), want %q", got, readErr, ciphertext)
			}
			return errors.New("rename failed")
		})
	if err == nil || err.Error() != "storage_unavailable" || seenTemp == "" {
		t.Fatalf("replace failure: err=%v seenTemp=%q", err, seenTemp)
	}
	if _, statErr := os.Lstat(seenTemp); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("temp file leaked: %v", statErr)
	}
	assertAllZero(t, capturedPlain)
	assertNoCatalogTempFiles(t, root)

	replaced := false
	if err := writeCatalogDurable(filepath.Join(root, "missing"), ciphertext, func(string) error {
		replaced = true
		return nil
	}); err == nil || err.Error() != "storage_unavailable" || replaced {
		t.Fatalf("missing root: err=%v replaced=%v", err, replaced)
	}
}

func TestSaveCatalogLockedSuccess(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "catalog.enc")
	initialRev := strings.Repeat("b", 64)
	ciphertext := []byte("sealed-v1-bytes")
	var capturedPlain, plainSnapshot []byte
	result, err := saveCatalogLocked(root, catalogEnvelope{Version: 1, Revision: initialRev},
		json.RawMessage(`{"revision":"`+initialRev+`","catalog":{"generation":2}}`),
		func(plain []byte) ([]byte, error) {
			capturedPlain, plainSnapshot = plain, bytes.Clone(plain)
			return ciphertext, nil
		},
		func(tempPath string) error { return os.Rename(tempPath, target) })
	if err != nil {
		t.Fatalf("saveCatalogLocked failed: %v", err)
	}
	resultMap, ok := result.(map[string]any)
	if !ok {
		t.Fatalf("unexpected result type: %#v", result)
	}
	rev, ok := resultMap["revision"].(string)
	if !ok || len(rev) != 64 || rev == initialRev {
		t.Fatalf("unexpected revision: %#v", result)
	}
	if _, err := hex.DecodeString(rev); err != nil {
		t.Fatalf("revision is not hex: %q (%v)", rev, err)
	}
	assertAllZero(t, capturedPlain)
	if parsed, err := parseCatalogEnvelope(plainSnapshot); err != nil || parsed.Revision != rev || string(parsed.Catalog) != `{"generation":2}` {
		t.Fatalf("plain snapshot mismatch: (%+v, %v)", parsed, err)
	}
	if got, err := os.ReadFile(target); err != nil || !bytes.Equal(got, ciphertext) {
		t.Fatalf("target file = (%q, %v), want %q", got, err, ciphertext)
	}
	assertNoCatalogTempFiles(t, root)
}
