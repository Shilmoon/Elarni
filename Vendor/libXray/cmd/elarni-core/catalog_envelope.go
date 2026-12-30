package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
)

// 16,384 servers of 2 KiB. A whole catalog, sealed or as a message, takes more
// when Go escapes its text, so it has a larger limit than any other message.
const (
	maxCatalogBytes   = 32 * 1024 * 1024
	maxCatalogMessage = 48 * 1024 * 1024
)

type catalogEnvelope struct {
	Version  int             `json:"version"`
	Revision string          `json:"revision"`
	Catalog  json.RawMessage `json:"catalog"`
}

// readBoundedCatalog reads at most maxCatalogMessage+4097 bytes so oversized catalog
// files are rejected without unbounded allocation.
func readBoundedCatalog(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxCatalogMessage+4097))
	if err != nil {
		return nil, errors.New("storage_unavailable")
	}
	return data, nil
}

// parseCatalogEnvelope validates the decrypted v1 catalog envelope.
func parseCatalogEnvelope(plain []byte) (catalogEnvelope, error) {
	var envelope catalogEnvelope
	if json.Unmarshal(plain, &envelope) != nil || envelope.Version != 1 || len(envelope.Revision) != 64 ||
		len(envelope.Catalog) == 0 || envelope.Catalog[0] != '{' || !json.Valid(envelope.Catalog) {
		return catalogEnvelope{}, errors.New("storage_corrupt")
	}
	return envelope, nil
}

// prepareCatalogSave validates the save request payload, checks the revision
// against current, assigns a 32-byte hex revision, and marshals the next v1
// envelope. The caller owns defer clear(plain).
func prepareCatalogSave(current catalogEnvelope, payload json.RawMessage) (catalogEnvelope, []byte, error) {
	var incoming struct {
		Revision string          `json:"revision"`
		Catalog  json.RawMessage `json:"catalog"`
	}
	if decodeStrictJSON(payload, &incoming) != nil ||
		len(incoming.Catalog) == 0 ||
		incoming.Catalog[0] != '{' || !json.Valid(incoming.Catalog) {
		return catalogEnvelope{}, nil, errors.New("invalid_catalog")
	}
	if len(incoming.Catalog) > maxCatalogBytes {
		return catalogEnvelope{}, nil, errors.New("catalog_limit")
	}
	if incoming.Revision != current.Revision {
		return catalogEnvelope{}, nil, errors.New("storage_conflict")
	}
	var revision [32]byte
	if _, err := rand.Read(revision[:]); err != nil {
		return catalogEnvelope{}, nil, errors.New("storage_unavailable")
	}
	next := catalogEnvelope{Version: 1, Revision: hex.EncodeToString(revision[:]), Catalog: incoming.Catalog}
	plain, err := json.Marshal(next)
	if err != nil {
		return catalogEnvelope{}, nil, errors.New("invalid_catalog")
	}
	// What is saved must fit the reply that loads it.
	if len(plain) > maxCatalogMessage-4096 {
		clear(plain)
		return catalogEnvelope{}, nil, errors.New("catalog_limit")
	}
	return next, plain, nil
}

// writeCatalogDurable writes ciphertext to a .catalog-* temp file in root,
// syncs and closes it, and delegates atomic replacement to replace without
// leaking temporary files on error.
func writeCatalogDurable(root string, encrypted []byte, replace func(tempPath string) error) error {
	file, err := os.CreateTemp(root, ".catalog-")
	if err != nil {
		return errors.New("storage_unavailable")
	}
	defer os.Remove(file.Name())
	_, writeErr := file.Write(encrypted)
	syncErr := file.Sync()
	closeErr := file.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil || replace == nil || replace(file.Name()) != nil {
		return errors.New("storage_unavailable")
	}
	return nil
}

// saveCatalogLocked validates, compares revisions, seals while zeroing plain on
// exit, and durably replaces the catalog. Callers must hold catalog.lock around
// readCatalog and saveCatalogLocked.
func saveCatalogLocked(root string, current catalogEnvelope, payload json.RawMessage,
	seal func(plain []byte) ([]byte, error), replace func(tempPath string) error) (any, error) {
	next, plain, err := prepareCatalogSave(current, payload)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	encrypted, err := seal(plain)
	if err != nil {
		return nil, err
	}
	if err := writeCatalogDurable(root, encrypted, replace); err != nil {
		return nil, err
	}
	return map[string]any{"revision": next.Revision}, nil
}
