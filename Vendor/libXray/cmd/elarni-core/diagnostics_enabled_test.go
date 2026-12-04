//go:build elarni_diagnostics

package main

import (
	"path/filepath"
	"testing"
)

func TestDiagnosticsBuildDirectoryIgnoresEnvWhenElevated(t *testing.T) {
	override := filepath.Join(t.TempDir(), "override")
	t.Setenv("ELARNI_DIAGNOSTICS_DIR", override)
	if got := diagnosticsBuildDirectory(false); got != override {
		t.Fatalf("unelevated dir = %q, want %q", got, override)
	}
	if got := diagnosticsBuildDirectory(true); got == override {
		t.Fatalf("elevated process honored ELARNI_DIAGNOSTICS_DIR=%q", got)
	}
}
