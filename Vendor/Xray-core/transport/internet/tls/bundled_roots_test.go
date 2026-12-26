package tls

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"golang.org/x/crypto/x509roots/fallback/bundle"
)

// Mozilla keeps emSign Root CA - G1 for the certificates issued until 2026-11-16 only. A bundle
// from before that decision trusts every later certificate of that CA too.
func TestBundledRootsDistrustNewEmSignCertificates(t *testing.T) {
	const emSignRootG1 = "40f6af0346a99aa1cd1d555a4e9cce62c7f9634603ee406615833dc8c8d00367"
	for root := range bundle.Roots() {
		if sum := sha256.Sum256(root.Certificate); hex.EncodeToString(sum[:]) != emSignRootG1 {
			continue
		}
		if root.Constraint == nil {
			t.Fatal("the bundled emSign Root CA - G1 has no distrust date")
		}
		issued := func(day int) []*x509.Certificate {
			return []*x509.Certificate{{NotBefore: time.Date(2026, time.November, day, 12, 0, 0, 0, time.UTC)}}
		}
		if err := root.Constraint(issued(16)); err != nil {
			t.Errorf("a certificate from before the distrust date is refused: %v", err)
		}
		if root.Constraint(issued(17)) == nil {
			t.Error("a certificate from after the distrust date is accepted")
		}
		return
	}
	// A later bundle without this root trusts none of its certificates.
}

// The distrust date of a bundled root is a function beside the certificate: a pool built from the
// certificates alone would trust the root without it.
func TestRootPoolHonoursConstraints(t *testing.T) {
	now := time.Now()
	distrustAfter := now.Add(-time.Hour)
	ca, _ := cert.MustGenerate(nil, cert.Authority(true), cert.KeyUsage(x509.KeyUsageCertSign), cert.CommonName("Constrained Root CA"), cert.NotBefore(now.Add(-3*time.Hour)))
	issue := func(notBefore time.Time) *x509.Certificate {
		t.Helper()
		leaf, _ := cert.MustGenerate(ca, cert.DNSNames("server.example"), cert.CommonName("leaf"), cert.NotBefore(notBefore))
		certificate, err := x509.ParseCertificate(leaf.Certificate)
		if err != nil {
			t.Fatal(err)
		}
		return certificate
	}
	before, after := issue(now.Add(-2*time.Hour)), issue(now.Add(-time.Minute))

	pool := rootPool(slices.Values([]bundle.Root{{
		Certificate: ca.Certificate,
		Constraint: func(chain []*x509.Certificate) error {
			for _, certificate := range chain {
				if certificate.NotBefore.After(distrustAfter) {
					return errors.New("issued after the distrust date")
				}
			}
			return nil
		},
	}}))
	// getCertPool clones the pool when the configuration adds a CA of its own.
	for name, roots := range map[string]*x509.CertPool{"pool": pool, "clone": pool.Clone()} {
		options := x509.VerifyOptions{Roots: roots, DNSName: "server.example"}
		if _, err := before.Verify(options); err != nil {
			t.Errorf("%s: a certificate from before the distrust date is refused: %v", name, err)
		}
		if _, err := after.Verify(options); err == nil {
			t.Errorf("%s: a certificate from after the distrust date is accepted", name)
		}
	}
}
