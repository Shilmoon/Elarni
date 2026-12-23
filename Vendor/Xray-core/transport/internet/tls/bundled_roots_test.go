package tls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"math/big"
	"slices"
	"testing"
	"time"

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
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(serial int64, notBefore time.Time, parent *x509.Certificate) *x509.Certificate {
		t.Helper()
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: "leaf"},
			DNSNames:     []string{"server.example"},
			NotBefore:    notBefore,
			NotAfter:     now.Add(time.Hour),
		}
		if parent == nil {
			template.Subject.CommonName = "Constrained Root CA"
			template.KeyUsage = x509.KeyUsageCertSign
			template.BasicConstraintsValid, template.IsCA = true, true
			parent = template
		}
		der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return certificate
	}
	root := issue(1, now.Add(-3*time.Hour), nil)
	before, after := issue(2, now.Add(-2*time.Hour), root), issue(3, now.Add(-time.Minute), root)

	pool := rootPool(slices.Values([]bundle.Root{{
		Certificate: root.Raw,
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
