package tls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	gonet "net"
	"strings"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

func generateTestCAAndLeaf(t *testing.T, dnsName string) (caCert *x509.Certificate, caPEM []byte, serverCert tls.Certificate, leafDER []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err = x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err = x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	serverCert = tls.Certificate{
		Certificate: [][]byte{leafDER, caDER},
		PrivateKey:  leafKey,
	}
	return caCert, caPEM, serverCert, leafDER
}

func TestNilConfigGetTLSConfigDoesNotPanic(t *testing.T) {
	var c *Config
	got := c.GetTLSConfig()
	if got == nil {
		t.Fatal("expected non-nil tls.Config for nil *Config")
	}
}

func TestDisableSystemRootInvalidCertFailsClosed(t *testing.T) {
	c := &Config{
		DisableSystemRoot: true,
		Certificate: []*Certificate{
			{
				Usage:       Certificate_AUTHORITY_VERIFY,
				Certificate: []byte("not-valid-pem"),
			},
		},
	}
	tlsCfg := c.GetTLSConfig()
	if tlsCfg.RootCAs == nil {
		t.Fatal("RootCAs is nil under DisableSystemRoot with invalid PEM; would fail open to system roots")
	}
	_, _, _, leafDER := generateTestCAAndLeaf(t, "example.test")
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:       tlsCfg.RootCAs,
		DNSName:     "example.test",
		CurrentTime: time.Now(),
	}); err == nil {
		t.Fatal("expected verification against empty fail-closed RootCAs to fail")
	}
}

func TestVerifyPeerCertPinnedCAWithVerifyByNameReturnsPinnedCAError(t *testing.T) {
	caCert, _, serverCert, _ := generateTestCAAndLeaf(t, "good.example")
	caHash := sha256.Sum256(caCert.Raw)
	rc := &RandCarrier{
		Config:               &tls.Config{ServerName: "good.example"},
		VerifyPeerCertByName: []string{"wrong.example"},
		PinnedPeerCertSha256: [][]byte{caHash[:]},
	}
	err := rc.verifyPeerCert(serverCert.Certificate, nil)
	if err == nil {
		t.Fatal("expected mismatching VerifyPeerCertByName to fail")
	}
	if !strings.Contains(err.Error(), "against pinned CA and verifyPeerCertByName") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestUTLSEnforcesMinAndMaxVersionPolicy(t *testing.T) {
	_, caPEM, serverCert, _ := generateTestCAAndLeaf(t, "loopback.test")
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to add test CA")
	}

	runHandshake := func(serverMin, serverMax, clientMin, clientMax uint16) error {
		ln, err := gonet.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		srvCfg := &tls.Config{
			Certificates: []tls.Certificate{serverCert},
			MinVersion:   serverMin,
			MaxVersion:   serverMax,
		}
		serverDone := make(chan struct{})
		go func() {
			defer close(serverDone)
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			s := tls.Server(conn, srvCfg)
			_ = s.SetDeadline(time.Now().Add(3 * time.Second))
			_ = s.Handshake()
		}()

		raw, err := gonet.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		_ = raw.SetDeadline(time.Now().Add(3 * time.Second))

		clientCfg := &tls.Config{
			ServerName: "loopback.test",
			RootCAs:    roots,
			MinVersion: clientMin,
			MaxVersion: clientMax,
		}
		uconn := UClient(raw, clientCfg, &utls.HelloChrome_Auto).(*UConn)
		err = uconn.Handshake()
		_ = raw.Close()
		<-serverDone
		return err
	}

	if err := runHandshake(tls.VersionTLS12, tls.VersionTLS12, tls.VersionTLS13, tls.VersionTLS13); err == nil {
		t.Fatal("uTLS preset downgraded below configured MinVersion TLS 1.3")
	}
	if err := runHandshake(tls.VersionTLS13, tls.VersionTLS13, tls.VersionTLS12, tls.VersionTLS12); err == nil {
		t.Fatal("uTLS preset exceeded configured MaxVersion TLS 1.2")
	}
	if err := runHandshake(tls.VersionTLS13, tls.VersionTLS13, tls.VersionTLS13, tls.VersionTLS13); err != nil {
		t.Fatalf("valid TLS 1.3 handshake failed unexpectedly: %v", err)
	}
}
