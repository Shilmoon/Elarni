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

func TestUTLSResumptionCannotBypassChangedPinOrVerifyByName(t *testing.T) {
	_, caPEM, serverCert, leafDER := generateTestCAAndLeaf(t, "loopback.test")
	goodLeafPin := sha256.Sum256(leafDER)
	wrongPin := make([]byte, sha256.Size)
	for i := range wrongPin {
		wrongPin[i] = 0xEE
	}

	ln, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvCfg := &tls.Config{
		Certificates:           []tls.Certificate{serverCert},
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: false,
	}
	srvCfg.SetSessionTicketKeys([][32]byte{{1, 2, 3, 4, 5, 6, 7, 8}})

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c gonet.Conn) {
				defer c.Close()
				s := tls.Server(c, srvCfg)
				_ = s.SetDeadline(time.Now().Add(3 * time.Second))
				if err := s.Handshake(); err != nil {
					return
				}
				// Write 1 byte so TLS 1.3 post-handshake NewSessionTicket is flushed to client.
				_, _ = s.Write([]byte{0x42})
				var sink [16]byte
				_, _ = s.Read(sink[:])
			}(conn)
		}
	}()

	dialWithProfile := func(cfg *Config) error {
		raw, err := gonet.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		_ = raw.SetDeadline(time.Now().Add(3 * time.Second))

		uconn := UClient(raw, cfg.GetTLSConfig(), &utls.HelloChrome_Auto).(*UConn)
		if err := uconn.Handshake(); err != nil {
			return err
		}
		var b [1]byte
		_, _ = uconn.Read(b[:])
		return nil
	}

	caCertCfg := []*Certificate{{Usage: Certificate_AUTHORITY_VERIFY, Certificate: caPEM}}

	// 1. Warm a session for loopback.test with resumption enabled (no pin).
	warmProfile := &Config{
		ServerName:              "loopback.test",
		Certificate:             caCertCfg,
		DisableSystemRoot:       true,
		EnableSessionResumption: true,
	}
	if err := dialWithProfile(warmProfile); err != nil {
		t.Fatalf("initial warming handshake failed: %v", err)
	}

	// 2. Profile with mismatching PinnedPeerCertSha256 MUST fail (no shared-cache resumption bypass).
	mismatchPinProfile := &Config{
		ServerName:              "loopback.test",
		Certificate:             caCertCfg,
		DisableSystemRoot:       true,
		EnableSessionResumption: true,
		PinnedPeerCertSha256:    [][]byte{wrongPin},
	}
	if err := dialWithProfile(mismatchPinProfile); err == nil {
		t.Fatal("uTLS handshake bypassed mismatching PinnedPeerCertSha256 after warmed session")
	}

	// 3. Profile with mismatching VerifyPeerCertByName MUST fail.
	mismatchNameProfile := &Config{
		ServerName:              "loopback.test",
		Certificate:             caCertCfg,
		DisableSystemRoot:       true,
		EnableSessionResumption: true,
		VerifyPeerCertByName:    []string{"other.invalid"},
	}
	if err := dialWithProfile(mismatchNameProfile); err == nil {
		t.Fatal("uTLS handshake bypassed mismatching VerifyPeerCertByName after warmed session")
	}

	// 4. Profile with matching pin succeeds cleanly.
	goodPinProfile := &Config{
		ServerName:              "loopback.test",
		Certificate:             caCertCfg,
		DisableSystemRoot:       true,
		EnableSessionResumption: true,
		PinnedPeerCertSha256:    [][]byte{goodLeafPin[:]},
	}
	if err := dialWithProfile(goodPinProfile); err != nil {
		t.Fatalf("matching PinnedPeerCertSha256 failed unexpectedly: %v", err)
	}
}

func TestUTLSFiltersClientHelloForDualStackServerAndCipherSuites(t *testing.T) {
	_, caPEM, serverCert, _ := generateTestCAAndLeaf(t, "loopback.test")
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to add test CA")
	}

	runDial := func(srvCfg *tls.Config, clientCfg *tls.Config, fp *utls.ClientHelloID) (tls.ConnectionState, error) {
		ln, err := gonet.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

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

		uconn := UClient(raw, clientCfg, fp).(*UConn)
		err = uconn.Handshake()
		var state tls.ConnectionState
		if err == nil {
			cs := uconn.ConnectionState()
			state = tls.ConnectionState{
				Version:     cs.Version,
				CipherSuite: cs.CipherSuite,
			}
		}
		_ = raw.Close()
		<-serverDone
		return state, err
	}

	// 1. Dual-stack server offering BOTH TLS 1.2 and TLS 1.3; client caps MaxVersion at TLS 1.2.
	// ClientHello must filter out TLS 1.3 so the server negotiates TLS 1.2 cleanly instead of selecting 1.3 and failing.
	dualStackSrv := &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS13,
	}
	for _, fp := range []*utls.ClientHelloID{&utls.HelloChrome_Auto, &utls.HelloRandomized} {
		state, err := runDial(dualStackSrv, &tls.Config{
			ServerName: "loopback.test",
			RootCAs:    roots,
			MinVersion: tls.VersionTLS12,
			MaxVersion: tls.VersionTLS12,
		}, fp)
		if err != nil {
			t.Fatalf("fp=%v dual-stack server with client MaxVersion=TLS1.2 failed: %v", fp.Str(), err)
		}
		if state.Version != tls.VersionTLS12 {
			t.Fatalf("fp=%v negotiated version %x, want TLS 1.2 (%x)", fp.Str(), state.Version, tls.VersionTLS12)
		}
	}

	// 2. TLS 1.2 server offering both AES-128-GCM and AES-256-GCM; client restricts CipherSuites to AES-256-GCM.
	multiSuiteSrv := &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		},
	}
	state, err := runDial(multiSuiteSrv, &tls.Config{
		ServerName:   "loopback.test",
		RootCAs:      roots,
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384},
	}, &utls.HelloChrome_Auto)
	if err != nil {
		t.Fatalf("TLS 1.2 restricted cipher suite handshake failed: %v", err)
	}
	if state.CipherSuite != tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 {
		t.Fatalf("negotiated cipher suite %x, want %x", state.CipherSuite, tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384)
	}
}
