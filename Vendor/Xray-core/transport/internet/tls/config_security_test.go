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
	"slices"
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

	dialWithProfile := func(cfg *Config) (bool, error) {
		raw, err := gonet.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		_ = raw.SetDeadline(time.Now().Add(3 * time.Second))

		// Use a PSK-capable uTLS preset so TLS 1.3 resumption is genuinely active on the wire.
		uconn := UClient(raw, cfg.GetTLSConfig(), &utls.HelloGolang).(*UConn)
		if err := uconn.Handshake(); err != nil {
			return false, err
		}
		var b [1]byte
		_, _ = uconn.Read(b[:])
		return uconn.ConnectionState().DidResume, nil
	}

	caCertCfg := []*Certificate{{Usage: Certificate_AUTHORITY_VERIFY, Certificate: caPEM}}

	// 1. Warm a session for loopback.test with resumption enabled (no pin), and confirm resumption works.
	warmProfile := &Config{
		ServerName:              "loopback.test",
		Certificate:             caCertCfg,
		DisableSystemRoot:       true,
		EnableSessionResumption: true,
	}
	if _, err := dialWithProfile(warmProfile); err != nil {
		t.Fatalf("initial warming handshake failed: %v", err)
	}
	if resumed, err := dialWithProfile(warmProfile); err != nil || !resumed {
		t.Fatalf("second warming handshake (resumed=%v, err=%v), expected resumed=true", resumed, err)
	}

	// 2. Profile with mismatching PinnedPeerCertSha256 MUST fail (no shared-cache resumption bypass).
	mismatchPinProfile := &Config{
		ServerName:              "loopback.test",
		Certificate:             caCertCfg,
		DisableSystemRoot:       true,
		EnableSessionResumption: true,
		PinnedPeerCertSha256:    [][]byte{wrongPin},
	}
	if _, err := dialWithProfile(mismatchPinProfile); err == nil {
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
	if _, err := dialWithProfile(mismatchNameProfile); err == nil {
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
	if _, err := dialWithProfile(goodPinProfile); err != nil {
		t.Fatalf("matching PinnedPeerCertSha256 failed unexpectedly: %v", err)
	}
}

func TestUTLSPreservesBrowserClientHelloAndEnforcesPolicyPostHandshake(t *testing.T) {
	_, caPEM, serverCert, _ := generateTestCAAndLeaf(t, "loopback.test")
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to add test CA")
	}

	runDial := func(srvCfg *tls.Config, clientCfg *tls.Config, fp *utls.ClientHelloID) (*tls.ClientHelloInfo, tls.ConnectionState, error) {
		ln, err := gonet.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		var seenHello *tls.ClientHelloInfo
		wrappedSrv := srvCfg.Clone()
		wrappedSrv.GetConfigForClient = func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			seenHello = &tls.ClientHelloInfo{
				CipherSuites:      slices.Clone(chi.CipherSuites),
				SupportedVersions: slices.Clone(chi.SupportedVersions),
			}
			return nil, nil
		}

		serverDone := make(chan struct{})
		go func() {
			defer close(serverDone)
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			s := tls.Server(conn, wrappedSrv)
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
			state = uconn.ConnectionState()
		}
		_ = raw.Close()
		<-serverDone
		return seenHello, state, err
	}

	// 1. Configuring MinVersion TLS 1.3 MUST NOT alter the Chrome uTLS ClientHello fingerprint
	// (TLS 1.2 cipher suites and supported versions remain identical to the unmodified preset).
	tls13Srv := &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
	}
	baseHello, _, err := runDial(tls13Srv, &tls.Config{
		ServerName: "loopback.test",
		RootCAs:    roots,
	}, &utls.HelloChrome_Auto)
	if err != nil {
		t.Fatalf("baseline Chrome handshake failed: %v", err)
	}
	policyHello, state, err := runDial(tls13Srv, &tls.Config{
		ServerName: "loopback.test",
		RootCAs:    roots,
		MinVersion: tls.VersionTLS13,
	}, &utls.HelloChrome_Auto)
	if err != nil {
		t.Fatalf("TLS 1.3 Chrome handshake with MinVersion=TLS1.3 failed: %v", err)
	}
	if state.Version != tls.VersionTLS13 {
		t.Fatalf("negotiated version %x, want TLS 1.3", state.Version)
	}
	if baseHello == nil || policyHello == nil {
		t.Fatal("expected server to capture ClientHelloInfo")
	}
	// Strip randomized GREASE codepoints (0x?a?a) before comparing exact Chrome suite/version lists.
	stripGREASE := func(vals []uint16) []uint16 {
		out := make([]uint16, 0, len(vals))
		for _, v := range vals {
			if (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff) {
				continue
			}
			out = append(out, v)
		}
		return out
	}
	if !slices.Equal(stripGREASE(baseHello.CipherSuites), stripGREASE(policyHello.CipherSuites)) {
		t.Fatalf("Chrome ClientHello CipherSuites altered by MinVersion policy:\nbase:   %x\npolicy: %x",
			stripGREASE(baseHello.CipherSuites), stripGREASE(policyHello.CipherSuites))
	}
	if !slices.Equal(stripGREASE(baseHello.SupportedVersions), stripGREASE(policyHello.SupportedVersions)) {
		t.Fatalf("Chrome ClientHello SupportedVersions altered by MinVersion policy:\nbase:   %x\npolicy: %x",
			stripGREASE(baseHello.SupportedVersions), stripGREASE(policyHello.SupportedVersions))
	}

	// 2. Post-handshake VerifyConnection fails closed when the server selects a disallowed TLS 1.2 cipher suite,
	// while still preserving the browser ClientHello on the wire.
	disallowedSuiteSrv := &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
	}
	if _, _, err := runDial(disallowedSuiteSrv, &tls.Config{
		ServerName:   "loopback.test",
		RootCAs:      roots,
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384},
	}, &utls.HelloChrome_Auto); err == nil {
		t.Fatal("expected post-handshake VerifyConnection to reject disallowed TLS 1.2 cipher suite")
	}

	// 3. When the server negotiates an allowed TLS 1.2 cipher suite, handshake succeeds cleanly.
	allowedSuiteSrv := &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384},
	}
	_, allowedState, err := runDial(allowedSuiteSrv, &tls.Config{
		ServerName:   "loopback.test",
		RootCAs:      roots,
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384},
	}, &utls.HelloChrome_Auto)
	if err != nil {
		t.Fatalf("TLS 1.2 allowed cipher suite handshake failed: %v", err)
	}
	if allowedState.CipherSuite != tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 {
		t.Fatalf("negotiated cipher suite %x, want %x", allowedState.CipherSuite, tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384)
	}
}

func TestCustomTrustSessionCachePersistsAcrossDialsAndIsolatesPolicies(t *testing.T) {
	_, caPEM, serverCert, _ := generateTestCAAndLeaf(t, "loopback.test")
	_, otherCAPEM, _, _ := generateTestCAAndLeaf(t, "loopback.test")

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
	srvCfg.SetSessionTicketKeys([][32]byte{{9, 8, 7, 6, 5, 4, 3, 2}})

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
				// Write 1 byte so TLS 1.3 NewSessionTicket is delivered before closing.
				_, _ = s.Write([]byte{0x55})
				var sink [16]byte
				_, _ = s.Read(sink[:])
			}(conn)
		}
	}()

	customCAProfile := &Config{
		ServerName:              "loopback.test",
		Certificate:             []*Certificate{{Usage: Certificate_AUTHORITY_VERIFY, Certificate: caPEM}},
		DisableSystemRoot:       true,
		EnableSessionResumption: true,
	}
	otherCAProfile := &Config{
		ServerName:              "loopback.test",
		Certificate:             []*Certificate{{Usage: Certificate_AUTHORITY_VERIFY, Certificate: otherCAPEM}},
		DisableSystemRoot:       true,
		EnableSessionResumption: true,
	}
	insecureProfile := &Config{
		ServerName:              "loopback.test",
		AllowInsecure:           true,
		EnableSessionResumption: true,
	}

	// Same trust policy gets the exact same persistent cache across GetTLSConfig calls.
	cfg1 := customCAProfile.GetTLSConfig()
	cfg2 := customCAProfile.GetTLSConfig()
	if cfg1.ClientSessionCache == nil || cfg1.ClientSessionCache != cfg2.ClientSessionCache {
		t.Fatal("expected repeated GetTLSConfig calls for the same custom-trust policy to reuse the same ClientSessionCache")
	}
	// Differing trust policies must get distinct caches (and never share globalSessionCache).
	cfgOther := otherCAProfile.GetTLSConfig()
	cfgInsecure := insecureProfile.GetTLSConfig()
	if cfgOther.ClientSessionCache == cfg1.ClientSessionCache {
		t.Fatal("different custom CA policies shared the same ClientSessionCache")
	}
	if cfgInsecure.ClientSessionCache == cfg1.ClientSessionCache || cfgInsecure.ClientSessionCache == globalSessionCache {
		t.Fatal("AllowInsecure policy shared a ClientSessionCache with verified trust policy")
	}

	dialUTLS := func(profile *Config) (bool, error) {
		raw, err := gonet.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		_ = raw.SetDeadline(time.Now().Add(3 * time.Second))

		uconn := UClient(raw, profile.GetTLSConfig(), &utls.HelloGolang).(*UConn)
		if err := uconn.Handshake(); err != nil {
			return false, err
		}
		var b [1]byte
		_, _ = uconn.Read(b[:])
		return uconn.ConnectionState().DidResume, nil
	}

	dialStdTLS := func(profile *Config) (bool, error) {
		raw, err := gonet.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		_ = raw.SetDeadline(time.Now().Add(3 * time.Second))

		conn := Client(raw, profile.GetTLSConfig()).(*Conn)
		if err := conn.Handshake(); err != nil {
			return false, err
		}
		var b [1]byte
		_, _ = conn.Read(b[:])
		return conn.ConnectionState().DidResume, nil
	}

	// Standard TLS: first dial warms policy cache, second fresh GetTLSConfig() dial resumes.
	if resumed, err := dialStdTLS(customCAProfile); err != nil || resumed {
		t.Fatalf("first std TLS custom-CA dial = (resumed=%v, err=%v), want (false, nil)", resumed, err)
	}
	if resumed, err := dialStdTLS(customCAProfile); err != nil || !resumed {
		t.Fatalf("second std TLS custom-CA dial = (resumed=%v, err=%v), want (true, nil)", resumed, err)
	}

	// uTLS: first dial warms policy uTLS cache, second fresh GetTLSConfig() dial resumes.
	resumed1, err := dialUTLS(customCAProfile)
	if err != nil {
		t.Fatalf("first uTLS custom-CA dial failed: %v", err)
	}
	if resumed1 {
		t.Fatal("expected first uTLS dial not to resume")
	}
	resumed2, err := dialUTLS(customCAProfile)
	if err != nil {
		t.Fatalf("second uTLS custom-CA dial failed: %v", err)
	}
	if !resumed2 {
		t.Fatal("expected second uTLS dial with same custom-trust profile to resume TLS session")
	}
	// A different policy (AllowInsecure) must NOT inherit the cached session from customCAProfile.
	resumedInsecure, err := dialUTLS(insecureProfile)
	if err != nil {
		t.Fatalf("AllowInsecure dial failed: %v", err)
	}
	if resumedInsecure {
		t.Fatal("AllowInsecure profile unexpectedly resumed a session from customCAProfile")
	}
}
