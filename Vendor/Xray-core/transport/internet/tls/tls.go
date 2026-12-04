package tls

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"math/big"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/utils"
)

type Interface interface {
	net.Conn
	HandshakeContext(ctx context.Context) error
	VerifyHostname(host string) error
	HandshakeContextServerName(ctx context.Context) string
	NegotiatedProtocol() string
}

var (
	_ buf.Writer = (*Conn)(nil)
	_ Interface  = (*Conn)(nil)
)

type Conn struct {
	*tls.Conn
	suppressCloseNotify atomic.Bool
}

const tlsCloseTimeout = 250 * time.Millisecond

// HandshakeTimeout is the budget of a client TLS, REALITY or HTTPUpgrade handshake once
// the TCP connect is done: XHTTP's setup budget. A variable so tests can shorten it.
var HandshakeTimeout = 16 * time.Second

func (c *Conn) SuppressCloseNotify() {
	c.suppressCloseNotify.Store(true)
}

func (c *Conn) Close() error {
	if c.suppressCloseNotify.Load() {
		return c.Conn.NetConn().Close()
	}
	timer := time.AfterFunc(tlsCloseTimeout, func() {
		c.Conn.NetConn().Close()
	})
	defer timer.Stop()
	return c.Conn.Close()
}

func (c *Conn) WriteMultiBuffer(mb buf.MultiBuffer) error {
	mb = buf.Compact(mb)
	mb, err := buf.WriteMultiBuffer(c, mb)
	buf.ReleaseMulti(mb)
	return err
}

func (c *Conn) HandshakeContextServerName(ctx context.Context) string {
	if err := c.HandshakeContext(ctx); err != nil {
		return ""
	}
	return c.ConnectionState().ServerName
}

func (c *Conn) NegotiatedProtocol() string {
	state := c.ConnectionState()
	return state.NegotiatedProtocol
}

// Client initiates a TLS client handshake on the given connection.
func Client(c net.Conn, config *tls.Config) net.Conn {
	tlsConn := tls.Client(c, config)
	return &Conn{Conn: tlsConn}
}

// Server initiates a TLS server handshake on the given connection.
func Server(c net.Conn, config *tls.Config) net.Conn {
	tlsConn := tls.Server(c, config)
	return &Conn{Conn: tlsConn}
}

type UConn struct {
	*utls.UConn
	suppressCloseNotify atomic.Bool

	policyErr             error
	minVersion            uint16
	maxVersion            uint16
	cipherSuites          []uint16
	needsRandomizedFilter bool
	filterMu              sync.Mutex
	filtered              bool
}

var _ Interface = (*UConn)(nil)

func (c *UConn) preparePolicy() error {
	if c.policyErr != nil {
		return c.policyErr
	}
	if !c.needsRandomizedFilter {
		return nil
	}
	c.filterMu.Lock()
	defer c.filterMu.Unlock()
	if c.filtered {
		return nil
	}
	if err := c.UConn.BuildHandshakeStateWithoutSession(); err != nil {
		return err
	}
	lo, hi, err := effectiveTLSVersionRange(c.minVersion, c.maxVersion)
	if err != nil {
		return err
	}
	c.Extensions = filterUTLSExtensionsForPolicy(c.Extensions, lo, hi)
	filteredSuites, err := filterUTLSCipherSuitesForPolicy(c.HandshakeState.Hello.CipherSuites, lo, hi, c.cipherSuites)
	if err != nil {
		return err
	}
	c.HandshakeState.Hello.CipherSuites = filteredSuites
	if err := c.UConn.SetTLSVers(lo, hi, c.Extensions); err != nil {
		return err
	}
	c.filtered = true
	return nil
}

func (c *UConn) Handshake() error {
	return c.HandshakeContext(context.Background())
}

func (c *UConn) HandshakeContext(ctx context.Context) error {
	if err := c.preparePolicy(); err != nil {
		return err
	}
	return c.UConn.HandshakeContext(ctx)
}

func (c *UConn) Read(b []byte) (int, error) {
	if err := c.preparePolicy(); err != nil {
		return 0, err
	}
	return c.UConn.Read(b)
}

func (c *UConn) Write(b []byte) (int, error) {
	if err := c.preparePolicy(); err != nil {
		return 0, err
	}
	return c.UConn.Write(b)
}

func (c *UConn) SuppressCloseNotify() {
	c.suppressCloseNotify.Store(true)
}

func (c *UConn) Close() error {
	if c.suppressCloseNotify.Load() {
		return c.Conn.NetConn().Close()
	}
	timer := time.AfterFunc(tlsCloseTimeout, func() {
		c.Conn.NetConn().Close()
	})
	defer timer.Stop()
	return c.Conn.Close()
}

// WriteMultiBuffer packs small buffers into full ones first, as Conn does: each Write is a TLS record and a syscall.
func (c *UConn) WriteMultiBuffer(mb buf.MultiBuffer) error {
	mb = buf.Compact(mb)
	mb, err := buf.WriteMultiBuffer(c, mb)
	buf.ReleaseMulti(mb)
	return err
}

func (c *UConn) HandshakeContextServerName(ctx context.Context) string {
	if err := c.HandshakeContext(ctx); err != nil {
		return ""
	}
	return c.ConnectionState().ServerName
}

// WebsocketHandshakeContext basically calls UConn.Handshake inside it but it will try
// to build outer ALPN to `http/1.1` or `h2 http/1.1` (if manually specified for camouflage)
func (c *UConn) WebsocketHandshakeContext(ctx context.Context) error {
	if err := c.preparePolicy(); err != nil {
		return err
	}
	configField := utils.AccessField[*utls.Config](c, "config")
	if configField == nil || *configField == nil {
		return errors.New("failed to access uTLS config")
	}
	config := *configField
	ALPN := slices.Clone(config.NextProtos)
	// set other kinds of ALPN to http/1.1
	if !slices.Equal(ALPN, []string{"h2", "http/1.1"}) {
		ALPN = []string{"http/1.1"}
	}
	// Build the handshake state. This will apply every variable of the TLS of the
	// fingerprint in the UConn
	if err := c.BuildHandshakeState(); err != nil {
		return err
	}
	// Do not modify outer ALPN if ECH is used
	// Outer ALPN will be h2,http/1.1, and real http/1.1 in config will be hidden in ECH
	if config.EncryptedClientHelloConfigList != nil {
		config.NextProtos = []string{"http/1.1"}
		return c.HandshakeContext(ctx)
	}
	// Iterate over extensions and check for utls.ALPNExtension
	hasALPNExtension := false
	for _, extension := range c.Extensions {
		if alpn, ok := extension.(*utls.ALPNExtension); ok {
			hasALPNExtension = true
			alpn.AlpnProtocols = ALPN
			break
		}
	}
	if !hasALPNExtension { // Append extension if doesn't exists
		c.Extensions = append(c.Extensions, &utls.ALPNExtension{AlpnProtocols: ALPN})
	}
	// Rebuild the client hello and do the handshake
	if err := c.BuildHandshakeState(); err != nil {
		return err
	}
	return c.HandshakeContext(ctx)
}

func (c *UConn) NegotiatedProtocol() string {
	state := c.ConnectionState()
	return state.NegotiatedProtocol
}

var globalUTLSSessionCache = utls.NewLRUClientSessionCache(128)

func convertUTLSConnectionState(s utls.ConnectionState) tls.ConnectionState {
	var state tls.ConnectionState
	state.HandshakeComplete = s.HandshakeComplete
	state.Version = s.Version
	state.NegotiatedProtocol = s.NegotiatedProtocol
	state.DidResume = s.DidResume
	state.ServerName = s.ServerName
	state.CipherSuite = s.CipherSuite
	state.PeerCertificates = s.PeerCertificates
	state.VerifiedChains = s.VerifiedChains
	state.SignedCertificateTimestamps = s.SignedCertificateTimestamps
	state.OCSPResponse = s.OCSPResponse
	state.TLSUnique = s.TLSUnique
	state.ECHAccepted = s.ECHAccepted
	return state
}

func (c *UConn) ConnectionState() tls.ConnectionState {
	return convertUTLSConnectionState(c.UConn.ConnectionState())
}

func isUTLSGREASE(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}

func isTLS13CipherSuite(v uint16) bool {
	return v >= 0x1301 && v <= 0x1305
}

func effectiveTLSVersionRange(minV, maxV uint16) (uint16, uint16, error) {
	lo := minV
	if lo == 0 {
		lo = tls.VersionTLS10
	}
	hi := maxV
	if hi == 0 {
		hi = tls.VersionTLS13
	}
	if lo < tls.VersionTLS10 {
		lo = tls.VersionTLS10
	}
	if hi > tls.VersionTLS13 {
		hi = tls.VersionTLS13
	}
	if lo > hi {
		return 0, 0, errors.New("tls: configured minVersion exceeds maxVersion")
	}
	return lo, hi, nil
}

func allowedTLSVersionsDesc(lo, hi uint16) []uint16 {
	all := []uint16{tls.VersionTLS13, tls.VersionTLS12, tls.VersionTLS11, tls.VersionTLS10}
	out := make([]uint16, 0, len(all))
	for _, v := range all {
		if v >= lo && v <= hi {
			out = append(out, v)
		}
	}
	return out
}

func filterUTLSExtensionsForPolicy(exts []utls.TLSExtension, lo, hi uint16) []utls.TLSExtension {
	out := make([]utls.TLSExtension, 0, len(exts))
	hasSupportedVersions := false
	for _, ext := range exts {
		if hi < tls.VersionTLS13 {
			switch ext.(type) {
			case *utls.KeyShareExtension, *utls.PSKKeyExchangeModesExtension, utls.PreSharedKeyExtension:
				continue
			}
		}
		if sv, ok := ext.(*utls.SupportedVersionsExtension); ok {
			hasSupportedVersions = true
			filtered := make([]uint16, 0, len(sv.Versions))
			realCount := 0
			for _, v := range sv.Versions {
				if isUTLSGREASE(v) {
					filtered = append(filtered, v)
					continue
				}
				if v >= lo && v <= hi {
					filtered = append(filtered, v)
					realCount++
				}
			}
			if realCount == 0 {
				filtered = append(filtered, allowedTLSVersionsDesc(lo, hi)...)
			}
			sv.Versions = filtered
		}
		out = append(out, ext)
	}
	if !hasSupportedVersions && hi >= tls.VersionTLS13 {
		out = append(out, &utls.SupportedVersionsExtension{Versions: allowedTLSVersionsDesc(lo, hi)})
	}
	return out
}

func filterUTLSCipherSuitesForPolicy(suites []uint16, lo, hi uint16, allowedSuites []uint16) ([]uint16, error) {
	out := make([]uint16, 0, len(suites)+len(allowedSuites))
	realTLS12 := 0
	realTotal := 0
	for _, s := range suites {
		if isUTLSGREASE(s) {
			out = append(out, s)
			continue
		}
		if isTLS13CipherSuite(s) {
			if hi >= tls.VersionTLS13 {
				out = append(out, s)
				realTotal++
			}
			continue
		}
		if lo >= tls.VersionTLS13 {
			continue
		}
		if len(allowedSuites) > 0 && !slices.Contains(allowedSuites, s) {
			continue
		}
		out = append(out, s)
		realTLS12++
		realTotal++
	}
	if lo < tls.VersionTLS13 && len(allowedSuites) > 0 && realTLS12 == 0 {
		for _, s := range allowedSuites {
			if !isTLS13CipherSuite(s) && !slices.Contains(out, s) {
				out = append(out, s)
				realTLS12++
				realTotal++
			}
		}
	}
	if realTotal == 0 {
		return nil, errors.New("tls: no cipher suites remain after applying configured policy")
	}
	return out, nil
}

func newUTLSClientConn(c net.Conn, config *tls.Config, fingerprint utls.ClientHelloID) (*utls.UConn, bool, error) {
	ucfg := copyConfig(config)
	hasPolicy := config != nil && (config.MinVersion != 0 || config.MaxVersion != 0 || len(config.CipherSuites) > 0)
	if !hasPolicy || fingerprint == utls.HelloGolang || fingerprint == utls.HelloCustom {
		return utls.UClient(c, ucfg, fingerprint), false, nil
	}
	lo, hi, err := effectiveTLSVersionRange(config.MinVersion, config.MaxVersion)
	if err != nil {
		return utls.UClient(c, ucfg, fingerprint), false, err
	}
	spec, err := utls.UTLSIdToSpec(fingerprint)
	if err != nil {
		// Randomized presets do not have a static spec; filter after BuildHandshakeStateWithoutSession.
		return utls.UClient(c, ucfg, fingerprint), true, nil
	}
	spec.TLSVersMin = lo
	spec.TLSVersMax = hi
	spec.Extensions = filterUTLSExtensionsForPolicy(spec.Extensions, lo, hi)
	spec.CipherSuites, err = filterUTLSCipherSuitesForPolicy(spec.CipherSuites, lo, hi, config.CipherSuites)
	if err != nil {
		return utls.UClient(c, ucfg, fingerprint), false, err
	}
	ucfg.PreferSkipResumptionOnNilExtension = true
	utlsConn := utls.UClient(c, ucfg, utls.HelloCustom)
	if err := utlsConn.ApplyPreset(&spec); err != nil {
		return utlsConn, false, err
	}
	return utlsConn, false, nil
}

func UClient(c net.Conn, config *tls.Config, fingerprint *utls.ClientHelloID) net.Conn {
	utlsConn, needsRandFilter, policyErr := newUTLSClientConn(c, config, *fingerprint)
	uc := &UConn{
		UConn:                 utlsConn,
		policyErr:             policyErr,
		needsRandomizedFilter: needsRandFilter,
	}
	if config != nil {
		uc.minVersion = config.MinVersion
		uc.maxVersion = config.MaxVersion
		uc.cipherSuites = slices.Clone(config.CipherSuites)
	}
	return uc
}

func GeneraticUClient(c net.Conn, config *tls.Config) *utls.UConn {
	utlsConn, _, _ := newUTLSClientConn(c, config, utls.HelloChrome_Auto)
	return utlsConn
}

func copyConfig(c *tls.Config) *utls.Config {
	config := &utls.Config{
		Rand:                           c.Rand,
		RootCAs:                        c.RootCAs,
		ServerName:                     c.ServerName,
		InsecureSkipVerify:             c.InsecureSkipVerify,
		VerifyPeerCertificate:          c.VerifyPeerCertificate,
		KeyLogWriter:                   c.KeyLogWriter,
		EncryptedClientHelloConfigList: c.EncryptedClientHelloConfigList,
		NextProtos:                     c.NextProtos,
		MinVersion:                     c.MinVersion,
		MaxVersion:                     c.MaxVersion,
		SessionTicketsDisabled:         c.SessionTicketsDisabled,
		CipherSuites:                   slices.Clone(c.CipherSuites),
	}
	if !c.SessionTicketsDisabled && c.ClientSessionCache != nil {
		switch cache := c.ClientSessionCache.(type) {
		case *policySessionCache:
			config.ClientSessionCache = cache.utlsCache
		default:
			if c.ClientSessionCache == globalSessionCache && !c.InsecureSkipVerify {
				config.ClientSessionCache = globalUTLSSessionCache
			} else {
				// Isolate non-global / custom-auth session caches so tickets never cross policies.
				config.ClientSessionCache = utls.NewLRUClientSessionCache(64)
			}
		}
	}
	if len(c.CurvePreferences) > 0 {
		curves := make([]utls.CurveID, len(c.CurvePreferences))
		for i, curve := range c.CurvePreferences {
			curves[i] = utls.CurveID(curve)
		}
		config.CurvePreferences = curves
	}
	if c.EncryptedClientHelloRejectionVerify != nil {
		verifyECH := c.EncryptedClientHelloRejectionVerify
		config.EncryptedClientHelloRejectionVerify = func(cs utls.ConnectionState) error {
			return verifyECH(convertUTLSConnectionState(cs))
		}
	}
	// uTLS presets overwrite MinVersion/MaxVersion inside SetTLSVers; enforce requested version/cipher policy
	// against the negotiated ConnectionState so presets cannot silently downgrade security policy, and
	// revalidate VerifyPeerCertificate on resumed handshakes because uTLS skips it on resumption.
	minVersion := c.MinVersion
	maxVersion := c.MaxVersion
	cipherSuites := slices.Clone(c.CipherSuites)
	origVerifyConn := c.VerifyConnection
	verifyPeerCert := c.VerifyPeerCertificate
	if minVersion != 0 || maxVersion != 0 || len(cipherSuites) > 0 || origVerifyConn != nil || verifyPeerCert != nil {
		config.VerifyConnection = func(cs utls.ConnectionState) error {
			if minVersion != 0 && cs.Version < minVersion {
				return errors.New("tls: negotiated version below configured minVersion")
			}
			if maxVersion != 0 && cs.Version > maxVersion {
				return errors.New("tls: negotiated version above configured maxVersion")
			}
			if len(cipherSuites) > 0 && cs.Version < tls.VersionTLS13 && !slices.Contains(cipherSuites, cs.CipherSuite) {
				return errors.New("tls: negotiated cipher suite not in configured cipherSuites")
			}
			if cs.DidResume && verifyPeerCert != nil {
				rawCerts := make([][]byte, len(cs.PeerCertificates))
				for i, cert := range cs.PeerCertificates {
					rawCerts[i] = cert.Raw
				}
				if err := verifyPeerCert(rawCerts, cs.VerifiedChains); err != nil {
					return err
				}
			}
			if origVerifyConn != nil {
				return origVerifyConn(convertUTLSConnectionState(cs))
			}
			return nil
		}
	}
	if c.GetClientCertificate != nil {
		config.GetClientCertificate = func(info *utls.CertificateRequestInfo) (*utls.Certificate, error) {
			schemes := make([]tls.SignatureScheme, len(info.SignatureSchemes))
			for i, s := range info.SignatureSchemes {
				schemes[i] = tls.SignatureScheme(s)
			}
			cert, err := c.GetClientCertificate(&tls.CertificateRequestInfo{
				AcceptableCAs:    info.AcceptableCAs,
				SignatureSchemes: schemes,
				Version:          info.Version,
			})
			if err != nil || cert == nil {
				return &utls.Certificate{}, err
			}
			return &utls.Certificate{Certificate: cert.Certificate, PrivateKey: cert.PrivateKey, Leaf: cert.Leaf}, nil
		}
	}
	return config
}

// HasMLKEMKeyShare reports whether the first ClientHello of id carries an
// X25519MLKEM768 key share. Randomized hellos have no fixed spec and report false.
func HasMLKEMKeyShare(id *utls.ClientHelloID) bool {
	spec, err := utls.UTLSIdToSpec(*id)
	if err != nil {
		return false
	}
	for _, ext := range spec.Extensions {
		if keyShare, ok := ext.(*utls.KeyShareExtension); ok {
			for _, share := range keyShare.KeyShares {
				if share.Group == utls.X25519MLKEM768 {
					return true
				}
			}
		}
	}
	return false
}

// randomFingerprint picks a modern hello that REALITY servers since Xray 26.9.8 accept.
func randomFingerprint() *utls.ClientHelloID {
	var pool []*utls.ClientHelloID
	for _, v := range ModernFingerprints {
		if HasMLKEMKeyShare(v) {
			pool = append(pool, v)
		}
	}
	bigInt, _ := rand.Int(rand.Reader, big.NewInt(int64(len(pool))))
	return pool[bigInt.Int64()]
}

func init() {
	PresetFingerprints["random"] = randomFingerprint()
	weights := utls.DefaultWeights
	weights.TLSVersMax_Set_VersionTLS13 = 1
	weights.FirstKeyShare_Set_CurveP256 = 0
	randomized := utls.HelloRandomizedALPN
	randomized.Seed, _ = utls.NewPRNGSeed()
	randomized.Weights = &weights
	randomizednoalpn := utls.HelloRandomizedNoALPN
	randomizednoalpn.Seed, _ = utls.NewPRNGSeed()
	randomizednoalpn.Weights = &weights
	PresetFingerprints["randomized"] = &randomized
	PresetFingerprints["randomizednoalpn"] = &randomizednoalpn
}

func GetFingerprint(name string) (fingerprint *utls.ClientHelloID) {
	if name == "" {
		return &utls.HelloChrome_Auto
	}
	if fingerprint = PresetFingerprints[name]; fingerprint != nil {
		return
	}
	if fingerprint = ModernFingerprints[name]; fingerprint != nil {
		return
	}
	if fingerprint = OtherFingerprints[name]; fingerprint != nil {
		return
	}
	return
}

var PresetFingerprints = map[string]*utls.ClientHelloID{
	// Recommended preset options in GUI clients
	"chrome":           &utls.HelloChrome_Auto,
	"firefox":          &utls.HelloFirefox_Auto,
	"safari":           &utls.HelloSafari_Auto,
	"ios":              &utls.HelloIOS_Auto,
	"android":          &utls.HelloAndroid_11_OkHttp,
	"edge":             &utls.HelloEdge_Auto,
	"360":              &utls.Hello360_Auto,
	"qq":               &utls.HelloQQ_Auto,
	"random":           nil,
	"randomized":       nil,
	"randomizednoalpn": nil,
	"unsafe":           nil,
}

var ModernFingerprints = map[string]*utls.ClientHelloID{
	// One of these will be chosen as `random` at startup
	"hellofirefox_120": &utls.HelloFirefox_120,
	"hellofirefox_148": &utls.HelloFirefox_148,
	"hellochrome_120":  &utls.HelloChrome_120,
	"hellochrome_131":  &utls.HelloChrome_131,
	"hellochrome_133":  &utls.HelloChrome_133,
	"hellochrome_155":  &utls.HelloChrome_155,
	"helloios_13":      &utls.HelloIOS_13,
	"helloios_14":      &utls.HelloIOS_14,
	"helloedge_106":    &utls.HelloEdge_106,
	"hellosafari_26_3": &utls.HelloSafari_26_3,
	"hello360_11_0":    &utls.Hello360_11_0,
	"helloqq_11_1":     &utls.HelloQQ_11_1,
}

var OtherFingerprints = map[string]*utls.ClientHelloID{
	// Golang, randomized, auto, and fingerprints that are too old
	"hellogolang":             &utls.HelloGolang,
	"hellorandomized":         &utls.HelloRandomized,
	"hellorandomizedalpn":     &utls.HelloRandomizedALPN,
	"hellorandomizednoalpn":   &utls.HelloRandomizedNoALPN,
	"hellofirefox_auto":       &utls.HelloFirefox_Auto,
	"hellofirefox_55":         &utls.HelloFirefox_55,
	"hellofirefox_56":         &utls.HelloFirefox_56,
	"hellofirefox_63":         &utls.HelloFirefox_63,
	"hellofirefox_65":         &utls.HelloFirefox_65,
	"hellofirefox_99":         &utls.HelloFirefox_99,
	"hellofirefox_102":        &utls.HelloFirefox_102,
	"hellofirefox_105":        &utls.HelloFirefox_105,
	"hellochrome_auto":        &utls.HelloChrome_Auto,
	"hellochrome_58":          &utls.HelloChrome_58,
	"hellochrome_62":          &utls.HelloChrome_62,
	"hellochrome_70":          &utls.HelloChrome_70,
	"hellochrome_72":          &utls.HelloChrome_72,
	"hellochrome_83":          &utls.HelloChrome_83,
	"hellochrome_87":          &utls.HelloChrome_87,
	"hellochrome_96":          &utls.HelloChrome_96,
	"hellochrome_100":         &utls.HelloChrome_100,
	"hellochrome_102":         &utls.HelloChrome_102,
	"hellochrome_106_shuffle": &utls.HelloChrome_106_Shuffle,
	"helloios_auto":           &utls.HelloIOS_Auto,
	"helloios_11_1":           &utls.HelloIOS_11_1,
	"helloios_12_1":           &utls.HelloIOS_12_1,
	"helloandroid_11_okhttp":  &utls.HelloAndroid_11_OkHttp,
	"helloedge_85":            &utls.HelloEdge_85,
	"helloedge_auto":          &utls.HelloEdge_Auto,
	"hellosafari_16_0":        &utls.HelloSafari_16_0,
	"hellosafari_auto":        &utls.HelloSafari_Auto,
	"hello360_auto":           &utls.Hello360_Auto,
	"hello360_7_5":            &utls.Hello360_7_5,
	"helloqq_auto":            &utls.HelloQQ_Auto,

	// Chrome betas
	"hellochrome_100_psk":              &utls.HelloChrome_100_PSK,
	"hellochrome_112_psk_shuf":         &utls.HelloChrome_112_PSK_Shuf,
	"hellochrome_114_padding_psk_shuf": &utls.HelloChrome_114_Padding_PSK_Shuf,
	"hellochrome_115_pq":               &utls.HelloChrome_115_PQ,
	"hellochrome_115_pq_psk":           &utls.HelloChrome_115_PQ_PSK,
	"hellochrome_120_pq":               &utls.HelloChrome_120_PQ,
}
