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
	records             IdleRecords
}

// Read also notes the end for WaitReadable (Elarni).
func (c *Conn) Read(b []byte) (int, error) { return c.records.Read(c.Conn, b) }

// WaitReadable implements what buf.SingleReader asks for before it takes a buffer (Elarni).
func (c *Conn) WaitReadable() { c.records.Wait(c.Conn, c.NetConn()) }

// ReleaseRecords is for a connection that is read past its TLS layer from now on (Elarni).
func (c *Conn) ReleaseRecords() { c.records.Release(c.Conn) }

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
	dropHandshake sync.Once
	records       IdleRecords
}

// Read also notes the end for WaitReadable (Elarni).
func (c *UConn) Read(b []byte) (int, error) { return c.records.Read(c.UConn, b) }

// WaitReadable implements what buf.SingleReader asks for before it takes a buffer (Elarni).
func (c *UConn) WaitReadable() { c.records.Wait(c.Conn, c.NetConn()) }

// ReleaseRecords is for a connection that is read past its TLS layer from now on (Elarni).
func (c *UConn) ReleaseRecords() { c.records.Release(c.Conn) }

var _ Interface = (*UConn)(nil)

// Chrome always closes the underlying transport directly without sending a close_notify.
func (c *UConn) Close() error {
	return c.NetConn().Close()
}

func (c *UConn) HandshakeContext(ctx context.Context) error {
	// https://github.com/chromium/chromium/blob/94dd3627e9794fa2ad276da86422cf61f5cd4578/net/socket/tls_stream_attempt.h#L36-L37
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := c.UConn.HandshakeContext(ctx); err != nil {
		return err
	}
	c.dropHandshake.Do(func() { DropHandshakeState(c.UConn) })
	return nil
}

// DropHandshakeState frees what uTLS built for the TLS 1.3 handshake of c: the hello, its extensions and the
// private keys of its shares, the post-quantum one above all. uTLS keeps them, 17 KB, as long as the connection
// is open (Elarni). A TLS 1.2 connection needs them: a browser's hello lets the server renegotiate once, and
// uTLS then sends that hello again. Call it once, after a handshake that succeeded.
func DropHandshakeState(c *utls.UConn) {
	// A handshake counts as complete a moment before uTLS writes its state for the last time; this call waits
	// for the lock that is held until then.
	if c.ConnectionState().Version != utls.VersionTLS13 {
		return
	}
	c.HandshakeState = utls.PubClientHandshakeState{}
	c.Extensions = nil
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
	// Chrome won't send ApplicationSettingsExtension for h1 request
	if slices.Equal(ALPN, []string{"http/1.1"}) {
		c.Extensions = slices.DeleteFunc(c.Extensions, func(extension utls.TLSExtension) bool {
			_, ok := extension.(*utls.ApplicationSettingsExtensionNew)
			return ok
		})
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

func UClient(c net.Conn, config *tls.Config, fingerprint *utls.ClientHelloID) net.Conn {
	utlsConn := utls.UClient(c, copyConfig(config), *fingerprint)
	return &UConn{UConn: utlsConn}
}

// ChromeClient completes a Chrome uTLS handshake and closes c on failure.
func ChromeClient(ctx context.Context, c net.Conn, config *tls.Config) (*UConn, error) {
	conn := UClient(c, config, &utls.HelloChrome_Auto).(*UConn)
	if err := conn.HandshakeContext(ctx); err != nil {
		c.Close()
		return nil, err
	}
	return conn, nil
}

func copyConfig(c *tls.Config) *utls.Config {
	config := &utls.Config{
		DynamicRecordSizingDisabled:    true,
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
	// uTLS presets overwrite MinVersion/MaxVersion inside SetTLSVers; enforce requested version/cipher policy
	// against the negotiated ConnectionState so presets cannot silently downgrade security policy, and
	// revalidate VerifyPeerCertificate on resumed handshakes because uTLS skips it on resumption.
	minVersion := c.MinVersion
	maxVersion := c.MaxVersion
	cipherSuites := slices.Clone(c.CipherSuites)
	verifyPeerCert := c.VerifyPeerCertificate
	if minVersion != 0 || maxVersion != 0 || len(cipherSuites) > 0 || verifyPeerCert != nil {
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
	// All of them must have X25519MLKEM768 before optional X25519, otherwise REALITY servers (since v26.9.9) will reject them
	"hellofirefox_148": &utls.HelloFirefox_148,
	"hellochrome_131":  &utls.HelloChrome_131,
	"hellochrome_133":  &utls.HelloChrome_133,
	"hellochrome_155":  &utls.HelloChrome_155,
	"hellosafari_26_3": &utls.HelloSafari_26_3,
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
	"hellofirefox_120":        &utls.HelloFirefox_120,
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
	"hellochrome_120":         &utls.HelloChrome_120,
	"helloios_auto":           &utls.HelloIOS_Auto,
	"helloios_11_1":           &utls.HelloIOS_11_1,
	"helloios_12_1":           &utls.HelloIOS_12_1,
	"helloios_13":             &utls.HelloIOS_13,
	"helloios_14":             &utls.HelloIOS_14,
	"helloandroid_11_okhttp":  &utls.HelloAndroid_11_OkHttp,
	"helloedge_85":            &utls.HelloEdge_85,
	"helloedge_106":           &utls.HelloEdge_106,
	"helloedge_auto":          &utls.HelloEdge_Auto,
	"hellosafari_16_0":        &utls.HelloSafari_16_0,
	"hellosafari_auto":        &utls.HelloSafari_Auto,
	"hello360_auto":           &utls.Hello360_Auto,
	"hello360_7_5":            &utls.Hello360_7_5,
	"hello360_11_0":           &utls.Hello360_11_0,
	"helloqq_auto":            &utls.HelloQQ_Auto,
	"helloqq_11_1":            &utls.HelloQQ_11_1,

	// Chrome betas
	"hellochrome_100_psk":              &utls.HelloChrome_100_PSK,
	"hellochrome_112_psk_shuf":         &utls.HelloChrome_112_PSK_Shuf,
	"hellochrome_114_padding_psk_shuf": &utls.HelloChrome_114_Padding_PSK_Shuf,
	"hellochrome_115_pq":               &utls.HelloChrome_115_PQ,
	"hellochrome_115_pq_psk":           &utls.HelloChrome_115_PQ_PSK,
	"hellochrome_120_pq":               &utls.HelloChrome_120_PQ,
}
