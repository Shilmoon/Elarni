package reality

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	gotls "crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	utls "github.com/refraction-networking/utls"
	"github.com/xtls/reality"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/crypto"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/http2"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/probe"
	"github.com/xtls/xray-core/common/utils"
	"github.com/xtls/xray-core/common/version"
	"github.com/xtls/xray-core/transport/internet/tls"
)

type Conn struct {
	*reality.Conn
	suppressCloseNotify atomic.Bool
}

func (c *Conn) SuppressCloseNotify() {
	c.suppressCloseNotify.Store(true)
}

func (c *Conn) Close() error {
	if c.suppressCloseNotify.Load() {
		return c.Conn.NetConn().Close()
	}
	return c.Conn.Close()
}

func (c *Conn) HandshakeAddress() net.Address {
	if err := c.Handshake(); err != nil {
		return nil
	}
	state := c.ConnectionState()
	if state.ServerName == "" {
		return nil
	}
	return net.ParseAddress(state.ServerName)
}

func Server(ctx context.Context, c net.Conn, config *reality.Config) (net.Conn, error) {
	realityConn, err := reality.Server(ctx, c, config)
	return &Conn{Conn: realityConn}, err
}

type UConn struct {
	*utls.UConn
	Config     *Config
	ServerName string
	AuthKey    []byte
	Verified   bool
	records    tls.IdleRecords
}

// Read also notes the end for WaitReadable (Elarni).
func (c *UConn) Read(b []byte) (int, error) { return c.records.Read(c.UConn, b) }

// WaitReadable implements what buf.SingleReader asks for before it takes a buffer (Elarni).
func (c *UConn) WaitReadable() { c.records.Wait(c.Conn, c.NetConn()) }

// ReleaseRecords is for a connection that is read past its TLS layer from now on (Elarni).
func (c *UConn) ReleaseRecords() { c.records.Release(c.Conn) }

func (c *UConn) Close() error {
	return c.NetConn().Close()
}

// WriteMultiBuffer packs small buffers (XUDP frames, one per datagram) into full ones first, as tls.Conn does:
// each Write is a TLS record and a syscall.
func (c *UConn) WriteMultiBuffer(mb buf.MultiBuffer) error {
	mb = buf.Compact(mb)
	mb, err := buf.WriteMultiBuffer(c, mb)
	buf.ReleaseMulti(mb)
	return err
}

func (c *UConn) HandshakeAddress() net.Address {
	if err := c.Handshake(); err != nil {
		return nil
	}
	state := c.ConnectionState()
	if state.ServerName == "" {
		return nil
	}
	return net.ParseAddress(state.ServerName)
}

func (c *UConn) VerifyPeerCertificate(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
	if c.Config.Show {
		localAddr := c.LocalAddr().String()
		fmt.Printf("REALITY localAddr: %v\tis using X25519MLKEM768 for TLS' communication: %v\n", localAddr, c.HandshakeState.ServerHello.ServerShare.Group == utls.X25519MLKEM768)
		fmt.Printf("REALITY localAddr: %v\tis using ML-DSA-65 for cert's extra verification: %v\n", localAddr, len(c.Config.Mldsa65Verify) > 0)
	}
	p, _ := reflect.TypeOf(c.Conn).Elem().FieldByName("peerCertificates")
	certs := *(*([]*x509.Certificate))(unsafe.Pointer(uintptr(unsafe.Pointer(c.Conn)) + p.Offset))
	if pub, ok := certs[0].PublicKey.(ed25519.PublicKey); ok {
		h := hmac.New(sha512.New, c.AuthKey)
		h.Write(pub)
		if bytes.Equal(h.Sum(nil), certs[0].Signature) {
			if len(c.Config.Mldsa65Verify) > 0 {
				if len(certs[0].Extensions) > 0 {
					h.Write(c.HandshakeState.Hello.Raw)
					h.Write(c.HandshakeState.ServerHello.Raw)
					verify, _ := mldsa.NewPublicKey(mldsa.MLDSA65(), c.Config.Mldsa65Verify)
					if mldsa.Verify(verify, h.Sum(nil), certs[0].Extensions[0].Value, nil) == nil {
						c.Verified = true
						return nil
					}
				}
			} else {
				c.Verified = true
				return nil
			}
		}
	}
	opts := x509.VerifyOptions{
		DNSName:       c.ServerName,
		Intermediates: x509.NewCertPool(),
	}
	for _, cert := range certs[1:] {
		opts.Intermediates.AddCert(cert)
	}
	if _, err := certs[0].Verify(opts); err != nil {
		return err
	}
	return nil
}

// realityFingerprint swaps a hello without an X25519MLKEM768 key share for the
// nearest modern one: REALITY servers since Xray 26.9.8 hand such hellos to the
// cover target (XTLS/Xray-core#7259). Go hellos have no fixed spec.
func realityFingerprint(name string) *utls.ClientHelloID {
	fingerprint := tls.GetFingerprint(name)
	if fingerprint == nil {
		return nil
	}
	switch fingerprint.Client {
	case utls.HelloRandomized.Client, utls.HelloRandomizedALPN.Client, utls.HelloRandomizedNoALPN.Client:
		// Elarni: a randomized hello carries the share only half the time, for the whole process with
		// a preset's seed and for each connection without one, so about half the app starts could not
		// connect. It takes the hello that "random" chose, which always has the share.
		return tls.GetFingerprint("random")
	}
	if tls.HasMLKEMKeyShare(fingerprint) {
		return fingerprint
	}
	switch fingerprint.Client {
	case utls.HelloGolang.Client:
		return fingerprint
	case utls.HelloFirefox_Auto.Client:
		return &utls.HelloFirefox_Auto
	case utls.HelloSafari_Auto.Client, utls.HelloIOS_Auto.Client:
		return &utls.HelloSafari_Auto
	}
	return &utls.HelloChrome_Auto
}

// randomizedFingerprint tells whether the fingerprint name is a randomized one, which realityFingerprint
// swaps, and whether that one sends no ALPN (Elarni)
func randomizedFingerprint(name string) (randomized, noALPN bool) {
	fingerprint := tls.GetFingerprint(name)
	if fingerprint == nil {
		return false, false
	}
	switch fingerprint.Client {
	case utls.HelloRandomized.Client, utls.HelloRandomizedALPN.Client:
		return true, false
	case utls.HelloRandomizedNoALPN.Client:
		return true, true
	}
	return false, false
}

// loggedSwaps are the randomized fingerprint names whose swap UClient has logged: once for each (Elarni)
var loggedSwaps sync.Map

// realityUConn is the uTLS client of UClient over c for the fingerprint name, with its hello built: the hello
// of realityFingerprint, which for a randomized fingerprint that sends no ALPN sends none either (Elarni)
func realityUConn(c net.Conn, config *utls.Config, name string) (*utls.UConn, error) {
	fingerprint := realityFingerprint(name)
	if fingerprint == nil {
		return nil, errors.New("REALITY: failed to get fingerprint")
	}
	var uConn *utls.UConn
	if _, noALPN := randomizedFingerprint(name); noALPN {
		spec, err := utls.UTLSIdToSpec(*fingerprint)
		if err != nil {
			return nil, errors.New("REALITY: failed to get fingerprint").Base(err)
		}
		// ALPS carries settings for the protocol that ALPN agreed on, so it goes too
		spec.Extensions = slices.DeleteFunc(spec.Extensions, func(extension utls.TLSExtension) bool {
			switch extension.(type) {
			case *utls.ALPNExtension, *utls.ApplicationSettingsExtension, *utls.ApplicationSettingsExtensionNew:
				return true
			}
			return false
		})
		uConn = utls.UClient(c, config, utls.HelloCustom)
		if err := uConn.ApplyPreset(&spec); err != nil {
			return nil, errors.New("REALITY: failed to apply fingerprint").Base(err)
		}
	} else {
		uConn = utls.UClient(c, config, *fingerprint)
	}
	if err := uConn.BuildHandshakeState(); err != nil {
		return nil, errors.New("REALITY: failed to build the hello").Base(err)
	}
	return uConn, nil
}

// realityKey is the private key of the X25519 share that a REALITY server reads the hello's auth key from:
// the X25519 share of its own, else the X25519 half of X25519MLKEM768. Elarni: uTLS keeps the key of the
// first classical share in Ecdhe and the others in AdditionalEcdhe, so Ecdhe is P-256 for a hello whose
// first classical share is P-256
func realityKey(keys *utls.KeySharePrivateKeys) *ecdh.PrivateKey {
	if keys == nil {
		return nil
	}
	for _, key := range append([]*ecdh.PrivateKey{keys.Ecdhe}, keys.AdditionalEcdhe...) {
		if key != nil && key.Curve() == ecdh.X25519() {
			return key
		}
	}
	if keys.MlkemEcdhe != nil && keys.MlkemEcdhe.Curve() == ecdh.X25519() {
		return keys.MlkemEcdhe
	}
	return nil
}

func UClient(c net.Conn, config *Config, ctx context.Context, dest net.Destination) (_ net.Conn, err error) {
	// Elarni: callers drop c when this fails, so release it here unless a crawl keeps it.
	keep := false
	defer func() {
		if err != nil && !keep {
			c.Close()
		}
	}()
	localAddr := c.LocalAddr().String()
	uConn := &UConn{
		Config: config,
	}
	utlsConfig := &utls.Config{
		DynamicRecordSizingDisabled: true,
		VerifyPeerCertificate:       uConn.VerifyPeerCertificate,
		ServerName:                  config.ServerName,
		InsecureSkipVerify:          true,
		SessionTicketsDisabled:      true,
		KeyLogWriter:                KeyLogWriterFromConfig(config),
	}
	if utlsConfig.ServerName == "" {
		utlsConfig.ServerName = dest.Address.String()
	}
	uConn.ServerName = utlsConfig.ServerName
	if uConn.UConn, err = realityUConn(c, utlsConfig, config.Fingerprint); err != nil {
		return nil, err
	}
	if randomized, noALPN := randomizedFingerprint(config.Fingerprint); randomized {
		if _, logged := loggedSwaps.LoadOrStore(config.Fingerprint, true); !logged {
			without := ""
			if noALPN {
				without = " without ALPN"
			}
			errors.LogWarning(ctx, "REALITY: the randomized fingerprint ", config.Fingerprint, " sends the hello of \"random\", ",
				realityFingerprint(config.Fingerprint).Str(), without, ": a randomized hello lacks the X25519MLKEM768 key share that REALITY servers need half of the time")
		}
	}
	{
		hello := uConn.HandshakeState.Hello
		hello.SessionId = make([]byte, 32)
		copy(hello.Raw[39:], hello.SessionId) // the fixed location of `Session ID`
		hello.SessionId[0] = version.Major
		hello.SessionId[1] = version.Minor
		hello.SessionId[2] = version.Patch
		hello.SessionId[3] = 0 // reserved
		binary.BigEndian.PutUint32(hello.SessionId[4:], uint32(time.Now().Unix()))
		copy(hello.SessionId[8:], config.ShortId)
		if config.Show {
			fmt.Printf("REALITY localAddr: %v\thello.SessionId[:16]: %v\n", localAddr, hello.SessionId[:16])
		}
		publicKey, err := ecdh.X25519().NewPublicKey(config.PublicKey)
		if err != nil {
			return nil, errors.New("REALITY: nil publicKey").Base(err)
		}
		ecdhe := realityKey(uConn.HandshakeState.State13.KeyShareKeys)
		if ecdhe == nil {
			return nil, errors.New("Current fingerprint ", uConn.ClientHelloID.Client, uConn.ClientHelloID.Version, " does not support TLS 1.3 with an X25519 key share, REALITY handshake cannot establish.")
		}
		if uConn.AuthKey, err = ecdhe.ECDH(publicKey); err != nil {
			return nil, errors.New("REALITY: nil sharedKey").Base(err)
		}
		if uConn.AuthKey, err = hkdf.Key(sha256.New, uConn.AuthKey, hello.Random[:20], "REALITY", 32); err != nil {
			return nil, errors.New("REALITY: nil authKey").Base(err)
		}
		aead := crypto.NewAesGcm(uConn.AuthKey)
		if config.Show {
			fmt.Printf("REALITY localAddr: %v\tuConn.AuthKey[:16]: %v\tAEAD: %T\n", localAddr, uConn.AuthKey[:16], aead)
		}
		aead.Seal(hello.SessionId[:0], hello.Random[20:], hello.SessionId[:16], hello.Raw)
		copy(hello.Raw[39:], hello.SessionId)
	}
	handshakeCtx, cancel := context.WithTimeout(ctx, tls.HandshakeTimeout)
	handshakeErr := uConn.HandshakeContext(handshakeCtx)
	cancel()
	verified := uConn.Verified
	probe.Record(ctx, probe.Event{Stage: "reality_handshake_done", Code: probe.Code(handshakeErr), Verified: &verified})
	if handshakeErr != nil {
		return nil, handshakeErr
	}
	if config.Show {
		fmt.Printf("REALITY localAddr: %v\tuConn.Verified: %v\n", localAddr, uConn.Verified)
	}
	if !uConn.Verified {
		errors.LogError(ctx, "REALITY: received real certificate (potential MITM or redirection)")
		keep = true
		spider(uConn, uConn.ServerName, config, localAddr)
		if returnDelay := spiderYRange(config.SpiderY, 8, 9, maxSpiderReturnDelayMs); returnDelay > 0 {
			timer := time.NewTimer(time.Duration(returnDelay) * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
			case <-timer.C:
			}
		}
		return nil, errors.New("REALITY: processed invalid connection")
	}
	tls.DropHandshakeState(uConn.UConn) // read last by VerifyPeerCertificate
	return uConn, nil
}

const (
	maxSpiderBodyBytes      = 1 << 20 // 1 MiB
	maxSpiderPaddingBytes   = 1024
	maxSpiderConcurrency    = 8
	maxSpiderRequestsPerJob = 8
	maxSpiderIntervalMs     = 5000
	maxSpiderReturnDelayMs  = 5000
)

var (
	spiderRequestTimeout  = 10 * time.Second
	spiderTotalTimeout    = 15 * time.Second
	spiderIdleConnTimeout = 30 * time.Second
)

func spiderYRange(spiderY []int64, loIdx, hiIdx int, maxVal int64) int64 {
	if len(spiderY) <= loIdx || len(spiderY) <= hiIdx {
		return 0
	}
	lo, hi := spiderY[loIdx], spiderY[hiIdx]
	return crypto.RandBetween(min(max(lo, 0), maxVal), min(max(hi, 0), maxVal))
}

// spider browses the cover site over conn as a browser would: upstream's anti-probing.
// Elarni: one connection per ServerName at a time, so a MITM that fails every handshake
// cannot pile up connections and crawlers; the others are closed.
func spider(conn net.Conn, serverName string, config *Config, localAddr string) {
	maps.Lock()
	if maps.crawling[serverName] {
		maps.Unlock()
		conn.Close()
		return
	}
	if maps.crawling == nil {
		maps.crawling = make(map[string]bool)
	}
	maps.crawling[serverName] = true
	maps.Unlock()
	conn = &spiderConn{Conn: conn, serverName: serverName}
	go func() {
		spiderCtx, cancel := context.WithTimeout(context.Background(), spiderTotalTimeout)
		var dialUsed atomic.Bool
		var crawlFailed atomic.Bool
		tr := &http2.Transport{
			Browser:         http2.Chromium,
			IdleConnTimeout: spiderIdleConnTimeout,
			DialTLSContext: func(ctx context.Context, network, addr string, cfg *gotls.Config) (net.Conn, error) {
				if !dialUsed.CompareAndSwap(false, true) {
					return nil, errors.New("spider connection already used")
				}
				if config.Show {
					fmt.Printf("REALITY localAddr: %v\tDialTLSContext\n", localAddr)
				}
				return conn, nil
			},
		}
		client := &http.Client{
			Timeout:   spiderRequestTimeout,
			Transport: tr,
		}
		defer func() {
			timedOut := spiderCtx.Err() != nil
			cancel()
			if !dialUsed.Load() || timedOut || crawlFailed.Load() {
				tr.CloseIdleConnections()
				_ = conn.Close()
			}
		}()
		prefix := []byte("https://" + serverName)
		maps.Lock()
		if maps.maps == nil {
			maps.maps = make(map[string]map[string]struct{})
		}
		paths := maps.maps[serverName]
		if paths == nil {
			paths = make(map[string]struct{})
			paths[config.SpiderX] = struct{}{}
			maps.maps[serverName] = paths
		}
		firstURL := string(prefix) + getPathLocked(paths)
		maps.Unlock()
		get := func(first bool) {
			url := firstURL
			if !first {
				maps.Lock()
				url = string(prefix) + getPathLocked(paths)
				maps.Unlock()
			}
			req, err := http.NewRequestWithContext(spiderCtx, "GET", url, nil)
			if err != nil || req == nil {
				if first {
					crawlFailed.Store(true)
				}
				return
			}
			utils.TryDefaultHeadersWith(req.Header, "nav")
			if first && config.Show {
				fmt.Printf("REALITY localAddr: %v\treq.UserAgent(): %v\n", localAddr, req.UserAgent())
			}
			times := 1
			if !first {
				times = int(spiderYRange(config.SpiderY, 4, 5, maxSpiderRequestsPerJob))
			}
			for j := 0; j < times; j++ {
				if spiderCtx.Err() != nil {
					return
				}
				if !first && j == 0 {
					req.Header.Set("Referer", firstURL)
				}
				padLen := int(spiderYRange(config.SpiderY, 0, 1, maxSpiderPaddingBytes))
				req.Header.Del("Cookie")
				req.AddCookie(&http.Cookie{Name: "padding", Value: strings.Repeat("0", padLen)})
				resp, err := client.Do(req)
				if err != nil {
					crawlFailed.Store(true)
					break
				}
				body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxSpiderBodyBytes))
				_ = resp.Body.Close()
				if readErr != nil {
					crawlFailed.Store(true)
					break
				}
				req.Header.Set("Referer", req.URL.String())
				maps.Lock()
				for _, m := range href.FindAllSubmatch(body, -1) {
					m[1] = bytes.TrimPrefix(m[1], prefix)
					if !bytes.Contains(m[1], dot) && len(paths) < maxSpiderPaths {
						paths[string(m[1])] = struct{}{}
					}
				}
				req.URL.Path = getPathLocked(paths)
				if config.Show {
					fmt.Printf("REALITY localAddr: %v\treq.Referer(): %v\n", localAddr, req.Referer())
					fmt.Printf("REALITY localAddr: %v\tlen(body): %v\n", localAddr, len(body))
					fmt.Printf("REALITY localAddr: %v\tlen(paths): %v\n", localAddr, len(paths))
				}
				maps.Unlock()
				if !first {
					if interval := spiderYRange(config.SpiderY, 6, 7, maxSpiderIntervalMs); interval > 0 {
						timer := time.NewTimer(time.Duration(interval) * time.Millisecond)
						select {
						case <-spiderCtx.Done():
							timer.Stop()
							return
						case <-timer.C:
						}
					}
				}
			}
		}
		get(true)
		concurrency := int(spiderYRange(config.SpiderY, 2, 3, maxSpiderConcurrency))
		var wg sync.WaitGroup
		for i := 0; i < concurrency; i++ {
			if spiderCtx.Err() != nil {
				break
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				get(false)
			}()
		}
		wg.Wait()
	}()
}

// spiderConn frees its ServerName for the next crawl once http2 or the crawl drops it.
type spiderConn struct {
	net.Conn
	serverName string
	release    sync.Once
}

func (c *spiderConn) Close() error {
	c.release.Do(func() {
		maps.Lock()
		delete(maps.crawling, c.serverName)
		maps.Unlock()
	})
	return c.Conn.Close()
}

var (
	href = regexp.MustCompile(`href="([/h].*?)"`)
	dot  = []byte(".")
)

var maps struct {
	sync.Mutex
	maps     map[string]map[string]struct{}
	crawling map[string]bool // Elarni: ServerNames with a crawl connection open
}

// maxSpiderPaths caps the paths kept per ServerName: every crawl starts at a random known
// path, so a big cover site would otherwise grow the set for the life of the process.
const maxSpiderPaths = 1024

func getPathLocked(paths map[string]struct{}) string {
	stopAt := int(crypto.RandBetween(0, int64(len(paths)-1)))
	i := 0
	for s := range paths {
		if i == stopAt {
			return s
		}
		i++
	}
	return "/"
}
