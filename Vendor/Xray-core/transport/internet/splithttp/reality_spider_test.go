package splithttp_test

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	gotls "crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/splithttp"
)

// coverSiteCertificate is for *.cover.test and trusted by this process, which can set its roots only once.
var coverSiteCertificate = sync.OnceValues(func() (gotls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return gotls.Certificate{}, err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"*.cover.test"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return gotls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return gotls.Certificate{}, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	x509.SetFallbackRoots(roots)
	return gotls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
})

var coverSites atomic.Int32

// Elarni: a REALITY handshake answered with the cover site's real certificate goes on as a browser's would. XHTTP
// closed the socket under the crawl, so an observer saw a finished handshake and an immediate close.
func TestXHTTPCrawlsTheCoverSiteThatAnsweredForREALITY(t *testing.T) {
	t.Setenv("GODEBUG", "x509usefallbackroots=1")
	certificate, err := coverSiteCertificate()
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	page, ended := make(chan struct{}, 1), make(chan struct{})
	go func() {
		defer close(ended)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		secured := gotls.Server(conn, &gotls.Config{Certificates: []gotls.Certificate{certificate}, NextProtos: []string{"h2"}})
		if err := secured.Handshake(); err != nil {
			t.Errorf("the handshake with the cover site failed: %v", err)
			return
		}
		(&http2.Server{}).ServeConn(secured, &http2.ServeConnOpts{Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) { page <- struct{}{} })})
	}()

	settings := xhttpFixtureConfig(t, map[string]any{"network": "xhttp", "security": "reality", "realitySettings": map[string]any{
		// a name of its own for each run: a crawl holds its name while its connection is open
		"serverName": fmt.Sprintf("site%d.cover.test", coverSites.Add(1)), "fingerprint": "chrome", "shortId": "0123456789abcdef",
		"publicKey": base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()),
	}})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if conn, err := splithttp.Dial(ctx, xhttpFixtureDest(listener), settings); err == nil {
		conn.Close()
		t.Fatal("connected through the cover site")
	}
	select {
	case <-page:
	case <-ended:
		t.Fatal("the connection was closed before the crawl asked for a page")
	case <-time.After(5 * time.Second):
		t.Fatal("the crawl asked for no page")
	}
	select {
	case <-ended:
		t.Fatal("the connection was closed after the first page")
	case <-time.After(100 * time.Millisecond):
	}
	internet.ReleaseTransport(settings)
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("a disconnect left the crawl's connection open")
	}
}
