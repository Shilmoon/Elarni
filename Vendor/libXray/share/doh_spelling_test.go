package share

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/features/dns"
	"golang.org/x/net/dns/dnsmessage"
)

// The one certificate that the core's own HTTPS client accepts in this process: it reads the
// system's roots, and these can be replaced only once.
var dohTestCertificate = sync.OnceValues(func() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		DNSNames:    []string{"dns.example", "dns.xn--mnchen-3ya.example"},
		IPAddresses: []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("2001:db8::1"), net.ParseIP("64:ff9b::c000:201")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	x509.SetFallbackRoots(roots)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
})

// Every spelling of a DNS over HTTPS address that a saved setting may hold asks the server the user
// meant, through the rule that keeps it in the VPN: any other way out ends at a closed door here.
func TestSavedDoHSpellingsAskTheServerTheyName(t *testing.T) {
	t.Setenv("GODEBUG", "x509usefallbackroots=1")
	certificate, err := dohTestCertificate()
	if err != nil {
		t.Fatal(err)
	}
	type request struct{ host, uri string }
	requests := make(chan request, 16)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var query dnsmessage.Message
		if err := query.Unpack(body); err != nil || len(query.Questions) != 1 {
			http.Error(w, "not a DNS query", http.StatusBadRequest)
			return
		}
		requests <- request{r.Host, r.RequestURI}
		answer := dnsmessage.Message{Header: dnsmessage.Header{ID: query.ID, Response: true}, Questions: query.Questions,
			Answers: []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: query.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: [4]byte{203, 0, 113, 7}},
			}}}
		packed, _ := answer.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(packed)
	}))
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}}
	server.StartTLS()
	defer server.Close()

	for saved, want := range map[string]request{
		"https://dns.example/dns-query":                  {"dns.example", "/dns-query"},
		" https://dns.example/dns-query\n":               {"dns.example", "/dns-query"},
		"https://dns.example:/dns-query":                 {"dns.example", "/dns-query"},
		"https://192.0.2.1:/dns-query":                   {"192.0.2.1", "/dns-query"},
		"https://[2001:db8::1]:/dns-query":               {"[2001:db8::1]", "/dns-query"},
		"https://[64:ff9b::192.0.2.1]/dns-query":         {"[64:ff9b::192.0.2.1]", "/dns-query"},
		"https://[::ffff:192.0.2.1]/dns-query":           {"[::ffff:192.0.2.1]", "/dns-query"},
		"https://DNS.Example:8443/dns-query":             {"DNS.Example:8443", "/dns-query"},
		"https://dns.example./dns-query":                 {"dns.example.", "/dns-query"},
		"https://dns.M\u00dcnchen.example/dns-query":     {"dns.xn--mnchen-3ya.example", "/dns-query"},
		"https://dns.example/a%2Fb/My Phone":             {"dns.example", "/a%2Fb/My%20Phone"},
		"https://dns.example/a%2Fb/{\u00e9}":             {"dns.example", "/a%2Fb/%7B%C3%A9%7D"},
		"https://dns.example/dns-query?name=My Phone%2F": {"dns.example", "/dns-query?name=My%20Phone%2F"},

		"https://dns.M\u00dcnchen.example:8443/tenant/%2e%2e/My Phone": {"dns.xn--mnchen-3ya.example:8443", "/tenant/%2e%2e/My%20Phone"},
	} {
		t.Run(saved, func(t *testing.T) {
			section, ok := compiledRoutingFixture(t, "doh-spellings")[saved].(map[string]any)
			if !ok {
				t.Fatal("missing fixture")
			}
			section["inbounds"] = []any{}
			outbounds := section["outbounds"].([]any)
			for i, outbound := range outbounds {
				switch outbound.(map[string]any)["tag"] {
				case "elarni-proxy":
					outbounds[i] = map[string]any{"tag": "elarni-proxy", "protocol": "freedom", "settings": map[string]any{
						"redirect": server.Listener.Addr().String(), "finalRules": []any{map[string]any{"action": "allow"}}}}
				case "elarni-direct":
					outbounds[i] = map[string]any{"tag": "elarni-direct", "protocol": "blackhole"}
				}
			}
			instance, stop := startTrafficCore(t, section)
			defer stop()
			resolver := instance.GetFeature(dns.ClientType()).(dns.Client)
			answered := make(chan error, 1)
			go func() {
				ips, _, err := resolver.LookupIP("name.test", dns.IPOption{IPv4Enable: true})
				if err == nil && (len(ips) != 1 || !ips[0].Equal(net.IPv4(203, 0, 113, 7))) {
					err = context.Canceled
				}
				answered <- err
			}()
			if err := <-answered; err != nil {
				t.Fatalf("no answer: %v", err)
			}
			if got := <-requests; got != want {
				t.Fatalf("asked %+v, want %+v", got, want)
			}
		})
	}
}
