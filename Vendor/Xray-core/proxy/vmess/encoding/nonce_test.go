package encoding

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	goerrors "errors"
	"io"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/crypto"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/proxy/vmess"
)

func TestGenerateChunkNonceWrapsUint16CounterAndGuardsShortInput(t *testing.T) {
	base := make([]byte, 12)
	for i := range base {
		base[i] = byte(i + 1)
	}
	gen := GenerateChunkNonce(base, 12)

	var first [12]byte
	seen := make(map[[12]byte]struct{}, 65536)
	for i := 0; i < 65536; i++ {
		iv := gen()
		if len(iv) != 12 {
			t.Fatalf("nonce %d: len = %d, want 12", i, len(iv))
		}
		var key [12]byte
		copy(key[:], iv)
		if i == 0 {
			first = key
		}
		if _, dup := seen[key]; dup {
			t.Fatalf("duplicate nonce at count %d", i)
		}
		seen[key] = struct{}{}
	}
	// Stock VMess AEAD wraps the 16-bit chunk counter so long-lived streams (>65536 chunks / ~512 MiB) stay alive.
	wrapped := gen()
	if len(wrapped) != 12 || !bytes.Equal(wrapped, first[:]) {
		t.Fatalf("nonce 65536 = %x, want wrap to %x", wrapped, first[:])
	}

	// Defensive bounds checks prevent panics on malformed/short nonce inputs.
	if iv := GenerateChunkNonce([]byte{0x01}, 12)(); iv != nil {
		t.Fatalf("expected nil for <2 byte nonce, got %x", iv)
	}
	if iv := GenerateChunkNonce(make([]byte, 4), 12)(); iv != nil {
		t.Fatalf("expected nil when size > len(nonce), got %x", iv)
	}
}

func TestAEADAuthenticatorAndWriterReturnErrNonceExhausted(t *testing.T) {
	block, err := aes.NewCipher(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}

	exhausted := func() []byte { return nil }
	auth := &crypto.AEADAuthenticator{
		AEAD:                    aead,
		NonceGenerator:          exhausted,
		AdditionalDataGenerator: crypto.GenerateEmptyBytes(),
	}
	if _, err := auth.Seal(nil, []byte("hello")); !goerrors.Is(err, crypto.ErrNonceExhausted) {
		t.Fatalf("Seal err = %v, want ErrNonceExhausted", err)
	}
	if _, err := auth.Open(nil, make([]byte, 32)); !goerrors.Is(err, crypto.ErrNonceExhausted) {
		t.Fatalf("Open err = %v, want ErrNonceExhausted", err)
	}

	// Verify AuthenticationWriter propagates ErrNonceExhausted in both Stream and Packet modes.
	for _, transfer := range []protocol.TransferType{protocol.TransferTypeStream, protocol.TransferTypePacket} {
		w := crypto.NewAuthenticationWriter(auth, crypto.PlainChunkSizeParser{}, io.Discard, transfer, nil)
		b := buf.New()
		_, _ = b.Write([]byte("payload"))
		err := w.WriteMultiBuffer(buf.MultiBuffer{b})
		if !goerrors.Is(err, crypto.ErrNonceExhausted) {
			t.Fatalf("transfer=%v WriteMultiBuffer err = %v, want ErrNonceExhausted", transfer, err)
		}
	}
}

func TestClientSessionRejectsAuthenticatedLength(t *testing.T) {
	sess := NewClientSession(context.Background(), 42)
	for _, sec := range []protocol.SecurityType{
		protocol.SecurityType_AES128_GCM,
		protocol.SecurityType_CHACHA20_POLY1305,
	} {
		req := &protocol.RequestHeader{
			Security: sec,
			Option:   protocol.RequestOptionChunkStream | protocol.RequestOptionAuthenticatedLength,
			Command:  protocol.RequestCommandTCP,
		}
		if _, err := sess.EncodeRequestBody(req, &bytes.Buffer{}); err == nil {
			t.Fatalf("EncodeRequestBody(sec=%v) accepted AuthenticatedLength", sec)
		}
		if _, err := sess.DecodeResponseBody(req, &bytes.Buffer{}); err == nil {
			t.Fatalf("DecodeResponseBody(sec=%v) accepted AuthenticatedLength", sec)
		}
	}
}

func testVMessUser(t *testing.T) (*protocol.MemoryUser, *vmess.TimedUserValidator) {
	t.Helper()
	u := uuid.New()
	acc, err := (&vmess.Account{Id: u.String()}).AsAccount()
	if err != nil {
		t.Fatal(err)
	}
	user := &protocol.MemoryUser{
		Email:   "test@example.invalid",
		Account: acc,
	}
	validator := vmess.NewTimedUserValidator()
	if err := validator.Add(user); err != nil {
		t.Fatal(err)
	}
	return user, validator
}

func TestServerSessionRejectsAuthenticatedLengthHeaderAndBody(t *testing.T) {
	user, validator := testVMessUser(t)
	history := NewSessionHistory()
	t.Cleanup(func() { _ = history.Close() })

	// 1. Inbound DecodeRequestHeader must reject AuthenticatedLength before dispatch/body setup.
	clientSess := NewClientSession(context.Background(), 1)
	req := &protocol.RequestHeader{
		Version:  Version,
		User:     user,
		Command:  protocol.RequestCommandTCP,
		Address:  net.DomainAddress("example.test"),
		Port:     443,
		Security: protocol.SecurityType_AES128_GCM,
		Option:   protocol.RequestOptionChunkStream | protocol.RequestOptionChunkMasking | protocol.RequestOptionGlobalPadding | protocol.RequestOptionAuthenticatedLength,
	}
	var wire bytes.Buffer
	if err := clientSess.EncodeRequestHeader(req, &wire); err != nil {
		t.Fatalf("EncodeRequestHeader: %v", err)
	}

	serverSess := NewServerSession(validator, history)
	if _, err := serverSess.DecodeRequestHeader(&wire, true); err == nil {
		t.Fatal("DecodeRequestHeader accepted inbound VMess header with AuthenticatedLength")
	}

	// 2. Defensively, DecodeRequestBody and EncodeResponseBody also reject AuthenticatedLength.
	for _, sec := range []protocol.SecurityType{
		protocol.SecurityType_AES128_GCM,
		protocol.SecurityType_CHACHA20_POLY1305,
	} {
		badReq := &protocol.RequestHeader{
			Security: sec,
			Option:   protocol.RequestOptionChunkStream | protocol.RequestOptionAuthenticatedLength,
			Command:  protocol.RequestCommandTCP,
		}
		if _, err := serverSess.DecodeRequestBody(badReq, &bytes.Buffer{}); err == nil {
			t.Fatalf("DecodeRequestBody(sec=%v) accepted AuthenticatedLength", sec)
		}
		if _, err := serverSess.EncodeResponseBody(badReq, &bytes.Buffer{}); err == nil {
			t.Fatalf("EncodeResponseBody(sec=%v) accepted AuthenticatedLength", sec)
		}
	}
}

func TestVMessBidirectionalAEADTransferWithoutAuthenticatedLength(t *testing.T) {
	for _, sec := range []protocol.SecurityType{
		protocol.SecurityType_AES128_GCM,
		protocol.SecurityType_CHACHA20_POLY1305,
	} {
		t.Run(sec.String(), func(t *testing.T) {
			user, validator := testVMessUser(t)
			history := NewSessionHistory()
			t.Cleanup(func() { _ = history.Close() })

			clientSess := NewClientSession(context.Background(), 1)
			req := &protocol.RequestHeader{
				Version:  Version,
				User:     user,
				Command:  protocol.RequestCommandTCP,
				Address:  net.DomainAddress("example.test"),
				Port:     443,
				Security: sec,
				Option:   protocol.RequestOptionChunkStream | protocol.RequestOptionChunkMasking | protocol.RequestOptionGlobalPadding,
			}

			// Client -> Server: request header + body + empty termination chunk.
			var c2s bytes.Buffer
			if err := clientSess.EncodeRequestHeader(req, &c2s); err != nil {
				t.Fatalf("EncodeRequestHeader: %v", err)
			}
			cWriter, err := clientSess.EncodeRequestBody(req, &c2s)
			if err != nil {
				t.Fatalf("EncodeRequestBody: %v", err)
			}
			reqBuf := buf.New()
			_, _ = reqBuf.Write([]byte("hello-from-client"))
			if err := cWriter.WriteMultiBuffer(buf.MultiBuffer{reqBuf}); err != nil {
				t.Fatalf("client WriteMultiBuffer: %v", err)
			}
			if err := cWriter.WriteMultiBuffer(buf.MultiBuffer{}); err != nil {
				t.Fatalf("client termination WriteMultiBuffer: %v", err)
			}

			serverSess := NewServerSession(validator, history)
			decodedReq, err := serverSess.DecodeRequestHeader(&c2s, true)
			if err != nil {
				t.Fatalf("DecodeRequestHeader: %v", err)
			}
			sReader, err := serverSess.DecodeRequestBody(decodedReq, &c2s)
			if err != nil {
				t.Fatalf("DecodeRequestBody: %v", err)
			}
			var gotReq bytes.Buffer
			for {
				mb, err := sReader.ReadMultiBuffer()
				for _, b := range mb {
					gotReq.Write(b.Bytes())
					b.Release()
				}
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatalf("server ReadMultiBuffer: %v", err)
				}
			}
			if gotReq.String() != "hello-from-client" {
				t.Fatalf("server got %q, want hello-from-client", gotReq.String())
			}

			// Server -> Client: response header + body + empty termination chunk.
			var s2c bytes.Buffer
			respHeader := &protocol.ResponseHeader{}
			serverSess.EncodeResponseHeader(respHeader, &s2c)
			sWriter, err := serverSess.EncodeResponseBody(decodedReq, &s2c)
			if err != nil {
				t.Fatalf("EncodeResponseBody: %v", err)
			}
			respBuf := buf.New()
			_, _ = respBuf.Write([]byte("hello-from-server"))
			if err := sWriter.WriteMultiBuffer(buf.MultiBuffer{respBuf}); err != nil {
				t.Fatalf("server WriteMultiBuffer: %v", err)
			}
			if err := sWriter.WriteMultiBuffer(buf.MultiBuffer{}); err != nil {
				t.Fatalf("server termination WriteMultiBuffer: %v", err)
			}

			if _, err := clientSess.DecodeResponseHeader(&s2c); err != nil {
				t.Fatalf("DecodeResponseHeader: %v", err)
			}
			cReader, err := clientSess.DecodeResponseBody(req, &s2c)
			if err != nil {
				t.Fatalf("DecodeResponseBody: %v", err)
			}
			var gotResp bytes.Buffer
			for {
				mb, err := cReader.ReadMultiBuffer()
				for _, b := range mb {
					gotResp.Write(b.Bytes())
					b.Release()
				}
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatalf("client ReadMultiBuffer: %v", err)
				}
			}
			if gotResp.String() != "hello-from-server" {
				t.Fatalf("client got %q, want hello-from-server", gotResp.String())
			}
		})
	}
}

func TestAuthenticationWriterFinalNonceThenEmptyTerminationReturnsErrorWithoutPanic(t *testing.T) {
	block, err := aes.NewCipher(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate a generator with exactly one usable nonce left (count=65535), then exhausted.
	remaining := 1
	oneLeft := func() []byte {
		if remaining == 0 {
			return nil
		}
		remaining--
		return []byte{0xff, 0xff, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	}
	auth := &crypto.AEADAuthenticator{
		AEAD:                    aead,
		NonceGenerator:          oneLeft,
		AdditionalDataGenerator: crypto.GenerateEmptyBytes(),
	}
	w := crypto.NewAuthenticationWriter(auth, crypto.PlainChunkSizeParser{}, io.Discard, protocol.TransferTypeStream, nil)

	// Data chunk consumes the final nonce cleanly.
	b := buf.New()
	_, _ = b.Write([]byte("final-chunk"))
	if err := w.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
		t.Fatalf("final-nonce data WriteMultiBuffer failed: %v", err)
	}

	// Normal VMess close writes an empty MultiBuffer{} for EOF termination; must return ErrNonceExhausted, not panic.
	if err := w.WriteMultiBuffer(buf.MultiBuffer{}); !goerrors.Is(err, crypto.ErrNonceExhausted) {
		t.Fatalf("empty termination WriteMultiBuffer err = %v, want ErrNonceExhausted", err)
	}
}
