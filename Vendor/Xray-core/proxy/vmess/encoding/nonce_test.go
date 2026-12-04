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
	"github.com/xtls/xray-core/common/protocol"
)

func TestGenerateChunkNonceStopsBeforeUint16Wrap(t *testing.T) {
	base := make([]byte, 12)
	for i := range base {
		base[i] = byte(i + 1)
	}
	gen := GenerateChunkNonce(base, 12)

	seen := make(map[[12]byte]struct{}, 65536)
	for i := 0; i < 65536; i++ {
		iv := gen()
		if len(iv) != 12 {
			t.Fatalf("nonce %d: len = %d, want 12", i, len(iv))
		}
		var key [12]byte
		copy(key[:], iv)
		if _, dup := seen[key]; dup {
			t.Fatalf("duplicate nonce at count %d", i)
		}
		seen[key] = struct{}{}
	}
	if iv := gen(); iv != nil {
		t.Fatalf("expected nil after 65536 nonces, got %x", iv)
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
