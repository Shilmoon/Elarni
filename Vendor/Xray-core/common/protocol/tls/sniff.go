package tls

import (
	"encoding/binary"
	"errors"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/protocol"
)

type SniffHeader struct {
	domain string
}

func (h *SniffHeader) Protocol() string {
	return "tls"
}

func (h *SniffHeader) Domain() string {
	return h.domain
}

var (
	errNotTLS         = errors.New("not TLS header")
	errNotClientHello = errors.New("not client hello")

	// ErrNoServerName tells of a ClientHello that came whole and names no server (Elarni).
	ErrNoServerName = errors.New("no server name in client hello")
)

func IsValidTLSVersion(major, minor byte) bool {
	if major != 3 {
		return false
	}
	// 1 = TLS 1.0, 4 = TLS 1.3
	if minor < 1 || minor > 4 {
		return false
	}
	return true
}

// ReadClientHello returns server name (if any) from TLS client hello message.
// https://github.com/golang/go/blob/master/src/crypto/tls/handshake_messages.go#L300
func ReadClientHello(data []byte, h *SniffHeader) error {
	if len(data) < 42 {
		return common.ErrNoClue
	}
	sessionIDLen := int(data[38])
	if sessionIDLen > 32 || len(data) < 39+sessionIDLen {
		return common.ErrNoClue
	}
	data = data[39+sessionIDLen:]
	if len(data) < 2 {
		return common.ErrNoClue
	}
	// cipherSuiteLen is the number of bytes of cipher suite numbers. Since
	// they are uint16s, the number must be even.
	cipherSuiteLen := int(data[0])<<8 | int(data[1])
	if cipherSuiteLen%2 == 1 || len(data) < 2+cipherSuiteLen {
		return errNotClientHello
	}
	data = data[2+cipherSuiteLen:]
	if len(data) < 1 {
		return common.ErrNoClue
	}
	compressionMethodsLen := int(data[0])
	if len(data) < 1+compressionMethodsLen {
		return common.ErrNoClue
	}
	data = data[1+compressionMethodsLen:]

	if len(data) < 2 {
		return errNotClientHello
	}

	extensionsLength := int(data[0])<<8 | int(data[1])
	data = data[2:]
	if extensionsLength != len(data) {
		return errNotClientHello
	}

	for len(data) != 0 {
		if len(data) < 4 {
			return errNotClientHello
		}
		extension := uint16(data[0])<<8 | uint16(data[1])
		length := int(data[2])<<8 | int(data[3])
		data = data[4:]
		if len(data) < length {
			return errNotClientHello
		}

		if extension == 0x00 { /* extensionServerName */
			d := data[:length]
			if len(d) < 2 {
				return errNotClientHello
			}
			namesLen := int(d[0])<<8 | int(d[1])
			d = d[2:]
			if len(d) != namesLen {
				return errNotClientHello
			}
			for len(d) > 0 {
				if len(d) < 3 {
					return errNotClientHello
				}
				nameType := d[0]
				nameLen := int(d[1])<<8 | int(d[2])
				d = d[3:]
				if len(d) < nameLen {
					return errNotClientHello
				}
				if nameType == 0 {
					// RFC 6066 requires a non-empty HostName.
					if nameLen == 0 {
						return errNotClientHello
					}
					// QUIC separated across packets
					// May cause the serverName to be incomplete
					b := byte(0)
					for _, b = range d[:nameLen] {
						if b <= ' ' {
							return protocol.ErrProtoNeedMoreData
						}
					}
					// An SNI value may not include a
					// trailing dot. See
					// https://tools.ietf.org/html/rfc6066#section-3.
					if b == '.' {
						return errNotClientHello
					}
					serverName := string(d[:nameLen])
					h.domain = serverName
					return nil
				}
				d = d[nameLen:]
			}
		}
		data = data[length:]
	}

	return ErrNoServerName
}

const maxTLSRecordLen = 16384 // RFC 8446 section 5.1 maximum TLSPlaintext fragment length

func SniffTLS(b []byte) (*SniffHeader, error) {
	// Elarni: reject from the first bytes rather than wait for a whole record header.
	if len(b) > 0 && b[0] != 0x16 /* TLS Handshake */ {
		return nil, errNotTLS
	}
	if len(b) > 2 && !IsValidTLSVersion(b[1], b[2]) {
		return nil, errNotTLS
	}
	if len(b) < 5 {
		return nil, common.ErrNoClue
	}
	headerLen := int(binary.BigEndian.Uint16(b[3:5]))
	if headerLen > maxTLSRecordLen {
		return nil, errNotTLS
	}
	if len(b) > 5 && b[5] != 0x01 /* ClientHello */ {
		return nil, errNotClientHello
	}
	if headerLen > 5 && len(b) > 10 && !IsValidTLSVersion(b[9], b[10]) {
		return nil, errNotTLS
	}
	if 5+headerLen > len(b) {
		// A ClientHello with post-quantum key shares spans several segments on a small MSS. A handshake
		// record that starts as one is waited for until the sniffing deadline, not for two reads only,
		// or its domain rule is silently skipped.
		if len(b) > 5 {
			return nil, protocol.ErrProtoNeedMoreData
		}
		return nil, common.ErrNoClue
	}

	h := &SniffHeader{}
	err := ReadClientHello(b[5:5+headerLen], h)
	if err == nil {
		return h, nil
	}
	return nil, err
}
