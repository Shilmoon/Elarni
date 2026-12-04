package httpupgrade

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/utils"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

type ConnRF struct {
	net.Conn
	Req          *http.Request
	First        bool
	mu           sync.Mutex
	reader       *bufio.Reader
	handshakeErr error
}

func (c *ConnRF) Read(b []byte) (int, error) {
	c.mu.Lock()
	if c.handshakeErr != nil {
		err := c.handshakeErr
		c.mu.Unlock()
		return 0, err
	}
	if c.First {
		reader := bufio.NewReader(c.Conn)
		resp, err := http.ReadResponse(reader, c.Req) // nolint:bodyclose
		if err != nil {
			c.handshakeErr = err
			c.First = false
			c.mu.Unlock()
			return 0, err
		}
		if resp.Status != "101 Switching Protocols" ||
			strings.ToLower(resp.Header.Get("Upgrade")) != "websocket" ||
			strings.ToLower(resp.Header.Get("Connection")) != "upgrade" {
			c.handshakeErr = errors.New("unrecognized reply")
			c.First = false
			c.mu.Unlock()
			return 0, c.handshakeErr
		}
		c.First = false
		if reader.Buffered() > 0 {
			c.reader = reader
		}
		if len(b) == 0 {
			c.mu.Unlock()
			return 0, nil
		}
	}
	if c.reader != nil {
		if len(b) == 0 {
			c.mu.Unlock()
			return 0, nil
		}
		avail := c.reader.Buffered()
		if avail > 0 {
			n, err := c.reader.Read(b[:min(avail, len(b))])
			if c.reader.Buffered() == 0 {
				c.reader = nil
			}
			c.mu.Unlock()
			return n, err
		}
		c.reader = nil
	}
	c.mu.Unlock()
	return c.Conn.Read(b)
}

func dialhttpUpgrade(ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig) (_ net.Conn, err error) {
	transportConfiguration := streamSettings.ProtocolSettings.(*Config)

	var pconn net.Conn
	if streamSettings.FinalMask != nil {
		pconn, err = streamSettings.FinalMask.DialTCP(ctx, dest)
	} else {
		pconn, err = internet.DialSystem(ctx, dest, streamSettings.SocketSettings)
	}
	if err != nil {
		errors.LogErrorInner(ctx, err, "failed to dial to ", dest)
		return nil, err
	}
	// Elarni: bound the TLS and upgrade handshakes (the reply too unless early data defers
	// it), and release the socket when they fail. Closing works on every conn, deadlines do not.
	ctx, cancel := context.WithTimeout(ctx, tls.HandshakeTimeout)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { pconn.Close() })
	defer func() {
		if !stop() {
			err = ctx.Err()
		}
		if err != nil {
			pconn.Close()
		}
	}()

	var conn net.Conn
	var requestURL url.URL
	tConfig := tls.ConfigFromStreamSettings(streamSettings)
	if tConfig != nil {
		tlsConfig := tConfig.GetTLSConfig(tls.WithDestination(dest), tls.WithNextProto("http/1.1"))
		if fingerprint := tls.GetFingerprint(tConfig.Fingerprint); fingerprint != nil {
			conn = tls.UClient(pconn, tlsConfig, fingerprint)
			if err := conn.(*tls.UConn).WebsocketHandshakeContext(ctx); err != nil {
				return nil, err
			}
		} else {
			conn = tls.Client(pconn, tlsConfig)
		}
		requestURL.Scheme = "https"
	} else {
		conn = pconn
		requestURL.Scheme = "http"
	}

	requestURL.Host = transportConfiguration.Host
	if requestURL.Host == "" && tConfig != nil {
		requestURL.Host = tConfig.ServerName
	}
	if requestURL.Host == "" {
		requestURL.Host = dest.Address.String()
	}
	requestURL.Path = transportConfiguration.GetNormalizedPath()
	req := &http.Request{
		Method: http.MethodGet,
		URL:    &requestURL,
		Header: make(http.Header),
	}
	for key, value := range transportConfiguration.Header {
		AddHeader(req.Header, key, value)
	}
	utils.TryDefaultHeadersWith(req.Header, "ws")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")

	// make a valid Sec-WebSocket-Key if not present
	if len(req.Header.Values("Sec-WebSocket-Key")) == 0 {
		var buf [16]byte
		rand.Read(buf[:])
		req.Header.Set("Sec-WebSocket-Key", base64.StdEncoding.EncodeToString(buf[:]))
	}
	if len(req.Header.Values("Sec-WebSocket-Version")) == 0 {
		req.Header.Set("Sec-WebSocket-Version", "13")
	}

	err = req.Write(conn)
	if err != nil {
		return nil, err
	}

	connRF := &ConnRF{
		Conn:  conn,
		Req:   req,
		First: true,
	}

	if transportConfiguration.Ed == 0 {
		_, err = connRF.Read([]byte{})
		if err != nil {
			return nil, err
		}
	}

	return connRF, nil
}

// http.Header.Add() will convert headers to MIME header format.
// Some people don't like this because they want to send "Web*S*ocket".
// So we add a simple function to replace that method.
func AddHeader(header http.Header, key, value string) {
	header[key] = append(header[key], value)
}

func Dial(ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig) (stat.Connection, error) {
	errors.LogInfo(ctx, "creating connection to ", dest)

	conn, err := dialhttpUpgrade(ctx, dest, streamSettings)
	if err != nil {
		return nil, errors.New("failed to dial request to ", dest).Base(err)
	}
	return stat.Connection(conn), nil
}

func init() {
	common.Must(internet.RegisterTransportDialer(protocolName, Dial))
}
