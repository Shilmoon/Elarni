package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/libxray/share"
	"github.com/xtls/libxray/xray"
	"github.com/xtls/xray-core/app/dispatcher"
)

// pausedWriter is a helper's input that stops before the second write, a command's first geofile.
type pausedWriter struct {
	io.Writer
	writes         atomic.Int32
	paused, resume chan struct{}
}

func newPausedWriter(to io.Writer) *pausedWriter {
	return &pausedWriter{Writer: to, paused: make(chan struct{}), resume: make(chan struct{})}
}

func (w *pausedWriter) Write(data []byte) (int, error) {
	if w.writes.Add(1) == 2 {
		close(w.paused)
		<-w.resume
	}
	return w.Writer.Write(data)
}

func (w *pausedWriter) Close() error { return nil }

// quitBetween calls platformRelease while a start is written up to its first geofile, then lets the start go on.
// The release comes after the whole start, or, without a lock, now.
func (w *pausedWriter) quitBetween() (released <-chan struct{}) {
	<-w.paused
	done := make(chan struct{})
	go func() { platformRelease(); close(done) }()
	select {
	case <-done:
	case <-time.After(100 * time.Millisecond):
	}
	close(w.resume)
	return done
}

// syntheticLinuxReply mirrors linuxReply (vpn_linux.go) on all hosts so OS-agnostic tests verify
// the exact embedded JSON wire layout regardless of target GOOS.
type syntheticLinuxReply struct {
	vpnReplyBase
	PID     int    `json:"helperPid,omitempty"`
	Service string `json:"service,omitempty"`
}

func (r syntheticLinuxReply) MarshalJSON() ([]byte, error) {
	return r.vpnReplyBase.marshalLinux(r.PID, r.Service)
}

// syntheticWindowsReply mirrors vpnReply (vpn_windows.go) on all hosts.
type syntheticWindowsReply struct {
	vpnReplyBase
	SystemDNS *string `json:"systemDNS,omitempty"`
}

func (r syntheticWindowsReply) MarshalJSON() ([]byte, error) {
	return r.vpnReplyBase.marshalWindows(r.SystemDNS)
}

type syntheticLinuxNetwork struct {
	Name      string `json:"name"`
	Table     int    `json:"table"`
	Priority  int    `json:"priority"`
	Mark      uint32 `json:"mark"`
	DNSPort   int    `json:"dnsPort"`
	NoIPv6    bool   `json:"noIPv6,omitempty"`
	KeepOlder bool   `json:"keepOlder,omitempty"`
}

type syntheticLinuxCommand struct {
	Action     string                `json:"action"`
	Method     string                `json:"method,omitempty"`
	Payload    json.RawMessage       `json:"payload,omitempty"`
	Hold       bool                  `json:"hold,omitempty"`
	Release    bool                  `json:"release,omitempty"`
	Request    vpnRequest            `json:"request"`
	Network    syntheticLinuxNetwork `json:"network"`
	Owner      int                   `json:"owner"`
	AssetSizes map[string]int        `json:"assets"`
}

type syntheticWindowsHandshake struct {
	Version           int                       `json:"version"`
	Action            string                    `json:"action,omitempty"`
	Method            string                    `json:"method,omitempty"`
	Payload           json.RawMessage           `json:"payload,omitempty"`
	Hold              bool                      `json:"hold,omitempty"`
	Release           bool                      `json:"release,omitempty"`
	Config            string                    `json:"config"`
	Assets            map[string]int            `json:"assets"`
	AssetRevision     string                    `json:"assetRevision,omitempty"`
	ReuseAssets       bool                      `json:"reuseAssets,omitempty"`
	MemoryLimitMB     int                       `json:"memoryLimitMB"`
	LogLevel          string                    `json:"logLevel,omitempty"`
	StreamMetrics     bool                      `json:"streamMetrics,omitempty"`
	TCPMaxConnections int                       `json:"tcpMaxConnections"`
	UDPMaxConnections int                       `json:"udpMaxConnections"`
	RoutePolicy       *share.WindowsRoutePolicy `json:"routePolicy"`
	RecordDiagnostics bool                      `json:"recordDiagnostics"`
	Failover          *xray.FailoverSpec        `json:"failover,omitempty"`
	RestoreToken      string                    `json:"restoreToken,omitempty"`
	PolicyManifest    json.RawMessage           `json:"policyManifest,omitempty"`
	PolicyFallback    *xray.PolicyFallbackSpec  `json:"policyFallback,omitempty"`
	PolicyLatency     *xray.PolicyLatencySpec   `json:"policyLatency,omitempty"`
	PolicySession     string                    `json:"policySession,omitempty"`
	ExpectedRevision  uint64                    `json:"expectedRevision,omitempty"`
}

func makeRawFrame(t testing.TB, length uint32, body []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, length); err != nil {
		t.Fatal(err)
	}
	buf.Write(body)
	return buf.Bytes()
}

type errAfterReader struct {
	prefix []byte
	err    error
}

func (r *errAfterReader) Read(p []byte) (int, error) {
	if len(r.prefix) > 0 {
		n := copy(p, r.prefix)
		r.prefix = r.prefix[n:]
		return n, nil
	}
	return 0, r.err
}

type failingWriter struct {
	err     error
	written int
}

func (w *failingWriter) Write(p []byte) (int, error) {
	w.written += len(p)
	return 0, w.err
}

func TestVPNReplyBaseFlatWireFormatMatchesPlatformLayouts(t *testing.T) {
	// Pre-refactor flat layouts without embedded structs.
	type flatLinuxReply struct {
		Ready          bool                    `json:"ready"`
		Error          string                  `json:"error,omitempty"`
		Adapter        string                  `json:"adapter,omitempty"`
		PID            int                     `json:"helperPid,omitempty"`
		Metrics        *xray.RuntimeMetrics    `json:"metrics,omitempty"`
		Logs           []xray.LogEntry         `json:"logs,omitempty"`
		Connections    *xray.ConnectionsResult `json:"connections,omitempty"`
		Failover       *xray.FailoverStatus    `json:"failover,omitempty"`
		Lost           bool                    `json:"lost,omitempty"`
		PathGeneration *uint64                 `json:"pathGeneration,omitempty"`
		Service        string                  `json:"service,omitempty"`
		Switched       bool                    `json:"switched,omitempty"`
	}
	type flatWindowsReply struct {
		Ready          bool                    `json:"ready"`
		Adapter        string                  `json:"adapter,omitempty"`
		Error          string                  `json:"error,omitempty"`
		Metrics        *xray.RuntimeMetrics    `json:"metrics,omitempty"`
		Logs           []xray.LogEntry         `json:"logs,omitempty"`
		Connections    *xray.ConnectionsResult `json:"connections,omitempty"`
		Lost           bool                    `json:"lost,omitempty"`
		Failover       *xray.FailoverStatus    `json:"failover,omitempty"`
		PathGeneration *uint64                 `json:"pathGeneration,omitempty"`
		SystemDNS      *string                 `json:"systemDNS,omitempty"`
		Switched       bool                    `json:"switched,omitempty"`
	}

	genZero := uint64(0)
	genSeven := uint64(7)
	dnsAvailable := ""
	dnsBlocked := "encrypted_protected"
	metrics := &xray.RuntimeMetrics{HeapAllocBytes: 1024, UplinkBytes: 50, DownlinkBytes: 99, ActiveTCPSessions: 3, ActiveUDPSessions: 1}
	logs := []xray.LogEntry{{Seq: 4, Time: 1700000000, Level: "info", Text: "started"}}
	conns := &xray.ConnectionsResult{Epoch: 2, Seq: 9, Connections: []dispatcher.RecentConnection{{Key: 1, Seq: 9, Network: "tcp", Host: "example.com", Port: 443, Outbound: "proxy", Kind: "proxy"}}}
	failover := &xray.FailoverStatus{Seq: 3, Active: "backup", Since: 1234, Switches: 1, Members: []xray.FailoverMember{{Tag: "backup", State: "active"}}}

	linuxCases := []struct {
		name     string
		embedded syntheticLinuxReply
		flat     flatLinuxReply
	}{
		{"zero", syntheticLinuxReply{}, flatLinuxReply{}},
		{"service hello", syntheticLinuxReply{Service: "ready"}, flatLinuxReply{Service: "ready"}},
		{
			"start ready",
			syntheticLinuxReply{vpnReplyBase: vpnReplyBase{Ready: true, Adapter: "rv000000000001"}, PID: 4242},
			flatLinuxReply{Ready: true, Adapter: "rv000000000001", PID: 4242},
		},
		{
			"switched",
			syntheticLinuxReply{vpnReplyBase: vpnReplyBase{Ready: true, Adapter: "rv000000000001", Switched: true}},
			flatLinuxReply{Ready: true, Adapter: "rv000000000001", Switched: true},
		},
		{
			"reload failure with running adapter",
			syntheticLinuxReply{vpnReplyBase: vpnReplyBase{Ready: true, Error: "vpn_reload_restart", Adapter: "rv000000000001"}, PID: 4242},
			flatLinuxReply{Ready: true, Error: "vpn_reload_restart", Adapter: "rv000000000001", PID: 4242},
		},
		{
			"full events with zero path generation",
			syntheticLinuxReply{vpnReplyBase: vpnReplyBase{Metrics: metrics, Logs: logs, Connections: conns, Failover: failover, Lost: true, PathGeneration: &genZero}},
			flatLinuxReply{Metrics: metrics, Logs: logs, Connections: conns, Failover: failover, Lost: true, PathGeneration: &genZero},
		},
		{
			"all fields populated keeps helperPid before metrics",
			syntheticLinuxReply{vpnReplyBase: vpnReplyBase{Ready: true, Error: "vpn_reload_restart", Adapter: "rv000000000001", Metrics: metrics, Logs: logs, Connections: conns, Failover: failover, Lost: true, PathGeneration: &genZero}, PID: 4242, Service: "ready"},
			flatLinuxReply{Ready: true, Error: "vpn_reload_restart", Adapter: "rv000000000001", PID: 4242, Metrics: metrics, Logs: logs, Connections: conns, Failover: failover, Lost: true, PathGeneration: &genZero, Service: "ready"},
		},
	}
	for _, tc := range linuxCases {
		t.Run("linux/"+tc.name, func(t *testing.T) {
			got, err := json.Marshal(tc.embedded)
			if err != nil {
				t.Fatal(err)
			}
			want, err := json.Marshal(tc.flat)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(got, []byte("vpnReplyBase")) {
				t.Fatalf("embedded struct leaked wrapper key: %s", got)
			}
			// Linux field order matches byte-for-byte for every wire frame emitted in production.
			if !bytes.Equal(got, want) {
				t.Fatalf("linux JSON bytes differ:\n got: %s\nwant: %s", got, want)
			}
			var decoded syntheticLinuxReply
			if err := decodeStrictJSON(got, &decoded); err != nil {
				t.Fatalf("decodeStrictJSON(%s): %v", got, err)
			}
			if !reflect.DeepEqual(decoded, tc.embedded) {
				t.Fatalf("decoded %+v, want %+v", decoded, tc.embedded)
			}
		})
	}

	windowsCases := []struct {
		name     string
		embedded syntheticWindowsReply
		flat     flatWindowsReply
	}{
		{"zero", syntheticWindowsReply{}, flatWindowsReply{}},
		{
			"ready with adapter",
			syntheticWindowsReply{vpnReplyBase: vpnReplyBase{Ready: true, Adapter: "elarni-tun-1"}},
			flatWindowsReply{Ready: true, Adapter: "elarni-tun-1"},
		},
		{
			"systemDNS available empty string preserved",
			syntheticWindowsReply{SystemDNS: &dnsAvailable},
			flatWindowsReply{SystemDNS: &dnsAvailable},
		},
		{
			"systemDNS unavailable reason",
			syntheticWindowsReply{SystemDNS: &dnsBlocked},
			flatWindowsReply{SystemDNS: &dnsBlocked},
		},
		{
			"switched",
			syntheticWindowsReply{vpnReplyBase: vpnReplyBase{Ready: true, Adapter: "elarni-tun-1", Switched: true}},
			flatWindowsReply{Ready: true, Adapter: "elarni-tun-1", Switched: true},
		},
		{
			"reload failure with running adapter",
			syntheticWindowsReply{vpnReplyBase: vpnReplyBase{Ready: true, Adapter: "elarni-tun-1", Error: "vpn_reload_restart"}},
			flatWindowsReply{Ready: true, Adapter: "elarni-tun-1", Error: "vpn_reload_restart"},
		},
		{
			"full events",
			syntheticWindowsReply{vpnReplyBase: vpnReplyBase{Metrics: metrics, Logs: logs, Connections: conns, Failover: failover, Lost: true, PathGeneration: &genSeven}, SystemDNS: &dnsBlocked},
			flatWindowsReply{Metrics: metrics, Logs: logs, Connections: conns, Failover: failover, Lost: true, PathGeneration: &genSeven, SystemDNS: &dnsBlocked},
		},
	}
	for _, tc := range windowsCases {
		t.Run("windows/"+tc.name, func(t *testing.T) {
			got, err := json.Marshal(tc.embedded)
			if err != nil {
				t.Fatal(err)
			}
			want, err := json.Marshal(tc.flat)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(got, []byte("vpnReplyBase")) {
				t.Fatalf("embedded struct leaked wrapper key: %s", got)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("windows JSON bytes differ:\n got: %s\nwant: %s", got, want)
			}
			var decoded syntheticWindowsReply
			if err := decodeStrictJSON(got, &decoded); err != nil {
				t.Fatalf("decodeStrictJSON(%s): %v", got, err)
			}
			if !reflect.DeepEqual(decoded, tc.embedded) {
				t.Fatalf("decoded %+v, want %+v", decoded, tc.embedded)
			}
		})
	}

	// Cross-platform extension fields and embedded struct name must be rejected under strict decode.
	var linuxOut syntheticLinuxReply
	for _, raw := range []string{`{"ready":true,"systemDNS":""}`, `{"vpnReplyBase":{"ready":true}}`} {
		if err := decodeStrictJSON([]byte(raw), &linuxOut); !errors.Is(err, errInvalidIPCFrame) {
			t.Fatalf("linux reply accepted %s: %v", raw, err)
		}
	}
	var winOut syntheticWindowsReply
	for _, raw := range []string{`{"ready":true,"helperPid":1}`, `{"service":"ready"}`, `{"vpnReplyBase":{"ready":true}}`} {
		if err := decodeStrictJSON([]byte(raw), &winOut); !errors.Is(err, errInvalidIPCFrame) {
			t.Fatalf("windows reply accepted %s: %v", raw, err)
		}
	}
}

func TestVPNIPCSyntheticFramesRoundTripLinuxAndWindows(t *testing.T) {
	policy := &share.WindowsRoutePolicy{
		IncludedRoutes:     []string{"0.0.0.0/0", "::/0"},
		ExcludedRoutes:     []string{"10.0.0.0/8"},
		IncludeAllNetworks: false,
		EnforceRoutes:      true,
		BlockWithoutVPN:    true,
		AnswerInbound:      true,
	}
	spec := &xray.FailoverSpec{
		Balancer:  "elarni-failover",
		Members:   []string{"a", "b"},
		Targets:   []xray.FailoverTarget{{URL: "http://probe.test/"}},
		Transfers: []xray.FailoverTarget{{URL: "http://transfer.test/"}},
	}

	netCfg := syntheticLinuxNetwork{
		Name:      "rv000000000001",
		Table:     20010,
		Priority:  20010,
		Mark:      0x52562ee1,
		DNSPort:   5353,
		NoIPv6:    true,
		KeepOlder: true,
	}
	linuxCmds := []syntheticLinuxCommand{
		{
			Action: "start",
			Request: vpnRequest{
				Config:            `{"inbounds":[]}`,
				AssetRevision:     strings.Repeat("a", 64),
				MemoryLimitMB:     256,
				StreamMetrics:     true,
				LogLevel:          "warning",
				ReuseSession:      true,
				TCPMaxConnections: 512,
				UDPMaxConnections: 256,
				RoutePolicy:       policy,
				RecordDiagnostics: true,
				Failover:          spec,
			},
			Network:    netCfg,
			Owner:      1000,
			AssetSizes: map[string]int{"geoip.dat": 128},
		},
		{Action: "stop", Hold: true},
		{Action: "stop", Release: true},
		{Action: "reload", Request: vpnRequest{Config: `{"routing":{}}`, RoutePolicy: policy, Failover: spec}, Network: netCfg},
		{Action: "pause"},
	}
	for _, want := range linuxCmds {
		var wire bytes.Buffer
		if err := writeIPCFrame(&wire, want); err != nil {
			t.Fatalf("write linux %s: %v", want.Action, err)
		}
		var prefix uint32
		if err := binary.Read(bytes.NewReader(wire.Bytes()[:4]), binary.LittleEndian, &prefix); err != nil {
			t.Fatal(err)
		}
		if int(prefix) != wire.Len()-4 {
			t.Fatalf("little-endian length prefix %d, body len %d", prefix, wire.Len()-4)
		}
		var got syntheticLinuxCommand
		if err := readIPCFrame(&wire, &got); err != nil {
			t.Fatalf("read linux %s: %v", want.Action, err)
		}
		if !reflect.DeepEqual(got, want) || wire.Len() != 0 {
			t.Fatalf("linux %s round-trip got %+v (rem %d), want %+v", want.Action, got, wire.Len(), want)
		}
	}

	winHandshakes := []syntheticWindowsHandshake{
		{
			Version:           1,
			Config:            `{"inbounds":[]}`,
			Assets:            map[string]int{"geoip.dat": 64, "geosite.dat": 32},
			AssetRevision:     strings.Repeat("b", 64),
			MemoryLimitMB:     512,
			LogLevel:          "info",
			StreamMetrics:     true,
			TCPMaxConnections: 1024,
			UDPMaxConnections: 512,
			RoutePolicy:       policy,
			RecordDiagnostics: true,
			Failover:          spec,
		},
		{Version: 1, Action: "stop", Hold: true},
		{Version: 1, Action: "stop", Release: true},
		{Version: 1, Action: "reload", Config: `{"routing":{}}`, AssetRevision: strings.Repeat("b", 64), RoutePolicy: policy, Failover: spec},
		{Version: 1, AssetRevision: strings.Repeat("b", 64), ReuseAssets: true},
	}
	for _, want := range winHandshakes {
		var wire bytes.Buffer
		if err := writeIPCFrame(&wire, want); err != nil {
			t.Fatalf("write windows %q: %v", want.Action, err)
		}
		var got syntheticWindowsHandshake
		if err := readIPCFrame(&wire, &got); err != nil {
			t.Fatalf("read windows %q: %v", want.Action, err)
		}
		if !reflect.DeepEqual(got, want) || wire.Len() != 0 {
			t.Fatalf("windows %q round-trip got %+v (rem %d), want %+v", want.Action, got, wire.Len(), want)
		}
	}
}

func TestVPNRequestFailoverAbsentNullAndPresent(t *testing.T) {
	absentJSON := `{"configJSON":"{}"}`
	nullJSON := `{"configJSON":"{}","failover":null}`
	presentJSON := `{"configJSON":"{}","failover":{"balancer":"elarni-failover","members":["a","b"],"targets":[{"url":"http://probe.test/"}]}}`

	absentReq, err := decodeVPNRequest(json.RawMessage(absentJSON))
	if err != nil || absentReq.Failover != nil {
		t.Fatalf("absent failover: req=%+v err=%v", absentReq, err)
	}
	nullReq, err := decodeVPNRequest(json.RawMessage(nullJSON))
	if err != nil || nullReq.Failover != nil {
		t.Fatalf("null failover: req=%+v err=%v", nullReq, err)
	}
	presentReq, err := decodeVPNRequest(json.RawMessage(presentJSON))
	if err != nil || presentReq.Failover == nil || presentReq.Failover.Balancer != "elarni-failover" ||
		!reflect.DeepEqual(presentReq.Failover.Members, []string{"a", "b"}) ||
		len(presentReq.Failover.Targets) != 1 || presentReq.Failover.Targets[0].URL != "http://probe.test/" {
		t.Fatalf("present failover: req=%+v err=%v", presentReq, err)
	}

	// Both absent and explicit-null failover omit "failover" when marshaled (matching Linux & Windows wire).
	for name, req := range map[string]vpnRequest{"absent": absentReq, "null": nullReq} {
		encoded, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(encoded, []byte(`"failover"`)) {
			t.Fatalf("%s failover marshaled with key: %s", name, encoded)
		}
	}
	presentEncoded, err := json.Marshal(presentReq)
	if err != nil || !bytes.Contains(presentEncoded, []byte(`"failover":{`)) {
		t.Fatalf("present failover marshal: %s (%v)", presentEncoded, err)
	}

	// Reload sameSession: absent and explicit null are equivalent; nil vs non-nil requires restart.
	strip := func(r *vpnRequest) { r.Config, r.ReuseSession = "", false }
	if !sameSession(absentReq, nullReq, strip) {
		t.Fatal("absent and explicit null failover should share a reload session")
	}
	if sameSession(absentReq, presentReq, strip) || sameSession(presentReq, nullReq, strip) {
		t.Fatal("nil vs non-null failover must require a restart on reload")
	}

	// Synthetic Linux command and Windows handshake frames accept all three failover forms
	// (including a populated network field matching production linuxCommand).
	for _, raw := range []string{
		`{"action":"start","request":{"configJSON":"{}"},"network":{"name":"rv1","table":20010,"priority":20010,"mark":1,"dnsPort":5353}}`,
		`{"action":"start","request":{"configJSON":"{}","failover":null},"network":{"name":"rv1","table":20010,"priority":20010,"mark":1,"dnsPort":5353,"noIPv6":true}}`,
		`{"action":"reload","request":{"configJSON":"{}","failover":{"balancer":"elarni-failover","members":["a"],"targets":[{"url":"http://probe.test/"}]}},"network":{"name":"rv1","table":20010,"priority":20010,"mark":1,"dnsPort":5353,"keepOlder":true}}`,
	} {
		var cmd syntheticLinuxCommand
		if err := readIPCFrame(bytes.NewReader(makeRawFrame(t, uint32(len(raw)), []byte(raw))), &cmd); err != nil {
			t.Fatalf("linux command %s: %v", raw, err)
		}
	}
	for _, raw := range []string{
		`{"version":1,"action":"reload","config":"{}"}`,
		`{"version":1,"action":"reload","config":"{}","failover":null}`,
		`{"version":1,"action":"reload","config":"{}","failover":{"balancer":"elarni-failover","members":["a"],"targets":[{"url":"http://probe.test/"}]}}`,
	} {
		var hs syntheticWindowsHandshake
		if err := readIPCFrame(bytes.NewReader(makeRawFrame(t, uint32(len(raw)), []byte(raw))), &hs); err != nil {
			t.Fatalf("windows handshake %s: %v", raw, err)
		}
	}

	// Malformed or unknown fields inside failover are rejected strictly.
	for _, bad := range []string{
		`{"configJSON":"{}","failover":"invalid"}`,
		`{"configJSON":"{}","failover":{"balancer":"b","unknown":true}}`,
	} {
		if _, err := decodeVPNRequest(json.RawMessage(bad)); err == nil || err.Error() != "invalid_vpn_request" {
			t.Fatalf("bad failover %s: got %v, want invalid_vpn_request", bad, err)
		}
	}
}

func TestVPNIPCFramingRejectsEmptyOversizedTruncatedUnknownAndTrailing(t *testing.T) {
	t.Run("empty and oversized lengths rejected without reading body", func(t *testing.T) {
		sentinelIO := errors.New("unexpected body read")
		for _, length := range []uint32{0, maxMessage + 1, 0xffffffff} {
			var header [4]byte
			binary.LittleEndian.PutUint32(header[:], length)
			reader := &errAfterReader{prefix: header[:], err: sentinelIO}
			var reply syntheticLinuxReply
			err := readIPCFrame(reader, &reply)
			if !errors.Is(err, errInvalidIPCFrame) {
				t.Fatalf("length %#x: got %v, want errInvalidIPCFrame", length, err)
			}
		}
	})

	t.Run("incremental read avoids upfront allocation on truncated maxMessage frame", func(t *testing.T) {
		frame := makeRawFrame(t, maxMessage, []byte(`{"r"`))
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		for range 8 {
			var reply syntheticWindowsReply
			err := readIPCFrame(bytes.NewReader(frame), &reply)
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("truncated maxMessage frame: got %v, want io.ErrUnexpectedEOF", err)
			}
		}
		runtime.ReadMemStats(&after)
		// 8 × 16 MiB pre-allocations would exceed 128 MiB; incremental reads of 4 bytes stay tiny.
		if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 4*1024*1024 {
			t.Fatalf("incremental read allocated %d bytes for 8×4B truncated maxMessage frames", allocated)
		}
	})

	t.Run("clean EOF and truncated headers and truncated body", func(t *testing.T) {
		var reply syntheticLinuxReply
		if err := readIPCFrame(bytes.NewReader(nil), &reply); !errors.Is(err, io.EOF) {
			t.Fatalf("empty stream: got %v, want io.EOF", err)
		}
		for _, n := range []int{1, 2, 3} {
			if err := readIPCFrame(bytes.NewReader(make([]byte, n)), &reply); !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("truncated %d-byte header: got %v, want io.ErrUnexpectedEOF", n, err)
			}
		}
		truncatedBody := makeRawFrame(t, 32, []byte(`{"ready":t`))
		if err := readIPCFrame(bytes.NewReader(truncatedBody), &reply); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("truncated body: got %v, want io.ErrUnexpectedEOF", err)
		}
	})

	t.Run("reader IO errors propagate raw", func(t *testing.T) {
		headerErr := errors.New("header_io_failure")
		var reply syntheticLinuxReply
		if err := readIPCFrame(&errAfterReader{err: headerErr}, &reply); !errors.Is(err, headerErr) {
			t.Fatalf("header IO error: got %v, want %v", err, headerErr)
		}
		bodyErr := errors.New("body_io_failure")
		var header [4]byte
		binary.LittleEndian.PutUint32(header[:], 16)
		if err := readIPCFrame(&errAfterReader{prefix: append(header[:], `{"re`...), err: bodyErr}, &reply); !errors.Is(err, bodyErr) {
			t.Fatalf("body IO error: got %v, want %v", err, bodyErr)
		}
	})

	t.Run("unknown fields, malformed JSON, whitespace-only, and trailing tokens rejected", func(t *testing.T) {
		badPayloads := []string{
			`{"ready":true,"extra":true}`,
			`{"ready":true} {"ready":false}`,
			`{"ready":true} null`,
			`{"ready":true} garbage`,
			`{"ready":"not-a-bool"}`,
			`   `,
			`{`,
		}
		for _, raw := range badPayloads {
			var reply syntheticLinuxReply
			err := readIPCFrame(bytes.NewReader(makeRawFrame(t, uint32(len(raw)), []byte(raw))), &reply)
			if !errors.Is(err, errInvalidIPCFrame) {
				t.Fatalf("payload %q: got %v, want errInvalidIPCFrame", raw, err)
			}
		}
		// Trailing whitespace after a single valid object is allowed.
		raw := "{\"ready\":true}\n  "
		var reply syntheticLinuxReply
		if err := readIPCFrame(bytes.NewReader(makeRawFrame(t, uint32(len(raw)), []byte(raw))), &reply); err != nil || !reply.Ready {
			t.Fatalf("trailing whitespace payload failed: reply=%+v err=%v", reply, err)
		}
	})

	t.Run("oversized, unmarshalable, exact-limit, and failing writes", func(t *testing.T) {
		var dst bytes.Buffer
		oversized := vpnRequest{Config: strings.Repeat("a", maxMessage)}
		if err := writeIPCFrame(&dst, oversized); !errors.Is(err, errInvalidIPCFrame) || dst.Len() != 0 {
			t.Fatalf("oversized write: err=%v written=%d", err, dst.Len())
		}
		if err := writeIPCFrame(&dst, make(chan int)); !errors.Is(err, errInvalidIPCFrame) || dst.Len() != 0 {
			t.Fatalf("unmarshalable write: err=%v written=%d", err, dst.Len())
		}
		// Exact maxMessage payload succeeds and round-trips.
		overhead, err := json.Marshal(syntheticWindowsReply{})
		if err != nil {
			t.Fatal(err)
		}
		// Add `"adapter":"..."` overhead: `,"adapter":""` is 13 bytes.
		exactAdapter := strings.Repeat("x", maxMessage-len(overhead)-len(`,"adapter":""`))
		exactReply := syntheticWindowsReply{vpnReplyBase: vpnReplyBase{Adapter: exactAdapter}}
		encodedExact, err := json.Marshal(exactReply)
		if err != nil || len(encodedExact) != maxMessage {
			t.Fatalf("exact test fixture length %d, want %d (%v)", len(encodedExact), maxMessage, err)
		}
		var exactWire bytes.Buffer
		if err := writeIPCFrame(&exactWire, exactReply); err != nil {
			t.Fatalf("exact maxMessage write failed: %v", err)
		}
		var decodedExact syntheticWindowsReply
		if err := readIPCFrame(&exactWire, &decodedExact); err != nil || decodedExact.Adapter != exactAdapter {
			t.Fatalf("exact maxMessage read failed: err=%v len=%d", err, len(decodedExact.Adapter))
		}
		writeErr := errors.New("broken_pipe")
		fw := &failingWriter{err: writeErr}
		if err := writeIPCFrame(fw, syntheticLinuxReply{vpnReplyBase: vpnReplyBase{Ready: true}}); !errors.Is(err, writeErr) {
			t.Fatalf("failing writer: got %v, want %v", err, writeErr)
		}
	})
}

func TestVPNIPCReloadFailurePreservesStreamFraming(t *testing.T) {
	gen := uint64(3)
	dnsReason := ""
	status := &xray.FailoverStatus{Seq: 1, Active: "primary"}

	t.Run("linux stream", func(t *testing.T) {
		frames := []syntheticLinuxReply{
			{vpnReplyBase: vpnReplyBase{Ready: true, Adapter: "rv000000000001"}, PID: 777},
			{vpnReplyBase: vpnReplyBase{Ready: false, Error: "vpn_reload_failed"}},
			{vpnReplyBase: vpnReplyBase{Ready: true, Adapter: "rv000000000001", Error: "vpn_reload_restart"}, PID: 777},
			{vpnReplyBase: vpnReplyBase{PathGeneration: &gen, Failover: status}},
			{vpnReplyBase: vpnReplyBase{Ready: true}, PID: 777},
		}
		var stream bytes.Buffer
		for _, frame := range frames {
			if err := writeIPCFrame(&stream, frame); err != nil {
				t.Fatal(err)
			}
		}
		for i, want := range frames {
			var got syntheticLinuxReply
			if err := readIPCFrame(&stream, &got); err != nil {
				t.Fatalf("frame %d: %v", i, err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("frame %d: got %+v, want %+v", i, got, want)
			}
		}
		var extra syntheticLinuxReply
		if err := readIPCFrame(&stream, &extra); !errors.Is(err, io.EOF) {
			t.Fatalf("after last frame: got %v, want io.EOF", err)
		}
	})

	t.Run("windows stream", func(t *testing.T) {
		frames := []syntheticWindowsReply{
			{vpnReplyBase: vpnReplyBase{Ready: true, Adapter: "elarni-tun-1"}},
			{vpnReplyBase: vpnReplyBase{Ready: false, Error: "vpn_reload_failed"}},
			{vpnReplyBase: vpnReplyBase{Ready: true, Adapter: "elarni-tun-1", Error: "vpn_reload_restart"}},
			{vpnReplyBase: vpnReplyBase{PathGeneration: &gen, Failover: status}, SystemDNS: &dnsReason},
			{vpnReplyBase: vpnReplyBase{Ready: true}},
		}
		var stream bytes.Buffer
		for _, frame := range frames {
			if err := writeIPCFrame(&stream, frame); err != nil {
				t.Fatal(err)
			}
		}
		for i, want := range frames {
			var got syntheticWindowsReply
			if err := readIPCFrame(&stream, &got); err != nil {
				t.Fatalf("frame %d: %v", i, err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("frame %d: got %+v, want %+v", i, got, want)
			}
		}
		var extra syntheticWindowsReply
		if err := readIPCFrame(&stream, &extra); !errors.Is(err, io.EOF) {
			t.Fatalf("after last frame: got %v, want io.EOF", err)
		}
	})
}

func TestDecodeVPNRequestBoundsValidation(t *testing.T) {
	prevLevel := xray.LogLevel()
	t.Cleanup(func() { _ = xray.SetLogLevel(prevLevel) })

	for _, okPayload := range []string{
		`{"configJSON":"{}","memoryLimitMB":0,"tcpMaxConnections":0,"udpMaxConnections":0,"logLevel":""}`,
		`{"configJSON":"{}","memoryLimitMB":4096,"tcpMaxConnections":4096,"udpMaxConnections":4096,"logLevel":"warning"}`,
	} {
		if _, err := decodeVPNRequest(json.RawMessage(okPayload)); err != nil {
			t.Fatalf("valid payload %s rejected: %v", okPayload, err)
		}
	}

	for _, badPayload := range []string{
		`{"configJSON":"{}","memoryLimitMB":-1}`,
		`{"configJSON":"{}","memoryLimitMB":4097}`,
		`{"configJSON":"{}","tcpMaxConnections":-1}`,
		`{"configJSON":"{}","tcpMaxConnections":4097}`,
		`{"configJSON":"{}","udpMaxConnections":-1}`,
		`{"configJSON":"{}","udpMaxConnections":4097}`,
		`{"configJSON":"{}","logLevel":"bogus"}`,
		`{"configJSON":"{}","unknownField":1}`,
		`{"configJSON":"{}","routePolicy":{"unknownField":1}}`,
		`{"configJSON":"{}"} {"configJSON":"{}"}`,
	} {
		if _, err := decodeVPNRequest(json.RawMessage(badPayload)); err == nil || err.Error() != "invalid_vpn_request" {
			t.Fatalf("invalid payload %s: got %v, want invalid_vpn_request", badPayload, err)
		}
	}
}
