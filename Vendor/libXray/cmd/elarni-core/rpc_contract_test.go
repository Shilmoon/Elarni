package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

type rpcContractFixture struct {
	APIVersion, MaxMessageBytes int
	Cases                       []struct {
		Name            string
		Request         json.RawMessage
		Response        map[string]any
		DynamicDataKeys []string
	}
	Boundaries struct {
		MalformedRequests                             []string
		OversizedRequestError, OversizedResponseError struct{ Go string }
		Cancel                                        struct{ GoExitCode int }
	}
}

func loadRPCContractFixture(t *testing.T) rpcContractFixture {
	t.Helper()
	raw, err := os.ReadFile("testdata/rpc_contract.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture rpcContractFixture
	if err := json.Unmarshal(raw, &fixture); err != nil || fixture.APIVersion != 1 || fixture.MaxMessageBytes != maxMessage || len(fixture.Cases) == 0 {
		t.Fatalf("bad fixture (err=%v api=%d max=%d cases=%d)", err, fixture.APIVersion, fixture.MaxMessageBytes, len(fixture.Cases))
	}
	return fixture
}

func assertRPCEnvelope(t *testing.T, raw string, want map[string]any, dynamicKeys []string) {
	t.Helper()
	var got map[string]any
	if err := json.Unmarshal([]byte(raw), &got); err != nil {
		t.Fatalf("unmarshal %q: %v", raw, err)
	}
	if len(dynamicKeys) > 0 {
		gotData, okGot := got["data"].(map[string]any)
		wantData, okWant := want["data"].(map[string]any)
		if !okGot || !okWant {
			t.Fatalf("missing data object in %s", raw)
		}
		for _, key := range dynamicKeys {
			if value, ok := gotData[key].(string); !ok || value == "" {
				t.Fatalf("missing non-empty dynamic key %q in %s", key, raw)
			}
			gotData[key] = wantData[key]
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %s (%#v), want %#v", raw, got, want)
	}
}

func runServeOneShot(t *testing.T, line string, invoke func(string) response) (string, int) {
	return runServe(t, line, false, invoke)
}

func runServe(t *testing.T, line string, closeInput bool, invoke func(string) response) (string, int) {
	t.Helper()
	input, parent := io.Pipe()
	output, child := io.Pipe()
	defer func() { _ = input.Close(); _ = parent.Close(); _ = output.Close(); _ = child.Close() }()
	done, writeDone, readDone := make(chan int, 1), make(chan struct{}), make(chan error, 1)
	go func() {
		done <- serve(input, child, invoke, func() error { return nil }, func() bool { return false }, nil)
		_ = child.Close()
	}()
	go func() {
		_, _ = io.WriteString(parent, line)
		if closeInput {
			_ = parent.Close()
		}
		close(writeDone)
	}()
	var out bytes.Buffer
	go func() { _, err := io.Copy(&out, output); readDone <- err }()
	select {
	case code := <-done:
		_ = input.Close()
		<-writeDone
		if err := <-readDone; err != nil {
			t.Fatal(err)
		}
		return out.String(), code
	case <-time.After(30 * time.Second): // Only against a hang: 16 MiB with the race detector take seconds.
		_ = input.Close()
		_ = parent.Close()
		<-writeDone
		t.Fatal("serve timed out")
		return "", -1
	}
}

func TestRpcContractDispatchAndServeFixtures(t *testing.T) {
	fixture := loadRPCContractFixture(t)
	for _, item := range fixture.Cases {
		t.Run(item.Name, func(t *testing.T) {
			var compact bytes.Buffer
			if err := json.Compact(&compact, item.Request); err != nil {
				t.Fatal(err)
			}
			raw := compact.String()
			result := dispatch(raw)
			if result.run || result.hold || result.session {
				t.Fatalf("unexpected lifecycle flags: %+v", result)
			}
			assertRPCEnvelope(t, result.text, item.Response, item.DynamicDataKeys)
			if wire, code := runServeOneShot(t, raw+"\n", dispatch); code != 0 || wire != result.text+"\n" {
				t.Fatalf("serve exit=%d wire=%q, want exit=0 wire=%q", code, wire, result.text+"\n")
			}
		})
	}
}

func TestRpcContractMessageSizeBoundaries(t *testing.T) {
	fixture := loadRPCContractFixture(t)
	prefix, suffix := `{"apiVersion":1,"method":"xrayVersion","payload":{`, `}}`
	pad := fixture.MaxMessageBytes - len(prefix) - len(suffix)
	exact := prefix + strings.Repeat(" ", pad) + suffix
	gotExact := dispatch(exact)
	assertRPCEnvelope(t, gotExact.text, map[string]any{"success": true, "data": map[string]any{"version": ""}}, []string{"version"})
	if wire, code := runServeOneShot(t, exact+"\n", dispatch); code != 0 || wire != gotExact.text+"\n" {
		t.Fatalf("exact 16 MiB serve exit=%d len=%d", code, len(wire))
	}
	oversized := prefix + strings.Repeat(" ", pad+1) + suffix
	assertRPCEnvelope(t, dispatch(oversized).text, map[string]any{"success": false, "error": fixture.Boundaries.OversizedRequestError.Go}, nil)
	invoked := false
	if wire, code := runServeOneShot(t, oversized+"\n", func(raw string) response { invoked = true; return dispatch(raw) }); invoked || code != 0 || wire != "" {
		t.Fatalf("oversized serve: invoked=%v code=%d wire=%q", invoked, code, wire)
	}
	overResp := nativeResponse(map[string]string{"pad": strings.Repeat("a", fixture.MaxMessageBytes)}, nil)
	assertRPCEnvelope(t, overResp, map[string]any{"success": false, "error": fixture.Boundaries.OversizedResponseError.Go}, nil)
}

func TestRpcContractMalformedPartialAndCancel(t *testing.T) {
	fixture := loadRPCContractFixture(t)
	for _, raw := range fixture.Boundaries.MalformedRequests {
		result := dispatch(raw)
		assertRPCEnvelope(t, result.text, map[string]any{"success": false, "error": "invalid_request"}, nil)
		if wire, code := runServeOneShot(t, raw+"\n", dispatch); code != 0 || wire != result.text+"\n" {
			t.Fatalf("malformed %q: code=%d wire=%q", raw, code, wire)
		}
	}
	var partialBuf bytes.Buffer
	if err := json.Compact(&partialBuf, fixture.Cases[0].Request); err != nil {
		t.Fatal(err)
	}
	partial := partialBuf.String()[:partialBuf.Len()/2]
	if wire, code := runServe(t, partial, true, dispatch); code != 0 {
		t.Fatalf("partial EOF: code=%d wire=%q", code, wire)
	} else if wire != "" {
		if !strings.HasSuffix(wire, "\n") {
			t.Fatalf("partial EOF wrote unterminated %q", wire)
		}
		assertRPCEnvelope(t, strings.TrimSuffix(wire, "\n"), map[string]any{"success": false, "error": "invalid_request"}, nil)
	}
	invoked := false
	var emptyOut bytes.Buffer
	if code := serve(strings.NewReader(""), &emptyOut, func(string) response { invoked = true; return response{} },
		func() error { return nil }, func() bool { return false }, nil); code != 0 || invoked || emptyOut.Len() != 0 {
		t.Fatalf("empty EOF: code=%d invoked=%v out=%q", code, invoked, emptyOut.String())
	}
	input, parent := io.Pipe()
	output, child := io.Pipe()
	defer func() { _ = input.Close(); _ = parent.Close(); _ = output.Close(); _ = child.Close() }()
	started, release, stopped, done := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan int, 1)
	defer close(release)
	go func() {
		done <- serve(input, child, func(string) response { close(started); <-release; return response{text: `{"success":true}`} },
			func() error { close(stopped); return nil }, func() bool { return false }, nil)
		_ = child.Close()
	}()
	_, _ = io.WriteString(parent, `{"apiVersion":1,"method":"xrayVersion","payload":{}}`+"\n")
	<-started
	_ = parent.Close()
	select {
	case code := <-done:
		if code != fixture.Boundaries.Cancel.GoExitCode {
			t.Fatalf("cancel exit=%d, want %d", code, fixture.Boundaries.Cancel.GoExitCode)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancelled serve hung")
	}
	<-stopped
	if line, err := bufio.NewReader(output).ReadString('\n'); err != io.EOF || line != "" {
		t.Fatalf("cancelled serve wrote %q (err=%v)", line, err)
	}
}
