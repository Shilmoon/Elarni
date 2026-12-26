package shadowquic

import (
	"bufio"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// Artifact returns a file built from native/elarni-shadowquic: the tests need the client
// program, the client library and the test server. `cargo build -p elarni-shadowquic --lib
// --bins --examples` puts them in target/debug; ELARNI_SHADOWQUIC_ARTIFACTS names
// another directory.
func Artifact(t testing.TB, name string) string {
	t.Helper()
	directory := os.Getenv("ELARNI_SHADOWQUIC_ARTIFACTS")
	if directory == "" {
		// go test runs in the package's directory; a source path from runtime.Caller is not a
		// file path under -trimpath.
		directory, _ = filepath.Abs(filepath.Join("..", "..", "..", "..", "target", "debug"))
	}
	path := filepath.Join(directory, filepath.FromSlash(name))
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("%s is missing; run `cargo build -p elarni-shadowquic --lib --bins --examples`: %v", path, err)
	}
	return path
}

func executable(name string) string {
	if runtime.GOOS == "windows" {
		return name + ".exe"
	}
	return name
}

// UseClientProgram points the outbound at the client program the tests built.
func UseClientProgram(t testing.TB) {
	path := Artifact(t, executable("elarni-shadowquic"))
	clientProgram = func() (string, error) { return path, nil }
}

var TCPEcho, UDPEcho = tcpEcho, udpEchoServer

// onlyProgram makes the outbound start the client program even where a client is
// linked into the test.
func onlyProgram(t testing.TB) {
	UseClientProgram(t)
	startClient = startProgram
	t.Cleanup(func() { startClient = startNative })
}

// StartTestServer runs a ShadowQUIC server on 127.0.0.1 (user "user", password "pass",
// server name "localhost") until the test ends and returns its port.
func StartTestServer(t testing.TB) uint16 {
	t.Helper()
	return startTestServerOn(t, "127.0.0.1:0")
}

// StartTestServerBehind runs the server with its requests leaving through the SOCKS5 server
// at the address socks.
func StartTestServerBehind(t testing.TB, socks string) uint16 {
	t.Helper()
	return startTestServerOn(t, "127.0.0.1:0", socks)
}

// startTestServerOn runs the test server on the address listen ("[::1]:0": IPv6), its requests
// leaving directly or through a SOCKS5 server.
func startTestServerOn(t testing.TB, listen string, socks ...string) uint16 {
	t.Helper()
	command := exec.Command(Artifact(t, "examples/"+executable("shadowquic-test-server")), append([]string{listen}, socks...)...)
	input, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		input.Close()
		command.Wait()
	})
	var answer struct {
		Port uint16 `json:"port"`
	}
	line, err := bufio.NewReader(output).ReadBytes('\n')
	if err != nil || json.Unmarshal(line, &answer) != nil || answer.Port == 0 {
		t.Fatalf("the test server gave no port: %q %v", line, err)
	}
	return answer.Port
}
