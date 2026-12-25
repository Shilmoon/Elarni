//go:build (darwin && !ios) || windows || (linux && !android)

package libXray

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/xtls/libxray/xray"
	"github.com/xtls/xray-core/app/dispatcher"
)

// A children or identity test starts a copy of the test binary, another program, which connects
// here and stays.
func TestHelperChildDials(t *testing.T) {
	address := os.Getenv("ELARNI_CHILD_DIALS")
	if address == "" {
		return
	}
	connection, err := net.DialTimeout("tcp", address, 5*time.Second)
	if err == nil {
		_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
		_, err = connection.Write([]byte("ping"))
	}
	reply := make([]byte, 4)
	if err == nil {
		_, err = io.ReadFull(connection, reply)
	}
	fmt.Printf("%s %v\n", reply, err)
	time.Sleep(30 * time.Second)
}

// dialThroughTheCore starts a core whose one per-app rule, for process, sends connections to an
// echo server and blocks all others, and starts program, which connects through the core with
// env set. It returns the program and the one connection the core lists.
func dialThroughTheCore(t *testing.T, process, program string, env ...string) (*exec.Cmd, dispatcher.RecentConnection) {
	t.Helper()
	inbound := startPerAppCore(t, process)
	before, err := xray.ReadConnections(0, 0)
	if err != nil {
		t.Fatal(err)
	}

	command := exec.Command(program, "-test.run=^TestHelperChildDials$")
	command.Env = append(append(os.Environ(), env...), "ELARNI_CHILD_DIALS=127.0.0.1:"+strconv.Itoa(inbound))
	output, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = command.Process.Kill(); _ = command.Wait() })
	// The block rule would close the connection unanswered.
	if line, err := bufio.NewReader(output).ReadString('\n'); err != nil || line != "ping <nil>\n" {
		t.Fatalf("%s was not routed by the rule %q: %q %v", program, process, line, err)
	}
	result, err := xray.ReadConnections(before.Epoch, before.Seq)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Connections) != 1 {
		t.Fatalf("connections %+v", result)
	}
	return command, result.Connections[0]
}

// "children:<rule>" routes the programs a listed app starts, as Claude starts Claude Code, and
// the connections view names the app that started each.
func TestChildrenRuleRoutesTheProgramsAnAppStarts(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if resolved, err := filepath.EvalSymlinks(self); err == nil {
		self = resolved
	}
	binary, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		dir = resolved
	}
	helper := filepath.Join(dir, "helper")
	if runtime.GOOS == "windows" {
		helper += ".exe"
	}
	if err := os.WriteFile(helper, binary, 0o700); err != nil {
		t.Fatal(err)
	}

	// The started program takes its parent's rule.
	command, entry := dialThroughTheCore(t, "children:"+self, helper)
	if entry.Owner != "found" || entry.PID != command.Process.Pid || !samePath(entry.Path, helper) || entry.Kind != "direct" ||
		len(entry.Rules) != 1 || entry.Rules[0] != "elarni-per-app-listed-0" || !samePath(entry.Via, self) {
		t.Fatalf("entry %+v, want %s started by %s", entry, helper, self)
	}
}
