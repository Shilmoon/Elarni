//go:build !windows

package router

import (
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
)

// linkedTree makes a program in a temporary folder and links that lead to it.
func linkedTree(t *testing.T) (at func(...string) string, link func(target, link string)) {
	t.Helper()
	root := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		root = resolved // macOS: /var is a link to /private/var
	}
	at = func(parts ...string) string { return filepath.Join(append([]string{root}, parts...)...) }
	link = func(target, link string) {
		t.Helper()
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	return at, link
}

func writeProgram(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("\x7fELF"), 0o755); err != nil {
		t.Fatal(err)
	}
}

// A rule may name a program through a link: Homebrew's bin/node, Debian's /usr/bin/python3, a
// Snap's current, an app's current folder. The system reports the program at the path the links
// lead to, so the rule matches it there too, as it matches its own path: a file or a folder, by
// its key or exactly, also as the app that starts other programs.
func TestRulesThroughALinkMatchTheProgramItLeadsTo(t *testing.T) {
	at, link := linkedTree(t)
	program := at("Cellar", "tool", "bin", "tool")
	writeProgram(t, program)
	writeProgram(t, at("Cellar", "tool", "bin", "helper"))
	writeProgram(t, at("Cellar", "other", "bin", "tool"))
	link(at("Cellar", "tool"), at("current"))      // a linked folder
	link(program, at("tool-link"))                 // a linked program
	link("Cellar/tool/bin", at("bin"))             // a relative link
	link(at("current", "bin"), at("chain"))        // a link to a link
	link(at("nowhere"), at("dangling"))            // a link to nothing
	link(at("dangling-loop"), at("dangling-loop")) // a link to itself
	versions := at("Cellar", "app", "1.0.1", "bin", "app")
	writeProgram(t, versions)
	link(at("Cellar", "app", "1.0.1"), at("app-current"))
	link(at("Cellar", "app", "1.0.1"), at("app-1.0")) // a link whose name names a build

	for _, c := range []struct {
		name string
		rule string
		path string
		want bool
	}{
		{"a program through a linked folder", at("current", "bin", "tool"), program, true},
		{"a linked folder", at("current") + "/", program, true},
		{"a folder through a linked folder", at("current", "bin") + "/", program, true},
		{"a linked program", at("tool-link"), program, true},
		{"a relative link", at("bin", "tool"), program, true},
		{"a link to a link", at("chain", "tool"), program, true},
		{"exact, through a linked folder", "exact:" + at("current", "bin", "tool"), program, true},
		{"exact, a linked folder", "exact:" + at("current") + "/", program, true},
		{"its own path still", at("current", "bin", "tool"), at("current", "bin", "tool"), true},
		{"another program in the folder", at("tool-link"), at("Cellar", "tool", "bin", "helper"), false},
		{"another app's program", at("current", "bin", "tool"), at("Cellar", "other", "bin", "tool"), false},
		{"another app's folder", at("current") + "/", at("Cellar", "other", "bin", "tool"), false},
		{"a link to nothing", at("dangling"), program, false},
		{"through a link to nothing", at("dangling", "tool"), program, false},
		{"a folder linked to nothing", at("dangling") + "/", program, false},
		{"a link to itself", at("dangling-loop"), program, false},
		// The rule takes the path the link leads to as it takes its own: by its key when its path
		// names a build, so another build matches; exact, or naming none, only that one.
		{"another build, by its key", at("app-1.0", "bin", "app"), at("Cellar", "app", "1.0.2", "bin", "app"), true},
		{"its build, by its key", at("app-1.0", "bin", "app"), versions, true},
		{"another build, naming none", at("app-current", "bin", "app"), at("Cellar", "app", "1.0.2", "bin", "app"), false},
		{"its build, naming none", at("app-current", "bin", "app"), versions, true},
		{"another build, exact", "exact:" + at("app-1.0", "bin", "app"), at("Cellar", "app", "1.0.2", "bin", "app"), false},
		{"its build, exact", "exact:" + at("app-current", "bin", "app"), versions, true},
	} {
		if got := NewProcessNameMatcher([]string{c.rule}).MatchesProcess(77, filepath.Base(c.path), c.path); got != c.want {
			t.Errorf("%s: rule %q matched %q: %v, want %v", c.name, c.rule, c.path, got, c.want)
		}
	}

	// The same rules as the app that starts a program: its parent is at the path the link leads to.
	previous := parentProcess
	t.Cleanup(func() { parentProcess = previous })
	parentProcess = func(pid int) (net.Process, bool) {
		if pid == 30 {
			return net.Process{PID: 20, Name: "tool", Path: program}, true
		}
		return net.Process{}, false
	}
	for _, rule := range []string{
		"children:" + at("current", "bin", "tool"),
		"children:" + at("current") + "/",
		"children:" + at("current", "bin") + "/",
		"children:" + at("tool-link"),
		"children:exact:" + at("current", "bin", "tool"),
		"children:exact:" + at("current") + "/",
	} {
		matched, via := NewProcessNameMatcher([]string{rule}).matchProcess(30, "child", "/elsewhere/child")
		if !matched || via != program {
			t.Errorf("rule %q: the program its app started matched %v via %q, want true via %q", rule, matched, via, program)
		}
	}
	if matched, _ := NewProcessNameMatcher([]string{"children:" + at("dangling", "tool")}).matchProcess(30, "child", "/elsewhere/child"); matched {
		t.Error("a children rule through a link to nothing matched")
	}
}

// An update re-points a link, as Homebrew, Scoop and Snap do: the rule follows it without a
// restart, once the answer of the disk is stale.
func TestARuleThroughALinkFollowsItWhenItIsRepointed(t *testing.T) {
	at, link := linkedTree(t)
	for _, version := range []string{"v1", "v2"} {
		writeProgram(t, at("apps", version, "tool"))
	}
	current := at("apps", "current")
	link(at("apps", "v1"), current)
	previous, parent := ruleLinksFresh, parentProcess
	t.Cleanup(func() { ruleLinksFresh, parentProcess = previous, parent })
	ruleLinksFresh = time.Hour
	parentProcess = func(int) (net.Process, bool) { return net.Process{}, false }

	rule := filepath.Join(current, "tool")
	matcher := NewProcessNameMatcher([]string{rule, "children:" + rule})
	v1, v2 := at("apps", "v1", "tool"), at("apps", "v2", "tool")
	if !matcher.MatchesProcess(77, "tool", v1) || matcher.MatchesProcess(77, "tool", v2) {
		t.Fatal("the rule does not match the program its link leads to alone")
	}
	if err := os.Remove(current); err != nil {
		t.Fatal(err)
	}
	link(at("apps", "v2"), current)
	// The answer stands for a while: a routing decision does not ask the disk.
	if !matcher.MatchesProcess(77, "tool", v1) || matcher.MatchesProcess(77, "tool", v2) {
		t.Fatal("the rule asked the disk again before its answer was stale")
	}
	refreshLinks(matcher)
	if matcher.MatchesProcess(77, "tool", v1) || !matcher.MatchesProcess(77, "tool", v2) {
		t.Fatal("the rule did not follow the link that an update re-pointed")
	}
	// A link that is gone takes the rule nowhere but its own path.
	if err := os.Remove(current); err != nil {
		t.Fatal(err)
	}
	refreshLinks(matcher)
	if matcher.MatchesProcess(77, "tool", v1) || matcher.MatchesProcess(77, "tool", v2) {
		t.Fatal("the rule matched through a link that is gone")
	}
	if !matcher.MatchesProcess(77, "tool", rule) {
		t.Fatal("the rule no longer matches its own path")
	}
}

// Routing asks the disk about a rule's links when the rule is built and then at most once in a
// while, whatever the connections: a program that matches by its path, or misses, costs no more.
func TestRulesAskTheDiskAboutLinksOnceInAWhile(t *testing.T) {
	var asked atomic.Int32
	previous := ruleRealPath
	ruleRealPath = func(path string) (string, bool) { asked.Add(1); return previous(path) }
	t.Cleanup(func() { ruleRealPath = previous })

	matcher := NewProcessNameMatcher([]string{"/opt/example/bin/tool", "/opt/example/lib/", "exact:/opt/other/tool", "curl", "flatpak:org.example.App", "relative/tool", "//server/share/tool"})
	if asked.Load() != 3 {
		t.Fatalf("building the rules asked the disk %d times, want once for each of the 3 local paths", asked.Load())
	}
	for range 100 {
		matcher.MatchesProcess(77, "tool", "/opt/example/bin/tool")
		matcher.MatchesProcess(77, "firefox", "/usr/lib/firefox/firefox")
	}
	if asked.Load() != 3 {
		t.Fatalf("200 routing decisions asked the disk %d more times", asked.Load()-3)
	}
	for _, rule := range matcher.links {
		rule.asked.Store(1)
	}
	for range 100 {
		matcher.MatchesProcess(77, "firefox", "/usr/lib/firefox/firefox")
	}
	waitForLinks(matcher)
	if asked.Load() != 6 {
		t.Fatalf("stale answers were asked again %d times, want once for each rule", asked.Load()-3)
	}
}

// waitForLinks waits until the disk has answered every link of a matcher it is being asked about
// again: whoever asks holds the rule's lock until the answer stands.
func waitForLinks(m *ProcessNameMatcher) {
	for ; m != nil; m = m.Ancestors {
		for _, rule := range m.links {
			rule.asking.Lock()
			rule.asking.Unlock()
		}
	}
}

// refreshLinks makes every link answer of a matcher stale, lets a routing decision ask the disk
// again, as it does in the background, and waits for the answers.
func refreshLinks(m *ProcessNameMatcher) {
	for matcher := m; matcher != nil; matcher = matcher.Ancestors {
		for _, rule := range matcher.links {
			rule.asked.Store(1)
			rule.matches("", "", time.Now().UnixNano())
		}
	}
	waitForLinks(m)
}

// A rule whose path names no build takes the path its link leads to as it is: /usr/bin/python3
// leads to /usr/bin/python3.12, whose key also names python3.11 and python2.7, programs the rule
// does not name. A rule whose path names a build takes where its link leads by its key, as it
// takes its own path.
func TestARuleThatNamesNoBuildTakesWhereItsLinkLeadsAsItIs(t *testing.T) {
	links := map[string]string{
		"/usr/bin/python3":         "/usr/bin/python3.12",
		"/opt/tool":                "/opt/tool-2.1",
		"/opt/jdk-21.0.2/bin/java": "/usr/lib/jvm/jdk-21.0.2/bin/java",
	}
	previousReal, previousGone := ruleRealPath, rulePathGone
	ruleRealPath = func(path string) (string, bool) { return links[path], false }
	// The rules' own paths are there, so no renamed folder is followed.
	rulePathGone = func(string, bool) bool { return false }
	t.Cleanup(func() { ruleRealPath, rulePathGone = previousReal, previousGone })
	for _, c := range []struct {
		rule, path string
		want       bool
	}{
		{"/usr/bin/python3", "/usr/bin/python3.12", true},
		{"/usr/bin/python3", "/usr/bin/python3.11", false},
		{"/usr/bin/python3", "/usr/bin/python2.7", false},
		{"/usr/bin/python3", "/usr/bin/python3", true},
		{"/opt/tool/", "/opt/tool-2.1/bin/tool", true},
		{"/opt/tool/", "/opt/tool-2.2/bin/tool", false},
		{"/opt/jdk-21.0.2/bin/java", "/usr/lib/jvm/jdk-21.0.3/bin/java", true},
		{"exact:/opt/jdk-21.0.2/bin/java", "/usr/lib/jvm/jdk-21.0.3/bin/java", false},
		{"exact:/opt/jdk-21.0.2/bin/java", "/usr/lib/jvm/jdk-21.0.2/bin/java", true},
	} {
		if got := NewProcessNameMatcher([]string{c.rule}).MatchesProcess(77, filepath.Base(c.path), c.path); got != c.want {
			t.Errorf("rule %q matched %q: %v, want %v", c.rule, c.path, got, c.want)
		}
	}
}

// A stale answer about a rule's links is asked again in the background: routing decisions take
// the answer that stands meanwhile, however long the disk takes, and one asks at a time. Only
// building the rule waits for the disk.
func TestRulesAskAboutLinksAgainInTheBackground(t *testing.T) {
	previousReal, previousFresh, previousGone := ruleRealPath, ruleLinksFresh, rulePathGone
	t.Cleanup(func() { ruleRealPath, ruleLinksFresh, rulePathGone = previousReal, previousFresh, previousGone })
	rulePathGone = func(string, bool) bool { return false }
	const v1, v2 = "/opt/apps/v1/tool", "/opt/apps/v2/tool"
	ruleRealPath = func(string) (string, bool) { return v1, false }
	matcher := NewProcessNameMatcher([]string{"/opt/apps/current/tool"})
	if !matcher.MatchesProcess(77, "tool", v1) {
		t.Fatal("building the rule did not ask the disk")
	}

	var asked atomic.Int32
	release := make(chan struct{})
	started := make(chan struct{}, 16)
	ruleRealPath = func(string) (string, bool) { asked.Add(1); started <- struct{}{}; <-release; return v2, false }
	ruleLinksFresh = 0 // every answer is stale
	var wrong atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		var group sync.WaitGroup
		for range 8 {
			group.Add(1)
			go func() {
				defer group.Done()
				for range 100 {
					if !matcher.MatchesProcess(77, "tool", v1) || matcher.MatchesProcess(77, "tool", v2) {
						wrong.Add(1)
					}
				}
			}()
		}
		group.Wait()
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		close(release)
		t.Fatal("routing decisions waited for the disk")
	}
	// The background ask may start only after the decisions are done; it then waits for the disk.
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		close(release)
		t.Fatal("the stale answer was not asked again in the background")
	}
	if wrong.Load() != 0 || asked.Load() != 1 {
		t.Fatalf("while the disk was asked: %d wrong answers of 800, asked %d times; want the answer that stands and one ask", wrong.Load(), asked.Load())
	}
	close(release)
	waitForLinks(matcher)
	if matcher.MatchesProcess(77, "tool", v1) || !matcher.MatchesProcess(77, "tool", v2) {
		t.Error("the answer the disk gave in the background does not stand")
	}
	waitForLinks(matcher) // those decisions asked again too
}

// On Windows a link that leads off the local fixed drives is not opened. Its rule asks again
// once the answer is stale, as any link's, so an update that points the link back to a local
// drive is followed.
func TestALinkThatLedOffTheLocalDrivesIsAskedAgain(t *testing.T) {
	previousReal, previousFresh, previousGone := ruleRealPath, ruleLinksFresh, rulePathGone
	t.Cleanup(func() { ruleRealPath, ruleLinksFresh, rulePathGone = previousReal, previousFresh, previousGone })
	rulePathGone = func(string, bool) bool { return false }
	ruleLinksFresh = time.Hour
	var back atomic.Bool
	ruleRealPath = func(string) (string, bool) {
		if back.Load() {
			return "/opt/apps/v2/tool", false
		}
		return "", true // off the local fixed drives
	}
	matcher := NewProcessNameMatcher([]string{"/opt/apps/current/tool", "children:/opt/apps/current/tool"})
	if matcher.MatchesProcess(77, "tool", "/opt/apps/v2/tool") {
		t.Fatal("the rule matched where no link led")
	}
	back.Store(true)
	refreshLinks(matcher)
	if !matcher.MatchesProcess(77, "tool", "/opt/apps/v2/tool") {
		t.Fatal("the rule did not follow a link pointed back to a local drive")
	}
}
