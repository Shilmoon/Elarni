package router

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// Scoop installs each app in a version's folder and links apps\<app>\current to it with a
// directory junction; Windows reports a program started through it at the version's path. A rule
// through the junction matches the program there, as a file, a folder or an exact rule.
func TestRulesThroughAJunctionMatchTheProgramItLeadsTo(t *testing.T) {
	root := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		root = resolved
	}
	at := func(parts ...string) string { return filepath.Join(append([]string{root}, parts...)...) }
	version := at("scoop", "apps", "git", "2.47.1")
	program := filepath.Join(version, "bin", "git.exe")
	if err := os.MkdirAll(filepath.Dir(program), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(program, []byte("MZ"), 0o755); err != nil {
		t.Fatal(err)
	}
	junction := func(link, target string) {
		t.Helper()
		// A junction needs no privilege, unlike a symbolic link.
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
			t.Fatalf("mklink /J %s %s: %v %s", link, target, err, out)
		}
	}
	current := at("scoop", "apps", "git", "current")
	junction(current, version)
	gone := at("scoop", "apps", "gone", "1.0")
	if err := os.MkdirAll(gone, 0o755); err != nil {
		t.Fatal(err)
	}
	dangling := at("scoop", "apps", "gone", "current")
	junction(dangling, gone)
	if err := os.Remove(gone); err != nil {
		t.Fatal(err)
	}

	// The core reports a process's path with forward slashes, in the disk's letter case.
	reported := filepath.ToSlash(program)
	for _, c := range []struct {
		name string
		rule string
		want bool
	}{
		{"a program through the junction", filepath.Join(current, "bin", "git.exe"), true},
		{"in another letter case", filepath.Join(at("Scoop", "Apps", "Git", "Current"), "bin", "GIT.EXE"), true},
		{"with forward slashes", filepath.ToSlash(filepath.Join(current, "bin", "git.exe")), true},
		{"the junction as a folder", current + `\`, true},
		{"a folder through the junction", filepath.Join(current, "bin") + `\`, true},
		{"exact, through the junction", "exact:" + filepath.Join(current, "bin", "git.exe"), true},
		{"another program", filepath.Join(current, "bin", "sh.exe"), false},
		{"a junction to nothing", filepath.Join(dangling, "bin", "git.exe"), false},
		{"a folder junction to nothing", dangling + `\`, false},
	} {
		if got := NewProcessNameMatcher([]string{c.rule}).MatchesProcess(77, "git.exe", reported); got != c.want {
			t.Errorf("%s: rule %q matched %q: %v, want %v", c.name, c.rule, reported, got, c.want)
		}
	}
	if real := RuleLinkTarget(filepath.Join(current, "bin", "git.exe")); !sameWindowsPath(real, program) {
		t.Errorf("the junction leads to %q, want %q", real, program)
	}
	if real := RuleLinkTarget(filepath.Join(dangling, "bin", "git.exe")); real != "" {
		t.Errorf("a junction to nothing leads to %q", real)
	}
}

func sameWindowsPath(a, b string) bool {
	return normalPath(a, "windows") == normalPath(b, "windows")
}
