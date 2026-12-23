package router

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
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

// Rules saved by a program's short 8.3 path, as Windows reports one that was started through it, and
// by its long path match the program, which the core names by its long path. A program whose short
// name differs in the number only is another one.
func TestRulesByAShortPathMatchTheProgram(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	folder := filepath.Join(root, "Folder With A Long Name")
	if err := os.Mkdir(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	program, other := filepath.Join(folder, "program with a long name.exe"), filepath.Join(folder, "program with another name.exe")
	for _, path := range []string{program, other} {
		if err := os.WriteFile(path, []byte("MZ"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	short := func(path string) string {
		t.Helper()
		name, err := windows.UTF16PtrFromString(path)
		if err != nil {
			t.Fatal(err)
		}
		buffer := make([]uint16, windows.MAX_LONG_PATH)
		n, err := windows.GetShortPathName(name, &buffer[0], uint32(len(buffer)))
		if err != nil {
			t.Fatal(err)
		}
		return windows.UTF16ToString(buffer[:n])
	}
	reported := filepath.ToSlash(program)
	for rule, want := range map[string]bool{
		program:                        true,
		short(program):                 true,
		"exact:" + short(program):      true,
		"children:" + short(program):   true,
		short(folder) + `\`:            true,
		"exact:" + short(folder) + `\`: true,
		short(other):                   false,
		"exact:" + short(other):        false,
	} {
		if got := NewProcessNameMatcher([]string{rule}).MatchesProcess(77, "program with a long name", reported); got != want {
			t.Errorf("rule %q matched %q: %v, want %v", rule, reported, got, want)
		}
	}
}

func sameWindowsPath(a, b string) bool {
	return normalPath(a, "windows") == normalPath(b, "windows")
}
