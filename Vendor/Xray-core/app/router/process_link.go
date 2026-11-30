package router

import (
	"io/fs"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Elarni: a rule may name a program through a link: Scoop's apps\<app>\current junction,
// Homebrew's bin/node, Debian's /usr/bin/python3, a Snap's current. The system reports a
// program at the path the links lead to, so a path rule also names that path, as it names its
// own: a file or a folder, by its key or exactly. An update re-points a link, so the disk is
// asked again once its answer is stale.

// linkRule is a path rule and the path its links lead to.
type linkRule struct {
	path   string // as written, without a folder rule's last separator: what the disk is asked
	clean  string // the same as normalPath spells it, cleaned: the rule's path without links
	folder bool
	// exact takes the path the links lead to as it is written: for an "exact:" rule, and for one
	// whose path names no build, which the key of where it leads could make broader
	// (/usr/bin/python3 leads to /usr/bin/python3.12, whose key also names python3.11).
	exact bool

	target atomic.Pointer[linkTarget] // nil while no link takes the rule elsewhere
	asked  atomic.Int64               // when the disk was last asked, in Unix nanoseconds
	// asking is held while the disk is asked again, in the background; routing meanwhile takes
	// the answer that stands.
	asking sync.Mutex
}

// linkTarget is the path a rule's links lead to, as normalPath spells it (a folder's with its
// last slash), and its key.
type linkTarget struct {
	path, key string
}

// ruleLinksFresh is how long an answer of the disk about a rule's links stands. Tests change it.
var ruleLinksFresh = rulePathFresh

// ruleRealPath returns the path that a rule's path leads to through its links (realRulePath).
// Tests replace it.
var ruleRealPath = realRulePath

// newLinkRule takes a path rule as written, after "exact:", and its path as normalPath spelled
// it. The disk is asked at once, and routing waits for that first answer. Nil for a path it is
// never asked about: one that is not absolute, one on another computer (UNC) and a disk's root.
func newLinkRule(rule, path string, exact bool) *linkRule {
	if !diskRulePath(path) {
		return nil
	}
	separators := "/"
	if runtime.GOOS == "windows" {
		separators = `/\`
	}
	rule = strings.TrimRight(rule, separators)
	if rule == "" || runtime.GOOS == "windows" && len(rule) <= 2 {
		return nil
	}
	link := &linkRule{
		path:   rule,
		clean:  normalPath(filepath.Clean(rule), runtime.GOOS),
		folder: strings.HasSuffix(path, "/"),
		exact:  exact || normalPathKey(path, runtime.GOOS) == path,
	}
	link.resolve()
	return link
}

// diskRulePath reports a rule's path, as normalPath spelled it, that names a place on a disk of
// this computer: absolute, and not a UNC path, which would make Windows sign in to that server.
// Windows asks further whether the disk is a local fixed one (LocalRulePath).
func diskRulePath(path string) bool {
	if strings.HasPrefix(path, "//") {
		return false
	}
	if runtime.GOOS == "windows" {
		return len(path) > 2 && path[1] == ':' && path[2] == '/'
	}
	return strings.HasPrefix(path, "/")
}

// resolve asks the disk where the rule's links lead. Links that led off this computer's local
// disks are asked about again too, as the others: realRulePath opens nothing there, and an
// update may point them back.
func (r *linkRule) resolve() {
	real, _ := ruleRealPath(r.path)
	r.target.Store(r.targetOf(real))
	r.asked.Store(time.Now().UnixNano())
}

// targetOf returns where the rule's links lead, or nil for nowhere and for the rule's own path.
func (r *linkRule) targetOf(real string) *linkTarget {
	if real == "" {
		return nil
	}
	path := normalPath(real, runtime.GOOS)
	if path == r.clean {
		return nil
	}
	if r.folder && !strings.HasSuffix(path, "/") {
		path += "/"
	}
	target := &linkTarget{path: path}
	if !r.exact {
		target.key = normalPathKey(path, runtime.GOOS)
	}
	return target
}

// matches reports a program, by its key and its path as normalPath spelled them, at the path the
// rule's links lead to. now is when the routing decision started, in Unix nanoseconds. A stale
// answer is asked again in the background, once at a time, and routing takes the answer that
// stands meanwhile: it never waits for the disk, which a hung network mount could block.
func (r *linkRule) matches(key, path string, now int64) bool {
	if asked := r.asked.Load(); now-asked > int64(ruleLinksFresh) && r.asking.TryLock() {
		if r.asked.Load() == asked {
			go func() {
				defer r.asking.Unlock()
				r.resolve()
			}()
		} else {
			r.asking.Unlock()
		}
	}
	target := r.target.Load()
	switch {
	case target == nil:
		return false
	case r.exact && r.folder:
		return strings.HasPrefix(path, target.path)
	case r.exact:
		return path == target.path
	case r.folder:
		return strings.HasPrefix(key, target.key)
	}
	return key == target.key
}

// RuleLinkTarget returns the path that a rule's path, a file or a folder without its last
// separator, leads to through its links, where routing also matches the program: the path itself
// when no link is on the way. Empty when routing finds nothing there: the path is gone or cannot
// be read, a link leads nowhere, or off this computer's local disks.
func RuleLinkTarget(path string) string {
	if !diskRulePath(normalPath(path, runtime.GOOS)) {
		return ""
	}
	real, _ := ruleRealPath(path)
	return real
}

// ruleLinkHops bounds the links followed for one rule's path: more than any install's layout
// takes, and a loop of links ends there.
const ruleLinkHops = 40

// localRuleLinks walks a Windows path on a local fixed drive (local) from its drive's root, one
// name at a time, and puts in place of each link on the way, a symbolic link or a junction, the
// path it leads to, before anything opens the path: Windows follows the links of a path it opens,
// and one that leads to a share makes it sign in to that server. lstat tells a name's mode
// without following it, and readlink a link's target (os.Lstat and os.Readlink, which open the
// link itself); a name before them is no link, or the link's target took its place, so neither
// passes through a link. Returns the path without links, with backslashes; elsewhere when a link
// leads off the local fixed drives, which is not walked further; and "" when a name on the way is
// gone or cannot be read, or the links take more than ruleLinkHops. Windows' realRulePath walks
// with it; it opens nothing itself, so tests run it anywhere.
func localRuleLinks(path string, lstat func(string) (fs.FileMode, error), readlink func(string) (string, error),
	local func(string) bool) (walked string, elsewhere bool) {
	path = strings.ReplaceAll(path, "/", `\`)
	if !local(path) {
		return "", true
	}
	drive, names := path[:2], windowsPathNames(nil, path[3:])
	joined := func(names []string) string { return drive + `\` + strings.Join(names, `\`) }
	for i, hops := 0, 0; i < len(names); i++ {
		at := joined(names[:i+1])
		mode, err := lstat(at)
		if err != nil {
			return "", false
		}
		if mode&(fs.ModeSymlink|fs.ModeIrregular) == 0 {
			continue
		}
		target, err := readlink(at)
		if err != nil {
			continue // a reparse point that is no link, such as a cloud file: opened where it is
		}
		if hops++; hops > ruleLinkHops {
			return "", false
		}
		target = strings.ReplaceAll(target, "/", `\`)
		switch {
		case len(target) >= 2 && target[1] == ':', strings.HasPrefix(target, `\\`):
			// A drive's path, or another computer's or a device's.
		case strings.HasPrefix(target, `\`):
			target = drive + target // on the link's own drive
		default:
			target = joined(names[:i]) + `\` + target // beside the link
		}
		if len(target) < 3 || target[2] != '\\' || !local(target) {
			return "", true
		}
		// The target holds the names that follow the link, and may hold links of its own: walked
		// again from its drive's root.
		drive, names = target[:2], windowsPathNames(windowsPathNames(nil, target[3:]), strings.Join(names[i+1:], `\`))
		i = -1
	}
	return joined(names), false
}

// windowsPathNames adds a path's names, separated by backslashes, to names, as Windows reads them:
// without empty names and ".", and ".." takes the name before it away.
func windowsPathNames(names []string, path string) []string {
	for _, name := range strings.Split(path, `\`) {
		switch name {
		case "", ".":
		case "..":
			if len(names) > 0 {
				names = names[:len(names)-1]
			}
		default:
			names = append(names, name)
		}
	}
	return names
}
