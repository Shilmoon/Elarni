package router

import (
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
	exact  bool

	target atomic.Pointer[linkTarget] // nil while no link takes the rule elsewhere
	asked  atomic.Int64               // when the disk was last asked, in Unix nanoseconds
	// elsewhere is set once the links led off this computer's local disks, which are then not
	// asked again.
	elsewhere atomic.Bool
	// asking is held by the one caller that asks the disk again; the others take the answer that
	// stands.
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
// it. The disk is asked at once. Nil for a path it is never asked about: one that is not
// absolute, one on another computer (UNC) and a disk's root.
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
		exact:  exact,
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

// resolve asks the disk where the rule's links lead.
func (r *linkRule) resolve() {
	if !r.elsewhere.Load() {
		real, elsewhere := ruleRealPath(r.path)
		r.elsewhere.Store(elsewhere)
		r.target.Store(r.targetOf(real))
	}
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
// answer is asked again by one caller, and the others take the answer that stands meanwhile.
func (r *linkRule) matches(key, path string, now int64) bool {
	if asked := r.asked.Load(); now-asked > int64(ruleLinksFresh) && r.asking.TryLock() {
		if r.asked.Load() == asked {
			r.resolve()
		}
		r.asking.Unlock()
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
