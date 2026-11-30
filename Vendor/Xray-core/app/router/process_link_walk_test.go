package router

import (
	"io/fs"
	"strings"
	"testing"
)

// Windows follows the links of a path it opens, and one that leads to a share makes it sign in to
// that server, as the core's account. So a rule's path is walked first, a name at a time from its
// drive's root: each link is read where it is, and one that leads off the local fixed drives is
// not followed, nor is anything opened through it.
func TestRulePathLinksAreReadBeforeThePathIsOpened(t *testing.T) {
	// C: and D: are local fixed drives; Z: is a mapped or removable one.
	local := func(path string) bool {
		if len(path) < 3 || path[1] != ':' || path[2] != '\\' && path[2] != '/' {
			return false
		}
		drive := path[0] | 0x20
		return drive == 'c' || drive == 'd'
	}
	const (
		file = iota
		folder
		link     // a symbolic link
		junction // a mount point: Go reports it as irregular
		cloud    // a reparse point that is no link, such as a cloud file
	)
	type entry struct {
		kind   int
		target string
	}
	for _, c := range []struct {
		name      string
		disk      map[string]entry
		path      string
		walked    string
		elsewhere bool
	}{
		{"no link", map[string]entry{
			`C:\tools`: {kind: folder}, `C:\tools\app`: {kind: folder}, `C:\tools\app\tool.exe`: {kind: file},
		}, `C:\tools\app\tool.exe`, `C:\tools\app\tool.exe`, false},
		{"forward slashes", map[string]entry{
			`C:\tools`: {kind: folder}, `C:\tools\tool.exe`: {kind: file},
		}, `C:/tools/tool.exe`, `C:\tools\tool.exe`, false},
		{"a folder linked to a share", map[string]entry{
			`C:\tools`: {kind: folder}, `C:\tools\app`: {link, `\\host\share`},
		}, `C:\tools\app\tool.exe`, "", true},
		{"a junction to a share's device path", map[string]entry{
			`C:\tools`: {kind: folder}, `C:\tools\app`: {junction, `\\?\UNC\host\share`},
		}, `C:\tools\app\tool.exe`, "", true},
		{"a program linked to a mapped drive", map[string]entry{
			`C:\tools`: {kind: folder}, `C:\tools\tool.exe`: {link, `Z:\tool.exe`},
		}, `C:\tools\tool.exe`, "", true},
		{"a junction to a volume without a letter", map[string]entry{
			`C:\mnt`: {junction, `\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\`},
		}, `C:\mnt\tool.exe`, "", true},
		{"Scoop's current junction", map[string]entry{
			`C:\scoop`: {kind: folder}, `C:\scoop\apps`: {kind: folder}, `C:\scoop\apps\git`: {kind: folder},
			`C:\scoop\apps\git\current`: {junction, `C:\scoop\apps\git\2.47.1`}, `C:\scoop\apps\git\2.47.1`: {kind: folder},
			`C:\scoop\apps\git\2.47.1\git.exe`: {kind: file},
		}, `C:\scoop\apps\git\current\git.exe`, `C:\scoop\apps\git\2.47.1\git.exe`, false},
		{"to another local drive", map[string]entry{
			`C:\tools`: {link, `D:\tools`}, `D:\tools`: {kind: folder}, `D:\tools\tool.exe`: {kind: file},
		}, `C:\tools\tool.exe`, `D:\tools\tool.exe`, false},
		{"a relative link", map[string]entry{
			`C:\apps`: {kind: folder}, `C:\apps\current`: {link, `v2`}, `C:\apps\v2`: {kind: folder}, `C:\apps\v2\tool.exe`: {kind: file},
		}, `C:\apps\current\tool.exe`, `C:\apps\v2\tool.exe`, false},
		{"a relative link out of its folder", map[string]entry{
			`C:\apps`: {kind: folder}, `C:\apps\x`: {kind: folder}, `C:\apps\x\current`: {link, `..\v2`},
			`C:\apps\v2`: {kind: folder}, `C:\apps\v2\tool.exe`: {kind: file},
		}, `C:\apps\x\current\tool.exe`, `C:\apps\v2\tool.exe`, false},
		{"a link from the drive's root", map[string]entry{
			`C:\apps`: {kind: folder}, `C:\apps\current`: {link, `\opt\v2`}, `C:\opt`: {kind: folder},
			`C:\opt\v2`: {kind: folder}, `C:\opt\v2\tool.exe`: {kind: file},
		}, `C:\apps\current\tool.exe`, `C:\opt\v2\tool.exe`, false},
		{"a link to a folder that holds a link to a share", map[string]entry{
			`C:\a`: {link, `C:\b\c`}, `C:\b`: {kind: folder}, `C:\b\c`: {link, `\\host\share\c`},
		}, `C:\a\tool.exe`, "", true},
		{"a loop of links", map[string]entry{
			`C:\a`: {link, `C:\b`}, `C:\b`: {link, `C:\a`},
		}, `C:\a\tool.exe`, "", false},
		{"a name on the way is gone", map[string]entry{
			`C:\tools`: {kind: folder},
		}, `C:\tools\app\tool.exe`, "", false},
		{"a cloud file is opened where it is", map[string]entry{
			`C:\OneDrive`: {kind: cloud}, `C:\OneDrive\tool.exe`: {kind: file},
		}, `C:\OneDrive\tool.exe`, `C:\OneDrive\tool.exe`, false},
		{"a share itself", map[string]entry{}, `Z:\tool.exe`, "", true},
	} {
		var asked []string
		lstat := func(path string) (fs.FileMode, error) {
			asked = append(asked, path)
			e, ok := c.disk[path]
			if !ok {
				return 0, fs.ErrNotExist
			}
			switch e.kind {
			case folder:
				return fs.ModeDir, nil
			case link:
				return fs.ModeSymlink, nil
			case junction, cloud:
				return fs.ModeIrregular, nil
			}
			return 0, nil
		}
		readlink := func(path string) (string, error) {
			asked = append(asked, path)
			if e := c.disk[path]; e.kind == link || e.kind == junction {
				return e.target, nil
			}
			return "", fs.ErrInvalid
		}
		walked, elsewhere := localRuleLinks(c.path, lstat, readlink, local)
		if walked != c.walked || elsewhere != c.elsewhere {
			t.Errorf("%s: %q walked to %q, elsewhere %v; want %q, %v", c.name, c.path, walked, elsewhere, c.walked, c.elsewhere)
		}
		// Nothing is asked about but local paths, and none through a link that was not read.
		for _, path := range asked {
			if !local(path) {
				t.Errorf("%s: asked about %q, off the local fixed drives", c.name, path)
			}
			for name, e := range c.disk {
				if (e.kind == link || e.kind == junction) && strings.HasPrefix(strings.ToLower(path), strings.ToLower(name)+`\`) {
					t.Errorf("%s: asked about %q, through the link %q", c.name, path, name)
				}
			}
		}
	}
}
