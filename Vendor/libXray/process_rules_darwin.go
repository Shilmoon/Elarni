package libXray

import "debug/macho"

// Service rules name Windows services.
func serviceInstalled(string) bool { return true }

// commandShim reports a macOS command that only runs the tool of its name inside Xcode or the
// Command Line Tools, which makes the connections: /usr/bin/git, /usr/bin/python3 and the others
// that xcrun selects. Its executable carries an __xcrun_shim section in its __DATA segment, in a
// universal binary for each architecture.
func commandShim(path string) bool {
	if fat, err := macho.OpenFat(path); err == nil {
		defer fat.Close()
		for _, arch := range fat.Arches {
			if xcrunShim(arch.File) {
				return true
			}
		}
		return false
	}
	file, err := macho.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	return xcrunShim(file)
}

func xcrunShim(file *macho.File) bool {
	for _, section := range file.Sections {
		if section.Seg == "__DATA" && section.Name == "__xcrun_shim" {
			return true
		}
	}
	return false
}
