package share

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ProviderPerApp is the per-app routing a provider suggests for this platform through Happ's
// per-app-proxy parameters (Elarni). The app offers it to the user and never applies it unasked.
type ProviderPerApp struct {
	// Mode is Elarni's: "bypass" sends the listed apps direct, "proxyOnly" every other app.
	Mode      string   `json:"mode"`
	Processes []string `json:"processes"`
	// Replace asks for this list in place of the user's; otherwise it joins theirs.
	Replace bool `json:"replace"`
}

const (
	perAppPrefix = "per-app-proxy-"
	// The limits of elarni-domain's per_app.rs.
	maxPerAppRules     = 256
	maxPerAppRuleBytes = 1024
)

// perAppKeys are the parameters a platform reads: Android's have no suffix, and Happ gives each
// desktop its own. Nil where apps cannot be routed (iOS).
type perAppKeys struct{ mode, add, set, invert string }

func perAppKeysFor(goos string) *perAppKeys {
	switch goos {
	case "android":
		return &perAppKeys{perAppPrefix + "mode", perAppPrefix + "list", perAppPrefix + "list-set", perAppPrefix + "list-invert"}
	case "windows", "linux":
	case "darwin":
		goos = "macos"
	default:
		return nil
	}
	return &perAppKeys{mode: perAppPrefix + "mode-" + goos, add: perAppPrefix + "list-" + goos + "-add", set: perAppPrefix + "list-" + goos + "-set"}
}

// perAppHeaders names every per-app header any platform reads.
func perAppHeaders() (names []string) {
	for _, goos := range []string{"android", "windows", "darwin", "linux"} {
		keys := perAppKeysFor(goos)
		for _, name := range []string{keys.mode, keys.add, keys.set, keys.invert} {
			if name != "" {
				names = append(names, name)
			}
		}
	}
	return names
}

// perAppBodyParameter reads "#per-app-proxy-mode: on", a parameter in a subscription's body.
func perAppBodyParameter(line string) (key, value string, ok bool) {
	key, value, ok = strings.Cut(line, ":")
	key = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(key, "#")))
	return key, strings.TrimSpace(value), ok && strings.HasPrefix(line, "#") && strings.HasPrefix(key, perAppPrefix)
}

// readPerApp reads the parameters of goos; a header, even an empty one, wins over the body's parameter
// of that name.
// Nil without a mode that routes by app or without an app that can be listed.
func readPerApp(headers, body map[string]string, goos string) *ProviderPerApp {
	keys := perAppKeysFor(goos)
	if keys == nil {
		return nil
	}
	read := func(key string) string {
		if value, sent := headers[key]; sent {
			return value
		}
		return body[key]
	}
	list := func(key string) []string {
		if key == "" {
			return nil
		}
		return perAppNames(read(key), goos)
	}
	var mode, opposite string
	switch strings.ToLower(strings.TrimSpace(read(keys.mode))) {
	case "on":
		mode, opposite = "proxyOnly", "bypass"
	case "bypass":
		mode, opposite = "bypass", "proxyOnly"
	default:
		return nil
	}
	set, add := list(keys.set), list(keys.add)
	offer := &ProviderPerApp{Mode: mode, Processes: uniqueNames(append(set, add...)), Replace: len(set) > 0}
	if len(offer.Processes) == 0 {
		// "Every app except these" is the other mode with these listed, which also covers the
		// apps installed later.
		offer = &ProviderPerApp{Mode: opposite, Processes: uniqueNames(list(keys.invert)), Replace: true}
	}
	if len(offer.Processes) == 0 || len(offer.Processes) > maxPerAppRules {
		return nil
	}
	return offer
}

var androidPackage = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$`)

// perAppNames reads a comma-separated list and leaves out what is no app's plain name: a path or
// a rule in Elarni's own syntax ("children:", "service:", "-1") is not the provider's to write.
func perAppNames(text, goos string) (names []string) {
	if len(text) > maxProviderText || !utf8.ValidString(text) {
		return nil
	}
	for _, name := range strings.Split(text, ",") {
		name = strings.TrimSpace(name)
		// The router reads "-1.exe" as "-1", the connections of no known program.
		if name == "" || strings.TrimSuffix(strings.ToLower(name), ".exe") == "-1" || len(name) > maxPerAppRuleBytes || strings.ContainsAny(name, `/\:"`) ||
			cleanDisplayText(name) != name || strings.ContainsFunc(name, unicode.IsControl) ||
			goos == "android" && !androidPackage.MatchString(name) ||
			goos == "linux" && strings.HasSuffix(name, ".app") { // a macOS bundle, which the apps refuse there
			continue
		}
		names = append(names, name)
	}
	return names
}

func uniqueNames(names []string) []string {
	seen := map[string]bool{}
	unique := []string{}
	for _, name := range names {
		if !seen[name] {
			seen[name] = true
			unique = append(unique, name)
		}
	}
	return unique
}
