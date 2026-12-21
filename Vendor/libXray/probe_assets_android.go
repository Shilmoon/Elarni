//go:build android

package libXray

// holdProbeAssets keeps directory's geofiles loaded, once some probe has read them, until release.
// A batch of probes starts its cores one after another while every probe's timeout runs, so each
// core must not read the files and build their matchers again. A probe holds them from before it
// waits for its start until it ends.
func holdProbeAssets(directory *string) (release func()) {
	if directory == nil || *directory == "" {
		return func() {}
	}
	name := *directory
	androidAssets.Lock()
	defer androidAssets.Unlock()
	held := androidAssets.held[name]
	if held == nil {
		held = &heldFiles{}
		if androidAssets.held == nil {
			androidAssets.held = map[string]*heldFiles{}
		}
		androidAssets.held[name] = held
	}
	held.users++
	return func() {
		androidAssets.Lock()
		defer androidAssets.Unlock()
		if held.users--; held.users == 0 {
			delete(androidAssets.held, name)
		}
	}
}

// Called under the probe startup lock. Core construction retains immutable
// geodata, so restore the active runtime's readers before requests run in parallel.
func prepareProbeAssets(directory *string) (func(), error) {
	if directory == nil {
		return nil, nil
	}
	androidAssets.RLock()
	previous := androidAssets.current
	androidAssets.RUnlock()
	if err := useAndroidAssetsLocked(*directory); err != nil {
		return nil, err
	}
	return func() { installAndroidFiles(previous) }, nil
}
