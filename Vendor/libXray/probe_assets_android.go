//go:build android

package libXray

import "time"

// holdProbeAssets keeps directory's geofiles loaded, once some probe has read them, until shortly
// after release. A batch of probes starts its cores one after another while every probe's timeout runs, so each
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
	if held.expiry != nil {
		held.expiry.Stop()
		held.expiry = nil
	}
	return func() {
		androidAssets.Lock()
		defer androidAssets.Unlock()
		if held.users--; held.users > 0 {
			return
		}
		var expiry *time.Timer
		expiry = time.AfterFunc(heldFilesLinger, func() {
			androidAssets.Lock()
			defer androidAssets.Unlock()
			// Stop does not wait for a call that already began: a later hold has cleared or replaced expiry.
			if held.expiry == expiry {
				delete(androidAssets.held, name)
			}
		})
		held.expiry = expiry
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
