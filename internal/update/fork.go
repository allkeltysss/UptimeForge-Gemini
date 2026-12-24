package update

import (
	"crypto/ed25519"
	"strings"

	"github.com/wh3r3ar3you/uptimeforge/internal/version"
)

// A fork signs its agents with its own key, named at build time
// (version.ReleaseKey). It replaces upstream's keys rather than joining
// them: an agent of the fork must not be turned into an upstream one by
// whatever hub it talks to.
func init() {
	ReleaseKeys = buildKeys(version.ReleaseKey, ReleaseKeys)
}

// buildKeys are the keys a build named, or def when it named none. A typo is
// a build mistake, so it panics at start, like mustPublicKey.
func buildKeys(named string, def []ed25519.PublicKey) []ed25519.PublicKey {
	if strings.TrimSpace(named) == "" {
		return def
	}
	keys, err := ParsePublicKeys(named)
	if err != nil {
		panic("update: bad release key of this build " + named)
	}
	return keys
}

// ForkBuild says v is a build this fork made without a release key
// ("gemini-<commit>"). It is not a release version, so such an agent takes
// no updates: it has to be updated by hand once, to a signed build.
func ForkBuild(v string) bool { return strings.HasPrefix(v, "gemini-") }
