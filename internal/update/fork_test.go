package update

import (
	"crypto/ed25519"
	"encoding/base64"
	"testing"
)

// A build that names its own key trusts that key only: upstream's must not
// stay next to it.
func TestBuildKeys(t *testing.T) {
	upstream, _ := newKey(t)
	own, _ := newKey(t)
	next, _ := newKey(t)
	def := []ed25519.PublicKey{upstream}
	b64 := base64.StdEncoding.EncodeToString

	if got := buildKeys("", def); len(got) != 1 || !got[0].Equal(upstream) {
		t.Errorf("no key named: %x, want upstream's", got)
	}
	if got := buildKeys(b64(own), def); len(got) != 1 || !got[0].Equal(own) {
		t.Errorf("own key named: %x, want only it", got)
	}
	if got := buildKeys(b64(own)+","+b64(next), def); len(got) != 2 || !got[0].Equal(own) || !got[1].Equal(next) {
		t.Errorf("two keys named: %x", got)
	}
	defer func() {
		if recover() == nil {
			t.Error("a broken key was accepted")
		}
	}()
	buildKeys(b64(own[:31]), def)
}

func TestForkBuild(t *testing.T) {
	for v, want := range map[string]bool{"gemini-b58a927": true, "2026.1224.1031": false, "0.8.3": false, "dev": false, "": false} {
		if got := ForkBuild(v); got != want {
			t.Errorf("ForkBuild(%q) = %v", v, got)
		}
	}
	// The versions of the fork's signed builds (images.yml: year, month and
	// day, hour and minute) are releases, in order, and newer than any
	// upstream release an agent's state volume may still hold.
	order := []string{"0.8.3", "0.9.0", "1.4.2", "2026.1224.5", "2026.1224.1031", "2026.1224.2359", "2026.1225.0", "2027.101.0", "2027.1001.930"}
	for i, v := range order {
		if !IsRelease(v) {
			t.Errorf("%s is not a release version", v)
		}
		if i > 0 && Compare(order[i-1], v) >= 0 {
			t.Errorf("%s is not older than %s", order[i-1], v)
		}
	}
}
