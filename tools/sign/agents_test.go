package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wh3r3ar3you/uptimeforge/internal/update"
)

// agentsDir is a dir as the hub image's build leaves it: one binary per
// platform it builds.
func agentsDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, arch := range []string{"amd64", "arm64", "armv7", "mips", "mipsle"} {
		if err := os.WriteFile(filepath.Join(dir, "uptimeforge-agent_linux_"+arch), []byte("agent for "+arch), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func openIn(dir string) func(string) (io.ReadCloser, error) {
	return func(name string) (io.ReadCloser, error) { return os.Open(filepath.Join(dir, name)) }
}

// What the image build signs is what an agent installs, on every platform,
// and only as the version it was signed for.
func TestSignAgentsInstall(t *testing.T) {
	priv, pub := newPair(t)
	dir := agentsDir(t)
	env := mapEnv(map[string]string{"UF_RELEASE_KEY": priv, "UF_RELEASE_PUBKEYS": pub})
	var out, errOut bytes.Buffer
	if err := run([]string{"agents", dir, "2026.1224.1031"}, env, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "5 agents") || strings.Contains(out.String()+errOut.String(), priv) {
		t.Errorf("output %q %q", out.String(), errOut.String())
	}
	if err := run([]string{"verify", filepath.Join(dir, "checksums.txt")}, env, io.Discard, io.Discard); err != nil {
		t.Errorf("verify: %v", err)
	}
	keys, err := update.ParsePublicKeys(pub)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, arch := range []string{"amd64", "arm64", "armv7", "mips", "mipsle"} {
		state := t.TempDir()
		if err := update.Install(ctx, state, "2026.1224.1031", "linux", arch, openIn(dir), keys); err != nil {
			t.Fatalf("%s: %v", arch, err)
		}
		got, err := os.ReadFile(filepath.Join(state, "bin", "2026.1224.1031", "uptimeforge-agent"))
		if err != nil || string(got) != "agent for "+arch {
			t.Fatalf("%s: installed %q, %v", arch, got, err)
		}
	}
	// The same signed files do not pass for a later version, nor under
	// upstream's key.
	if err := update.Install(ctx, t.TempDir(), "2026.1225.900", "linux", "amd64", openIn(dir), keys); err == nil {
		t.Error("installed as another version")
	}
	if err := update.Install(ctx, t.TempDir(), "2026.1224.1031", "linux", "amd64", openIn(dir), update.ReleaseKeys); err == nil {
		t.Error("installed under a foreign key")
	}
}

func TestSignAgentsRefuses(t *testing.T) {
	priv, pub := newPair(t)
	_, other := newPair(t)
	good := map[string]string{"UF_RELEASE_KEY": priv, "UF_RELEASE_PUBKEYS": pub}
	odd := agentsDir(t)
	if err := os.WriteFile(filepath.Join(odd, "uptimeforge-agent_linux"), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		dir, version string
		env          map[string]string
	}{
		"unsigned build's version": {agentsDir(t), "gemini-b58a927", good},
		"no version":               {agentsDir(t), "", good},
		"no agents":                {t.TempDir(), "2026.1224.1031", good},
		"odd file name":            {odd, "2026.1224.1031", good},
		"no key":                   {agentsDir(t), "2026.1224.1031", map[string]string{"UF_RELEASE_PUBKEYS": pub}},
		"key agents do not trust":  {agentsDir(t), "2026.1224.1031", map[string]string{"UF_RELEASE_KEY": priv, "UF_RELEASE_PUBKEYS": other}},
	} {
		if err := run([]string{"agents", tc.dir, tc.version}, mapEnv(tc.env), io.Discard, io.Discard); err == nil {
			t.Errorf("%s: signed", name)
		}
		if _, err := os.Stat(filepath.Join(tc.dir, "checksums.txt.sig")); err == nil {
			t.Errorf("%s: wrote a .sig", name)
		}
	}
}

// 32 random bytes (openssl rand -base64 32) are a key too, and pubkey is its
// public half: the same one the full key has.
func TestSeedAndPubkey(t *testing.T) {
	priv, pub := newPair(t)
	raw, err := base64.StdEncoding.DecodeString(priv)
	if err != nil {
		t.Fatal(err)
	}
	seed := base64.StdEncoding.EncodeToString(raw[:32])
	for name, key := range map[string]string{"private key": priv, "its seed": seed, "seed with a newline": seed + "\n"} {
		var out bytes.Buffer
		if err := run([]string{"pubkey"}, mapEnv(map[string]string{"UF_RELEASE_KEY": key}), &out, io.Discard); err != nil {
			t.Errorf("%s: %v", name, err)
		} else if got := strings.TrimSpace(out.String()); got != pub {
			t.Errorf("%s: pubkey %s, want %s", name, got, pub)
		}
	}
	if err := run([]string{"pubkey"}, mapEnv(nil), io.Discard, io.Discard); err == nil {
		t.Error("pubkey without a key succeeded")
	}
}
