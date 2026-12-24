package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/wh3r3ar3you/uptimeforge/internal/update"
)

// pubkey prints the public half of the private key: the image build puts it
// into the agents (version.ReleaseKey), so a fork's owner sets one secret.
func pubkey(key string, stdout io.Writer) error {
	priv, err := parsePrivateKey(key)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey)))
	return err
}

// signAgents writes checksums.txt and checksums.txt.sig for the agent
// binaries in dir: what a hub needs next to them to update its agents to
// version. GoReleaser does this for an upstream release; this is for a
// fork, whose hub image builds the agents itself.
func signAgents(dir, version, key, pubkeys string, stdout io.Writer) error {
	if !update.IsRelease(version) {
		return fmt.Errorf("%q is not a release version: no agent would install it", version)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var sums strings.Builder
	n := 0
	for _, e := range entries {
		rest, ok := strings.CutPrefix(e.Name(), "uptimeforge-agent_")
		if !ok {
			continue
		}
		goos, arch, _ := strings.Cut(strings.TrimSuffix(rest, ".exe"), "_")
		if !e.Type().IsRegular() || update.AssetName(goos, arch) != e.Name() {
			return fmt.Errorf("%s is not an agent binary by its name", e.Name())
		}
		sum, err := fileSHA256(filepath.Join(dir, e.Name()))
		if err != nil {
			return err
		}
		// The second line ties the list to the version (update.Install wants
		// it, so an old signed list cannot pass for a newer one). A release
		// has an archive of that name; here there is none, and the line
		// carries the sum of the binary itself.
		fmt.Fprintf(&sums, "%s  %s\n%s  %s\n", sum, e.Name(), sum, update.ArchiveName(version, goos, arch))
		n++
	}
	if n == 0 {
		return fmt.Errorf("no agent binaries in %s", dir)
	}
	file := filepath.Join(dir, "checksums.txt")
	if err := os.WriteFile(file, []byte(sums.String()), 0o644); err != nil {
		return err
	}
	if err := sign(file, key, pubkeys); err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "%d agents of %s signed in %s\n", n, version, dir)
	return err
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
