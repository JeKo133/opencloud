//go:build linux

package updatecheck

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestManagedActivation(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(root, "release-1")
	if err := os.Mkdir(old, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(old, "opencloud"), []byte("old binary"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("release-1", filepath.Join(root, "current")); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	state := InstalledState{Schema: 1, KeySHA256: keyDigest(key), Release: ForkManifest{
		Schema: 1, Channel: "local", Version: "9.3.0+c8a60956", Sequence: 1,
	}}
	body := "new binary"
	m := ForkManifest{
		Schema: 1, Channel: "local", Version: "9.3.0+abcdef01", Sequence: 2,
		SourceCommit: "abcdef0123456789abcdef0123456789abcdef01",
		OS: runtime.GOOS, Arch: runtime.GOARCH, Size: int64(len(body)),
		SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(body))),
	}
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, data)
	lock, err := lockInstallation(root)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if other, err := lockInstallation(root); err == nil {
		other.Close()
		t.Fatal("concurrent activation lock accepted")
	}
	for _, tt := range []struct {
		name string
		seq uint64
		data []byte
		body string
	}{
		{"wrong hash", 2, data, "bad binary"},
		{"wrong size", 2, data, "short"},
		{"wrong sequence", 3, data, body},
		{"altered manifest", 2, append(append([]byte(nil), data...), ' '), body},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := activateGeneration(root, "release-1", tt.seq, state, key, tt.data, sig, strings.NewReader(tt.body)); err == nil {
				t.Fatal("invalid activation accepted")
			}
			name, _, err := currentGeneration(root)
			if err != nil || name != "release-1" {
				t.Fatalf("current changed after failure: %s, %v", name, err)
			}
			if _, err := os.Stat(filepath.Join(root, "release-2")); !os.IsNotExist(err) {
				t.Fatal("failed activation published a generation")
			}
		})
	}
	path, err := activateGeneration(root, "release-1", 2, state, key, data, sig, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if path != filepath.Join(root, "release-2") {
		t.Fatalf("unexpected generation: %s", path)
	}
	name, n, err := currentGeneration(root)
	if err != nil || n != 2 || name != "release-2" {
		t.Fatalf("current not switched: %s, %v", name, err)
	}
	current := filepath.Join(root, "current", "opencloud")
	info, err := os.Stat(current)
	if err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("incorrect binary mode: %v", err)
	}
	binary, err := os.Open(current)
	if err != nil {
		t.Fatal(err)
	}
	defer binary.Close()
	s, err := loadState(path, key, m.Version, binary)
	if err != nil || s.Release.Sequence != 2 {
		t.Fatalf("incorrect activated state: %+v, %v", s, err)
	}
	previous, err := os.ReadFile(filepath.Join(old, "opencloud"))
	if err != nil || string(previous) != "old binary" {
		t.Fatal("previous generation modified")
	}
	if _, err := activateGeneration(root, "release-1", 2, state, key, data, sig, strings.NewReader(body)); err == nil {
		t.Fatal("stale activation accepted")
	}
	// Reproduce the published-but-not-switched filesystem state. This is a
	// controlled interruption fixture, not a supported rollback procedure.
	if err := os.Remove(filepath.Join(root, "current")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("release-1", filepath.Join(root, "current")); err != nil {
		t.Fatal(err)
	}
	if err := checkGenerationHistory(root, 1); err == nil {
		t.Fatal("ordinary activation did not detect retained generation")
	}
	if err := os.Mkdir(filepath.Join(root, "release-3"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := resumeGeneration(root, "release-1", 2, state, key, data, sig); err == nil {
		t.Fatal("recovery skipped a newer retained generation")
	}
	if err := os.Remove(filepath.Join(root, "release-3")); err != nil {
		t.Fatal(err)
	}
	newBinary := filepath.Join(root, "release-2", "opencloud")
	if err := os.WriteFile(newBinary, []byte("bad binary"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := resumeGeneration(root, "release-1", 2, state, key, data, sig); err == nil {
		t.Fatal("tampered published binary accepted")
	}
	if name, _, err := currentGeneration(root); err != nil || name != "release-1" {
		t.Fatal("failed recovery changed current")
	}
	if err := os.WriteFile(newBinary, []byte(body), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := resumeGeneration(root, "release-1", 2, state, key, append(data, ' '), sig); err == nil {
		t.Fatal("tampered staged manifest accepted")
	}
	if _, err := resumeGeneration(root, "release-1", 2, state, key, data, sig); err != nil {
		t.Fatal(err)
	}
	if name, n, err := currentGeneration(root); err != nil || name != "release-2" || n != 2 {
		t.Fatal("recovery did not switch current")
	}
	if _, err := resumeGeneration(root, "release-1", 2, state, key, data, sig); err == nil {
		t.Fatal("repeated recovery accepted")
	}
	floor, err := readHighWater(root, key)
	if err != nil || floor == nil || floor.Release != m {
		t.Fatalf("incorrect high-water record: %+v, %v", floor, err)
	}
	if err := os.Remove(filepath.Join(root, "current")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("release-1", filepath.Join(root, "current")); err != nil {
		t.Fatal(err)
	}
	// Hide the retained generation in this disposable fixture. The separate
	// high-water record must still prevent normal activation.
	if err := os.Rename(path, filepath.Join(root, ".fixture-release-2")); err != nil {
		t.Fatal(err)
	}
	if _, err := activateGeneration(root, "release-1", 2, state, key, data, sig, strings.NewReader(body)); err == nil || !strings.Contains(err.Error(), "high-water sequence") {
		t.Fatalf("normal activation bypassed high-water protection: %v", err)
	}
	if err := advanceHighWater(root, key, state.Release); err == nil {
		t.Fatal("high-water decrease accepted")
	}
	altered := m
	altered.SHA256 = strings.Repeat("a", 64)
	if err := advanceHighWater(root, key, altered); err == nil {
		t.Fatal("same-sequence manifest substitution accepted")
	}
	if _, err := readHighWater(root, []byte("wrong key")); err == nil {
		t.Fatal("wrong high-water key accepted")
	}
	if err := os.Chmod(filepath.Join(root, highWaterName), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readHighWater(root, key); err == nil {
		t.Fatal("unprotected high-water record accepted")
	}
}

func TestGenerationHistory(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"release-1", "release-2"} {
		if err := os.Mkdir(filepath.Join(root, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := checkGenerationHistory(root, 2); err != nil {
		t.Fatal(err)
	}
	if err := checkGenerationHistory(root, 1); err == nil {
		t.Fatal("newer retained generation ignored")
	}
	if err := os.Mkdir(filepath.Join(root, "release-03"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := checkGenerationHistory(root, 3); err == nil {
		t.Fatal("noncanonical generation accepted")
	}
}
