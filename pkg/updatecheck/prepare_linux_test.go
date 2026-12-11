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

func TestPrepareCandidate(t *testing.T) {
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
		Schema: 1, Channel: "local", Version: "9.3.0+21b3c293", Sequence: 1,
	}}
	binary := "candidate binary"
	m := ForkManifest{
		Schema: 1, Channel: "local", Version: "9.3.0+abcdef01", Sequence: 2,
		SourceCommit: "abcdef0123456789abcdef0123456789abcdef01",
		OS: runtime.GOOS, Arch: runtime.GOARCH,
		Size: int64(len(binary)), SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(binary))),
	}
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, data)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"wrong binary", binary + " extra"} {
		if _, err := prepareCandidate(dir, state, key, data, sig, strings.NewReader(bad)); err == nil {
			t.Fatal("invalid binary accepted")
		}
	}
	if _, err := prepareCandidate(dir, state, key, append(data, ' '), sig, strings.NewReader(binary)); err == nil {
		t.Fatal("invalid signature accepted")
	}
	replay := state
	replay.Release.Sequence = 2
	if _, err := prepareCandidate(dir, replay, key, data, sig, strings.NewReader(binary)); err == nil {
		t.Fatal("replay accepted")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("failed preparation left files: %v, %v", entries, err)
	}
	path, err := prepareCandidate(dir, state, key, data, sig, strings.NewReader(binary))
	if err != nil {
		t.Fatal(err)
	}
	if path != filepath.Join(dir, "staged-2") {
		t.Fatalf("unexpected stage path: %s", path)
	}
	for _, name := range []string{"opencloud", "manifest.json", "manifest.sig"} {
		info, err := os.Stat(filepath.Join(path, name))
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("unexpected stage file permissions: %s, %v", name, err)
		}
	}
	staged, err := os.ReadFile(filepath.Join(path, "opencloud"))
	if err != nil || string(staged) != binary {
		t.Fatalf("incorrect staged binary: %v", err)
	}
	if _, err := prepareCandidate(dir, state, key, data, sig, strings.NewReader(binary)); err == nil {
		t.Fatal("existing stage overwritten")
	}
	entries, err = os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "staged-2" {
		t.Fatalf("unexpected staging directory: %v, %v", entries, err)
	}
}
