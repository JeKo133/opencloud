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
	"testing"
)

func TestDiscoverLocalCandidate(t *testing.T) {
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
		Schema: 1, Channel: "local", Version: "9.3.0+11111111", Sequence: 1,
		SourceCommit: "1111111111111111111111111111111111111111",
	}}
	distribution, active := t.TempDir(), t.TempDir()
	if err := os.Chmod(active, 0700); err != nil {
		t.Fatal(err)
	}
	if result, err := discoverLocalCandidate(distribution, active, state, key, false); err != nil || result.Candidate != nil {
		t.Fatalf("empty distribution: %+v %v", result, err)
	}
	writeBundle := func(directory, sequence uint64, body string) string {
		t.Helper()
		dir := filepath.Join(distribution, fmt.Sprintf("release-%d", directory))
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		commit := fmt.Sprintf("%040x", sequence)
		m := ForkManifest{Schema: 1, Channel: "local", Version: fmt.Sprintf("9.3.0+%08x", sequence),
			Sequence: sequence, SourceCommit: commit, OS: runtime.GOOS, Arch: runtime.GOARCH,
			Size: int64(len(body)), SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(body))),
		}
		data, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		for name, content := range map[string][]byte{"manifest.json": data, "manifest.sig": ed25519.Sign(priv, data), "opencloud": []byte(body)} {
			if err := os.WriteFile(filepath.Join(dir, name), content, 0600); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	writeBundle(2, 2, "second")
	newest := writeBundle(10, 10, "tenth")
	result, err := discoverLocalCandidate(distribution, active, state, key, false)
	if err != nil || result.Candidate == nil || result.Candidate.Sequence != 10 || result.Prepared != "" {
		t.Fatalf("incorrect numeric selection: %+v %v", result, err)
	}
	if err := os.WriteFile(filepath.Join(newest, "opencloud"), []byte("damaged"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := discoverLocalCandidate(distribution, active, state, key, false); err == nil {
		t.Fatal("damaged latest candidate accepted or silently skipped")
	}
	if _, err := discoverLocalCandidate(distribution, active, state, key, true); err == nil {
		t.Fatal("damaged candidate staged")
	}
	writeBundle(10, 9, "wrong sequence")
	if _, err := discoverLocalCandidate(distribution, active, state, key, false); err == nil {
		t.Fatal("directory/manifest mismatch accepted")
	}
	writeBundle(10, 10, "tenth")
	if err := os.Symlink(newest, filepath.Join(distribution, "release-11")); err != nil {
		t.Fatal(err)
	}
	if _, err := discoverLocalCandidate(distribution, active, state, key, false); err == nil {
		t.Fatal("symlinked release accepted")
	}
	if err := os.Remove(filepath.Join(distribution, "release-11")); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(active)
	if err != nil || len(entries) != 0 {
		t.Fatal("discovery or failed staging wrote files")
	}
	result, err = discoverLocalCandidate(distribution, active, state, key, true)
	if err != nil || result.Candidate == nil || result.Candidate.Sequence != 10 || result.Prepared != filepath.Join(active, "staged-10") {
		t.Fatalf("preparation failed: %+v %v", result, err)
	}
	got, err := os.ReadFile(filepath.Join(result.Prepared, "opencloud"))
	if err != nil || string(got) != "tenth" {
		t.Fatal("incorrect staged bytes")
	}
	reused, err := discoverLocalCandidate(distribution, active, state, key, true)
	if err != nil || !reused.ReusedStage || reused.Prepared != result.Prepared {
		t.Fatalf("valid stage not reused: %+v %v", reused, err)
	}
	stagedBinary := filepath.Join(result.Prepared, "opencloud")
	if err := os.WriteFile(stagedBinary, []byte("damaged"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := discoverLocalCandidate(distribution, active, state, key, true); err == nil {
		t.Fatal("damaged existing stage accepted")
	}
	got, err = os.ReadFile(stagedBinary)
	if err != nil || string(got) != "damaged" {
		t.Fatal("invalid stage overwritten")
	}
	if err := os.WriteFile(stagedBinary, []byte("tenth"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(newest, "opencloud"), []byte("damaged"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := discoverLocalCandidate(distribution, active, state, key, true); err == nil {
		t.Fatal("invalid distribution accepted via valid stage")
	}
	writeBundle(10, 10, "tenth")
	manifestPath := filepath.Join(result.Prepared, "manifest.json")
	original, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, append(original, ' '), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := discoverLocalCandidate(distribution, active, state, key, true); err == nil {
		t.Fatal("modified staged manifest accepted")
	}
	state.Release.Sequence = 10
	if result, err := discoverLocalCandidate(distribution, active, state, key, false); err != nil || result.Candidate != nil {
		t.Fatalf("replay offered: %+v %v", result, err)
	}
}
