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

func TestManagedRollback(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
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
	var state InstalledState
	for n, commit := range []string{"3532912c4bc709e422111549b4f2f9bf9ba41990", "cd72f2ba3d220345e8d2b9e2312c2c13d525242f"} {
		sequence := uint64(n+1)
		dir := filepath.Join(root, fmt.Sprintf("release-%d", sequence))
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		body := fmt.Sprintf("binary-%d", sequence)
		m := ForkManifest{
			Schema: 1, Channel: "local", Version: "9.3.0+"+commit[:8], Sequence: sequence,
			SourceCommit: commit, OS: runtime.GOOS, Arch: runtime.GOARCH, Size: int64(len(body)),
			SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(body))),
		}
		data, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		for name, content := range map[string][]byte{"manifest.json": data, "manifest.sig": ed25519.Sign(priv, data), "opencloud": []byte(body)} {
			mode := os.FileMode(0600)
			if name == "opencloud" {
				mode = 0700
			}
			if err := os.WriteFile(filepath.Join(dir, name), content, mode); err != nil {
				t.Fatal(err)
			}
		}
		state, err = initializeState(dir, key, m, m.Version, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("release-2", filepath.Join(root, "current")); err != nil {
		t.Fatal(err)
	}
	lock, err := lockInstallation(root)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if _, err := rollbackGeneration(root, "release-2", 2, state, key); err == nil {
		t.Fatal("same generation accepted")
	}
	old := filepath.Join(root, "release-1", "opencloud")
	if err := os.WriteFile(old, []byte("binary-X"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := rollbackGeneration(root, "release-2", 1, state, key); err == nil {
		t.Fatal("tampered previous executable accepted")
	}
	if err := requireNoRollback(root); err != nil {
		t.Fatal("failed verification wrote rollback record")
	}
	if name, _, err := currentGeneration(root); err != nil || name != "release-2" {
		t.Fatal("failed rollback changed pointer")
	}
	if err := os.WriteFile(old, []byte("binary-1"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := rollbackGeneration(root, "release-2", 1, state, key); err != nil {
		t.Fatal(err)
	}
	if name, _, err := currentGeneration(root); err != nil || name != "release-1" {
		t.Fatal("rollback did not restore previous pointer")
	}
	if err := requireNoRollback(root); err == nil {
		t.Fatal("missing maintenance fence")
	}
	if status, err := inspectRollbackRecord(root, 1, key); err != nil || status != "pointer-restored" {
		t.Fatalf("unexpected rollback diagnosis: %s, %v", status, err)
	}
	if status, err := inspectRollbackRecord(root, 2, key); err != nil || status != "pointer-not-switched" {
		t.Fatalf("unexpected pending diagnosis: %s, %v", status, err)
	}
	if _, err := inspectRollbackRecord(root, 3, key); err == nil {
		t.Fatal("conflicting pointer accepted")
	}
	if _, err := verifyRetainedGeneration(filepath.Join(root, "release-2"), 2, key); err != nil {
		t.Fatal("newer generation damaged:", err)
	}
	if _, err := rollbackGeneration(root, "release-2", 1, state, key); err == nil {
		t.Fatal("repeat rollback accepted")
	}
	// Fixture for an interruption after publishing the maintenance fence.
	if _, err := switchGeneration(root, "release-1", "release-2"); err != nil {
		t.Fatal(err)
	}
	recordPath := filepath.Join(root, rollbackRecordName)
	before, err := os.ReadFile(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := resumeRollbackGeneration(root, "release-2", 2, state, key); err == nil {
		t.Fatal("wrong recovery target accepted")
	}
	if err := os.Chmod(recordPath, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := resumeRollbackGeneration(root, "release-2", 1, state, key); err == nil {
		t.Fatal("unprotected rollback record accepted")
	}
	if err := os.Chmod(recordPath, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(old, []byte("binary-X"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := resumeRollbackGeneration(root, "release-2", 1, state, key); err == nil {
		t.Fatal("corrupt recovery target accepted")
	}
	if name, _, err := currentGeneration(root); err != nil || name != "release-2" {
		t.Fatal("failed recovery changed pointer")
	}
	if err := os.WriteFile(old, []byte("binary-1"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := resumeRollbackGeneration(root, "release-2", 1, state, key); err != nil {
		t.Fatal(err)
	}
	if name, _, err := currentGeneration(root); err != nil || name != "release-1" {
		t.Fatal("rollback recovery did not restore pointer")
	}
	after, err := os.ReadFile(recordPath)
	if err != nil || string(before) != string(after) {
		t.Fatal("rollback recovery modified the maintenance fence")
	}
	if err := requireNoRollback(root); err == nil {
		t.Fatal("rollback recovery cleared maintenance fence")
	}
	floor, err := readHighWater(root, key)
	if err != nil || floor == nil || floor.Release != state.Release {
		t.Fatalf("rollback lowered or lost high-water record: %+v, %v", floor, err)
	}
}
