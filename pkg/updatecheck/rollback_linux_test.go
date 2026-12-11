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
	// Exercise forward repair from the completed rollback.
	record, err := readVerifiedRollbackRecord(root, key)
	if err != nil {
		t.Fatal(err)
	}
	restored := InstalledState{Schema: 1, Release: record.To, KeySHA256: keyDigest(key)}
	m := record.From
	m.Sequence = 3
	m.SourceCommit = "abcdef0123456789abcdef0123456789abcdef01"
	m.Version = "9.3.0+abcdef01"
	body := "repaired binary"
	m.Size = int64(len(body))
	m.SHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(body)))
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, data)
	replay, err := json.Marshal(record.From)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repairGeneration(root, "release-1", 2, restored, key, replay, ed25519.Sign(priv, replay), strings.NewReader("binary-2")); err == nil {
		t.Fatal("repair replay accepted")
	}
	if _, err := repairGeneration(root, "release-1", 3, restored, key, data, sig, strings.NewReader("bad binary")); err == nil {
		t.Fatal("corrupt repair accepted")
	}
	if _, err := os.Stat(filepath.Join(root, "release-3")); !os.IsNotExist(err) {
		t.Fatal("invalid repair published")
	}
	if _, err := repairGeneration(root, "release-1", 3, restored, key, data, sig, strings.NewReader(body)); err != nil {
		t.Fatal(err)
	}
	if status, err := inspectRollbackRecord(root, 3, key); err != nil || status != "repair-activated" {
		t.Fatalf("unexpected repair status: %s, %v", status, err)
	}
	floor, err = readHighWater(root, key)
	if err != nil || floor == nil || floor.Release != m {
		t.Fatalf("repair high-water mismatch: %+v, %v", floor, err)
	}
	// Reproduce publication and high-water advance before pointer switch.
	if _, err := switchGeneration(root, "release-3", "release-1"); err != nil {
		t.Fatal(err)
	}
	if status, err := inspectRollbackRecord(root, 1, key); err != nil || status != "repair-published" {
		t.Fatalf("unexpected published repair status: %s, %v", status, err)
	}
	alternate := append(append([]byte(nil), data...), '\n')
	if _, err := repairGeneration(root, "release-1", 3, restored, key, alternate, ed25519.Sign(priv, alternate), strings.NewReader(body)); err == nil {
		t.Fatal("repair accepted differently encoded manifest")
	}
	substitute := m
	substitute.SourceCommit = "1234567890abcdef1234567890abcdef12345678"
	substitute.Version = "9.3.0+12345678"
	changed, err := json.Marshal(substitute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repairGeneration(root, "release-1", 3, restored, key, changed, ed25519.Sign(priv, changed), strings.NewReader(body)); err == nil {
		t.Fatal("repair manifest substitution accepted")
	}
	if _, err := repairGeneration(root, "release-1", 3, restored, key, data, sig, strings.NewReader(body)); err != nil {
		t.Fatal(err)
	}
	if name, _, err := currentGeneration(root); err != nil || name != "release-3" {
		t.Fatal("repair did not activate corrected generation")
	}
	after, err = os.ReadFile(recordPath)
	if err != nil || string(before) != string(after) {
		t.Fatal("repair changed rollback fence")
	}
	if err := requireNoRollback(root); err == nil {
		t.Fatal("repair cleared maintenance fence")
	}
	repaired := InstalledState{Schema: 1, Release: m, KeySHA256: keyDigest(key)}
	if _, err := finalizeRepair(root, 2, repaired, key); err == nil {
		t.Fatal("wrong finalization sequence accepted")
	}
	archive := rejectedRecordPath(root, 2)
	if err := os.WriteFile(archive, []byte("existing archive"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := finalizeRepair(root, 3, repaired, key); err == nil {
		t.Fatal("existing rejection archive overwritten")
	}
	if err := requireNoRollback(root); err == nil {
		t.Fatal("failed finalization released fence")
	}
	if err := os.Remove(archive); err != nil {
		t.Fatal(err)
	}
	if _, err := finalizeRepair(root, 3, repaired, key); err != nil {
		t.Fatal(err)
	}
	archived, err := os.ReadFile(archive)
	if err != nil || string(archived) != string(before) {
		t.Fatal("original rollback record not preserved")
	}
	if err := requireNoRollback(root); err != nil {
		t.Fatal("finalization did not release fence:", err)
	}
	if _, err := rollbackGeneration(root, "release-3", 2, repaired, key); err == nil || !strings.Contains(err.Error(), "was rejected") {
		t.Fatalf("rejected generation accepted as rollback target: %v", err)
	}
	if _, err := finalizeRepair(root, 3, repaired, key); err == nil {
		t.Fatal("repeated finalization accepted")
	}
	floor, err = readHighWater(root, key)
	if err != nil || floor == nil || floor.Release != m {
		t.Fatal("finalization changed high-water mark")
	}
}
