//go:build linux

package updatecheck

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestInspectManagedInstallation(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	active := filepath.Join(root, "release-2")
	if err := os.Mkdir(active, 0700); err != nil {
		t.Fatal(err)
	}
	body := "active binary"
	path := filepath.Join(active, "opencloud")
	if err := os.WriteFile(path, []byte(body), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("release-2", filepath.Join(root, "current")); err != nil {
		t.Fatal(err)
	}
	key := []byte("trusted test key")
	m := ForkManifest{
		Schema: 1, Channel: "local", Version: "9.3.0+3532912c", Sequence: 2,
		SourceCommit: "3532912c4bc709e422111549b4f2f9bf9ba41990",
		OS: runtime.GOOS, Arch: runtime.GOARCH, Size: int64(len(body)),
		SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(body))),
	}
	if _, err := initializeState(active, key, m, m.Version, strings.NewReader(body)); err != nil {
		t.Fatal(err)
	}
	inspect := func(k []byte, version string) (ManagedStatus, error) {
		exe, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer exe.Close()
		return inspectManagedInstallation(root, k, version, exe)
	}
	before, err := os.ReadFile(filepath.Join(active, stateName))
	if err != nil {
		t.Fatal(err)
	}
	s, err := inspect(key, m.Version)
	if err != nil || s.Current != "release-2" || s.RecoveryRequired || s.HighestRetained != 2 || s.Installed.Release != m {
		t.Fatalf("unexpected active status: %+v, %v", s, err)
	}
	for _, name := range []string{"release-1", "release-10"} {
		if err := os.Mkdir(filepath.Join(root, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	s, err = inspect(key, m.Version)
	if err != nil || !s.RecoveryRequired || s.HighestRetained != 10 || !slices.Equal(s.RetainedSequences, []uint64{1, 2, 10}) {
		t.Fatalf("unexpected recovery status: %+v, %v", s, err)
	}
	if _, err := inspect([]byte("wrong key"), m.Version); err == nil {
		t.Fatal("wrong key accepted")
	}
	if _, err := inspect(key, "9.3.1"); err == nil {
		t.Fatal("wrong version accepted")
	}
	otherPath := filepath.Join(root, "other")
	if err := os.WriteFile(otherPath, []byte(body), 0700); err != nil {
		t.Fatal(err)
	}
	other, err := os.Open(otherPath)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if _, err := inspectManagedInstallation(root, key, m.Version, other); err == nil {
		t.Fatal("non-current executable accepted")
	}
	if err := os.Symlink("release-2", filepath.Join(root, "release-3")); err != nil {
		t.Fatal(err)
	}
	if _, err := inspect(key, m.Version); err == nil {
		t.Fatal("symlinked generation accepted")
	}
	after, err := os.ReadFile(filepath.Join(active, stateName))
	if err != nil || string(after) != string(before) {
		t.Fatal("inspection modified installed state")
	}
	if _, err := os.Lstat(filepath.Join(root, ".update.lock")); !os.IsNotExist(err) {
		t.Fatal("inspection unexpectedly created a lock file")
	}
}
