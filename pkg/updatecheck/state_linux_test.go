//go:build linux

package updatecheck

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestInstalledState(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	key := []byte("trusted test key")
	binary := "current binary"
	m := ForkManifest{
		Schema: 1, Channel: "local", Version: "9.3.0+a3896a2d", Sequence: 5,
		SourceCommit: "a3896a2db89b194cb40e5f3146af78c31be426ad",
		OS: runtime.GOOS, Arch: runtime.GOARCH, Size: int64(len(binary)),
		SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(binary))),
	}
	if _, err := loadState(dir, key, m.Version, strings.NewReader(binary)); err == nil {
		t.Fatal("missing state accepted")
	}
	if _, err := initializeState(dir, key, m, m.Version, strings.NewReader("wrong binary")); err == nil {
		t.Fatal("wrong binary accepted")
	}
	if _, err := initializeState(dir, key, m, m.Version, strings.NewReader(binary)); err != nil {
		t.Fatal(err)
	}
	if _, err := initializeState(dir, key, m, m.Version, strings.NewReader(binary)); err == nil {
		t.Fatal("state overwritten")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != stateName {
		t.Fatalf("unexpected state directory contents: %v, %v", entries, err)
	}
	for _, tt := range []struct {
		name    string
		key     []byte
		version string
		binary  string
		ok      bool
	}{
		{"valid", key, m.Version, binary, true},
		{"wrong key", []byte("other"), m.Version, binary, false},
		{"wrong version", key, "9.3.1", binary, false},
		{"wrong binary", key, m.Version, "wrong binary", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, err := loadState(dir, tt.key, tt.version, strings.NewReader(tt.binary))
			if (err == nil) != tt.ok {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.ok && s.Release.Sequence != 5 {
				t.Fatal("incorrect installed sequence")
			}
		})
	}
	path := filepath.Join(dir, stateName)
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadState(dir, key, m.Version, strings.NewReader(binary)); err == nil {
		t.Fatal("insecure file accepted")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := loadState(dir, key, m.Version, strings.NewReader(binary)); err == nil {
		t.Fatal("insecure directory accepted")
	}
}
