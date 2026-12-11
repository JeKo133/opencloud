//go:build linux

package updatecheck

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"syscall"

	"golang.org/x/sys/unix"
)

const stateName = "installed.json"

// InitInstalledState provisions state once, from a signed manifest matching
// the actual running executable. The administrator must trust the state
// directory and its ancestors, and provision the key independently.
func InitInstalledState(dir, keyPath, manifestPath, signaturePath, currentVersion string) (InstalledState, error) {
	if err := privateStateDir(dir); err != nil {
		return InstalledState{}, err
	}
	key, err := readBoundedFile(keyPath, maxManifestSize)
	if err != nil {
		return InstalledState{}, err
	}
	data, err := readBoundedFile(manifestPath, maxManifestSize)
	if err != nil {
		return InstalledState{}, err
	}
	sig, err := readBoundedFile(signaturePath, ed25519.SignatureSize)
	if err != nil {
		return InstalledState{}, err
	}
	m, err := verifyManifest(key, data, sig, runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return InstalledState{}, err
	}
	exe, err := os.Open("/proc/self/exe")
	if err != nil {
		return InstalledState{}, err
	}
	defer exe.Close()
	return initializeState(dir, key, m, currentVersion, exe)
}

// LoadInstalledState checks the recorded version, key and executable before
// returning the installed sequence. Missing or inconsistent state fails closed.
func LoadInstalledState(dir, keyPath, currentVersion string) (InstalledState, error) {
	key, err := readBoundedFile(keyPath, maxManifestSize)
	if err != nil {
		return InstalledState{}, err
	}
	exe, err := os.Open("/proc/self/exe")
	if err != nil {
		return InstalledState{}, err
	}
	defer exe.Close()
	return loadState(dir, key, currentVersion, exe)
}

func privateStateDir(dir string) error {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return fmt.Errorf("state directory must be an absolute clean path")
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode().Perm() != 0700 || st.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("state directory must be owned by the effective user with mode 0700")
	}
	return nil
}

func keyDigest(key []byte) string {
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:])
}

func checkInstalled(s InstalledState, key []byte, currentVersion string, exe io.Reader) error {
	m := s.Release
	if s.Schema != 1 || m.Schema != 1 || m.Channel != "local" || m.Sequence == 0 ||
		m.OS != runtime.GOOS || m.Arch != runtime.GOARCH ||
		m.Size <= 0 || m.Size > maxAssetSize || !canonicalHex(m.SourceCommit, 20) ||
		!canonicalHex(m.SHA256, sha256.Size) {
		return fmt.Errorf("invalid installed state")
	}
	if s.KeySHA256 != keyDigest(key) {
		return fmt.Errorf("state trust key mismatch")
	}
	if m.Version != currentVersion {
		return fmt.Errorf("state version does not match the running binary")
	}
	return verifyBinary(m, exe)
}

func initializeState(dir string, key []byte, m ForkManifest, currentVersion string, exe io.Reader) (InstalledState, error) {
	if err := privateStateDir(dir); err != nil {
		return InstalledState{}, err
	}
	s := InstalledState{Schema: 1, Release: m, KeySHA256: keyDigest(key)}
	if err := checkInstalled(s, key, currentVersion, exe); err != nil {
		return InstalledState{}, err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return InstalledState{}, err
	}
	f, err := os.CreateTemp(dir, ".installed-*")
	if err != nil {
		return InstalledState{}, err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err := f.Write(append(data, '\n')); err != nil {
		return InstalledState{}, err
	}
	if err := f.Sync(); err != nil {
		return InstalledState{}, err
	}
	if err := f.Close(); err != nil {
		return InstalledState{}, err
	}
	// Publish with a single link, even if the process stops immediately after rename.
	if err := unix.Renameat2(unix.AT_FDCWD, f.Name(), unix.AT_FDCWD, filepath.Join(dir, stateName), unix.RENAME_NOREPLACE); err != nil {
		return InstalledState{}, fmt.Errorf("initialize state without overwrite: %w", err)
	}
	d, err := os.Open(dir)
	if err != nil {
		return InstalledState{}, err
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return InstalledState{}, fmt.Errorf("state created but directory sync failed: %w", err)
	}
	return s, nil
}

func loadState(dir string, key []byte, currentVersion string, exe io.Reader) (InstalledState, error) {
	if err := privateStateDir(dir); err != nil {
		return InstalledState{}, err
	}
	f, err := openRegular(filepath.Join(dir, stateName))
	if err != nil {
		return InstalledState{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return InstalledState{}, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) || info.Mode().Perm() != 0600 || st.Nlink != 1 {
		return InstalledState{}, fmt.Errorf("state file must be owned by the effective user with mode 0600 and one link")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxManifestSize+1))
	if err != nil {
		return InstalledState{}, err
	}
	if len(data) > maxManifestSize {
		return InstalledState{}, fmt.Errorf("installed state exceeds size limit")
	}
	var s InstalledState
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&s); err != nil {
		return InstalledState{}, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return InstalledState{}, fmt.Errorf("unexpected trailing state data")
	}
	if err := checkInstalled(s, key, currentVersion, exe); err != nil {
		return InstalledState{}, err
	}
	return s, nil
}
