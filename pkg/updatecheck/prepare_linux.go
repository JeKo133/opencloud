//go:build linux

package updatecheck

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"golang.org/x/sys/unix"
)

// PrepareForkRelease copies a signed candidate into protected local staging.
// It never replaces the running binary or advances installed state.
func PrepareForkRelease(dir, keyPath, manifestPath, signaturePath, binaryPath, currentVersion string) (string, error) {
	if err := privateStateDir(dir); err != nil {
		return "", err
	}
	key, err := readBoundedFile(keyPath, maxManifestSize)
	if err != nil {
		return "", err
	}
	exe, err := os.Open("/proc/self/exe")
	if err != nil {
		return "", err
	}
	defer exe.Close()
	state, err := loadState(dir, key, currentVersion, exe)
	if err != nil {
		return "", err
	}
	data, err := readBoundedFile(manifestPath, maxManifestSize)
	if err != nil {
		return "", err
	}
	sig, err := readBoundedFile(signaturePath, ed25519.SignatureSize)
	if err != nil {
		return "", err
	}
	source, err := openRegular(binaryPath)
	if err != nil {
		return "", err
	}
	defer source.Close()
	return prepareCandidate(dir, state, key, data, sig, source)
}

func prepareCandidate(dir string, state InstalledState, key, data, sig []byte, source io.Reader) (string, error) {
	if err := privateStateDir(dir); err != nil {
		return "", err
	}
	if state.KeySHA256 != keyDigest(key) {
		return "", fmt.Errorf("state trust key mismatch")
	}
	m, err := verifyManifest(key, data, sig, runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return "", err
	}
	if err := AssessForkUpdate(m, state.Release.Version, state.Release.Sequence); err != nil {
		return "", err
	}
	temp, err := os.MkdirTemp(dir, ".prepare-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(temp)
	f, err := os.OpenFile(filepath.Join(temp, "opencloud"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	hash := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(f, hash), io.LimitReader(source, m.Size+1))
	if copyErr == nil && (n != m.Size || hex.EncodeToString(hash.Sum(nil)) != m.SHA256) {
		copyErr = fmt.Errorf("candidate binary size or SHA256 mismatch")
	}
	if copyErr == nil {
		copyErr = f.Sync()
	}
	closeErr := f.Close()
	if copyErr != nil {
		return "", copyErr
	}
	if closeErr != nil {
		return "", closeErr
	}
	for _, file := range []struct {
		name string
		data []byte
	}{
		{"manifest.json", data},
		{"manifest.sig", sig},
	} {
		if err := writePreparedFile(filepath.Join(temp, file.name), file.data); err != nil {
			return "", err
		}
	}
	if err := syncDirectory(temp); err != nil {
		return "", err
	}
	target := filepath.Join(dir, fmt.Sprintf("staged-%d", m.Sequence))
	// Linux atomic no-replace rename: never overwrite an existing candidate.
	if err := unix.Renameat2(unix.AT_FDCWD, temp, unix.AT_FDCWD, target, unix.RENAME_NOREPLACE); err != nil {
		return "", fmt.Errorf("publish prepared release without overwrite: %w", err)
	}
	if err := syncDirectory(dir); err != nil {
		return "", fmt.Errorf("candidate published at %s but directory sync failed: %w", target, err)
	}
	return target, nil
}

func writePreparedFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func syncDirectory(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
