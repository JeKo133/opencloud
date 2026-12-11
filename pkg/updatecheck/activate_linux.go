//go:build linux

package updatecheck

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// ActivateManagedRelease switches an offline, explicitly provisioned managed
// installation to a verified staged release. It does not stop or start services.
func ActivateManagedRelease(root, keyPath string, sequence uint64, currentVersion string) (string, error) {
	return transitionManagedRelease(root, keyPath, sequence, currentVersion, false)
}

// ResumeManagedRelease explicitly completes a previously published generation.
// It requires the current binary, retained signed staging and the highest
// retained generation. It does not infer that a crash actually occurred.
func ResumeManagedRelease(root, keyPath string, sequence uint64, currentVersion string) (string, error) {
	return transitionManagedRelease(root, keyPath, sequence, currentVersion, true)
}

func transitionManagedRelease(root, keyPath string, sequence uint64, currentVersion string, resume bool) (string, error) {
	if err := privateStateDir(root); err != nil {
		return "", err
	}
	lock, err := lockInstallation(root)
	if err != nil {
		return "", err
	}
	defer lock.Close()
	if err := requireNoRollback(root); err != nil {
		return "", err
	}
	name, installedSequence, err := currentGeneration(root)
	if err != nil {
		return "", err
	}
	historyLimit := installedSequence
	if resume && sequence > installedSequence {
		historyLimit = sequence
	}
	if err := checkGenerationHistory(root, historyLimit); err != nil {
		return "", err
	}
	active := filepath.Join(root, name)
	if err := privateStateDir(active); err != nil {
		return "", err
	}
	exe, err := os.Open("/proc/self/exe")
	if err != nil {
		return "", err
	}
	defer exe.Close()
	activeBinary, err := openRegular(filepath.Join(active, "opencloud"))
	if err != nil {
		return "", err
	}
	defer activeBinary.Close()
	actual, err := exe.Stat()
	if err != nil {
		return "", err
	}
	expected, err := activeBinary.Stat()
	if err != nil {
		return "", err
	}
	if !os.SameFile(actual, expected) {
		return "", fmt.Errorf("activation must be executed by the current managed binary")
	}
	key, err := readBoundedFile(keyPath, maxManifestSize)
	if err != nil {
		return "", err
	}
	state, err := loadState(active, key, currentVersion, exe)
	if err != nil {
		return "", err
	}
	if state.Release.Sequence != installedSequence {
		return "", fmt.Errorf("current generation and installed state sequence differ")
	}
	if sequence <= installedSequence {
		return "", fmt.Errorf("candidate sequence must be newer than installed sequence")
	}
	stage := filepath.Join(active, fmt.Sprintf("staged-%d", sequence))
	if err := privateStateDir(stage); err != nil {
		return "", err
	}
	data, err := readBoundedFile(filepath.Join(stage, "manifest.json"), maxManifestSize)
	if err != nil {
		return "", err
	}
	sig, err := readBoundedFile(filepath.Join(stage, "manifest.sig"), ed25519.SignatureSize)
	if err != nil {
		return "", err
	}
	if resume {
		return resumeGeneration(root, name, sequence, state, key, data, sig)
	}
	source, err := openRegular(filepath.Join(stage, "opencloud"))
	if err != nil {
		return "", err
	}
	defer source.Close()
	return activateGeneration(root, name, sequence, state, key, data, sig, source)
}

func currentGeneration(root string) (string, uint64, error) {
	name, err := os.Readlink(filepath.Join(root, "current"))
	if err != nil {
		return "", 0, err
	}
	raw, ok := strings.CutPrefix(name, "release-")
	n, err := strconv.ParseUint(raw, 10, 64)
	if !ok || err != nil || n == 0 || name != fmt.Sprintf("release-%d", n) {
		return "", 0, fmt.Errorf("invalid current generation target")
	}
	return name, n, nil
}

// checkGenerationHistory fails closed if a newer generation is already
// present. An interrupted publication or manual pointer rollback requires
// explicit recovery, not another activation. This relies on retained history.
func checkGenerationHistory(root string, current uint64) error {
	sequences, err := generationSequences(root)
	if err != nil {
		return err
	}
	for _, n := range sequences {
		if n > current {
			return fmt.Errorf("newer generation %d already exists; inspect installation and recover before activation", n)
		}
	}
	return nil
}

// generationSequences lists canonical retained directory names only.
func generationSequences(root string) ([]uint64, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	sequences := make([]uint64, 0)
	for _, entry := range entries {
		raw, ok := strings.CutPrefix(entry.Name(), "release-")
		if !ok {
			continue
		}
		n, err := strconv.ParseUint(raw, 10, 64)
		if err != nil || n == 0 || entry.Name() != fmt.Sprintf("release-%d", n) || !entry.IsDir() {
			return nil, fmt.Errorf("invalid managed generation entry: %s", entry.Name())
		}
		sequences = append(sequences, n)
	}
	slices.Sort(sequences)
	return sequences, nil
}

func lockInstallation(root string) (*os.File, error) {
	fd, err := unix.Open(filepath.Join(root, ".update.lock"), unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), ".update.lock")
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		f.Close()
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0777 != 0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
		f.Close()
		return nil, fmt.Errorf("invalid installation lock file")
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("installation is locked: %w", err)
	}
	return f, nil
}

// activateGeneration is called with the exclusive installation lock held.
// The supplied state has already been checked against the executing binary.
func activateGeneration(root, oldName string, sequence uint64, state InstalledState, key, data, sig []byte, source io.Reader) (string, error) {
	name, currentSequence, err := currentGeneration(root)
	if err != nil {
		return "", err
	}
	if name != oldName || currentSequence != state.Release.Sequence || state.KeySHA256 != keyDigest(key) {
		return "", fmt.Errorf("installed state changed or trust key mismatch")
	}
	if err := checkHighWater(root, key, state.Release, sequence, false); err != nil {
		return "", err
	}
	m, err := verifyManifest(key, data, sig, runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return "", err
	}
	if m.Sequence != sequence {
		return "", fmt.Errorf("candidate manifest sequence mismatch")
	}
	if err := AssessForkUpdate(m, state.Release.Version, state.Release.Sequence); err != nil {
		return "", err
	}
	if err := publishGeneration(root, key, m, data, sig, source); err != nil {
		return "", err
	}
	if err := advanceHighWater(root, key, m); err != nil {
		return "", fmt.Errorf("generation published but high-water persistence failed: %w", err)
	}
	return switchGeneration(root, oldName, fmt.Sprintf("release-%d", sequence))
}

// publishGeneration requires the installation lock and a verified manifest.
// It verifies the copied executable and publishes without overwriting history.
func publishGeneration(root string, key []byte, m ForkManifest, data, sig []byte, source io.Reader) error {
	temp, err := os.MkdirTemp(root, ".activate-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(temp)
	path := filepath.Join(temp, "opencloud")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	n, copyErr := io.Copy(f, io.LimitReader(source, m.Size+1))
	if copyErr == nil && n != m.Size {
		copyErr = fmt.Errorf("candidate binary size mismatch")
	}
	if copyErr == nil {
		copyErr = f.Sync()
	}
	closeErr := f.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	// Hash the actual copied bytes, not the original staging path.
	copied, err := openRegular(path)
	if err != nil {
		return err
	}
	_, stateErr := initializeState(temp, key, m, m.Version, copied)
	if stateErr == nil {
		stateErr = copied.Chmod(0700)
	}
	if stateErr == nil {
		stateErr = copied.Sync()
	}
	closeErr = copied.Close()
	if stateErr != nil {
		return stateErr
	}
	if closeErr != nil {
		return closeErr
	}
	if err := writePreparedFile(filepath.Join(temp, "manifest.json"), data); err != nil {
		return err
	}
	if err := writePreparedFile(filepath.Join(temp, "manifest.sig"), sig); err != nil {
		return err
	}
	if err := syncDirectory(temp); err != nil {
		return err
	}
	newName := fmt.Sprintf("release-%d", m.Sequence)
	target := filepath.Join(root, newName)
	if err := unix.Renameat2(unix.AT_FDCWD, temp, unix.AT_FDCWD, target, unix.RENAME_NOREPLACE); err != nil {
		return fmt.Errorf("publish new generation without overwrite: %w", err)
	}
	if err := syncDirectory(root); err != nil {
		return fmt.Errorf("new generation published but not activated: %w", err)
	}
	return nil
}

func switchGeneration(root, oldName, newName string) (string, error) {
	// Keep the previous generation. One pointer switch publishes the new
	// executable and its matching state together.
	linkDir, err := os.MkdirTemp(root, ".switch-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(linkDir)
	link := filepath.Join(linkDir, "current")
	if err := os.Symlink(newName, link); err != nil {
		return "", err
	}
	if err := syncDirectory(linkDir); err != nil {
		return "", err
	}
	name, _, err := currentGeneration(root)
	if err != nil || name != oldName {
		return "", fmt.Errorf("current generation changed before activation")
	}
	if err := os.Rename(link, filepath.Join(root, "current")); err != nil {
		return "", err
	}
	if err := syncDirectory(linkDir); err != nil {
		return "", fmt.Errorf("activation may have completed; source directory sync failed: %w", err)
	}
	if err := syncDirectory(root); err != nil {
		return "", fmt.Errorf("activation may have completed; inspect current before retrying: %w", err)
	}
	return filepath.Join(root, newName), nil
}

// resumeGeneration is called with the same exclusive lock as activation.
// The existing generation must match the exact retained signed staging manifest.
func resumeGeneration(root, oldName string, sequence uint64, state InstalledState, key, data, sig []byte) (string, error) {
	name, current, err := currentGeneration(root)
	if err != nil {
		return "", err
	}
	if name != oldName || current != state.Release.Sequence || state.KeySHA256 != keyDigest(key) {
		return "", fmt.Errorf("installed state changed or trust key mismatch")
	}
	if err := checkGenerationHistory(root, sequence); err != nil {
		return "", err
	}
	if err := checkHighWater(root, key, state.Release, sequence, true); err != nil {
		return "", err
	}
	m, err := verifyManifest(key, data, sig, runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return "", err
	}
	if m.Sequence != sequence {
		return "", fmt.Errorf("candidate manifest sequence mismatch")
	}
	if err := AssessForkUpdate(m, state.Release.Version, state.Release.Sequence); err != nil {
		return "", err
	}
	newName := fmt.Sprintf("release-%d", sequence)
	target := filepath.Join(root, newName)
	if err := privateStateDir(target); err != nil {
		return "", err
	}
	for _, file := range []struct {
		name string
		want []byte
	}{
		{"manifest.json", data},
		{"manifest.sig", sig},
	} {
		got, err := readBoundedFile(filepath.Join(target, file.name), maxManifestSize)
		if err != nil {
			return "", err
		}
		if !bytes.Equal(got, file.want) {
			return "", fmt.Errorf("published generation differs from staged %s", file.name)
		}
	}
	f, err := openRegular(filepath.Join(target, "opencloud"))
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if info.Mode().Perm() != 0700 {
		return "", fmt.Errorf("published executable must have mode 0700")
	}
	s, err := loadState(target, key, m.Version, f)
	if err != nil {
		return "", err
	}
	if s.Release != m {
		return "", fmt.Errorf("published state differs from signed manifest")
	}
	if err := syncDirectory(target); err != nil {
		return "", err
	}
	if err := syncDirectory(root); err != nil {
		return "", err
	}
	if err := advanceHighWater(root, key, m); err != nil {
		return "", fmt.Errorf("generation published but high-water persistence failed: %w", err)
	}
	return switchGeneration(root, oldName, newName)
}
