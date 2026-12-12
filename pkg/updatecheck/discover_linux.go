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
	"strconv"
	"strings"
)

const maxDistributionEntries = 4096

// DiscoverLocalRelease checks a trusted, locally mounted release directory.
// Discovery is read-only and requires no concurrent maintenance. With prepare
// it acquires the installation lock and copies the verified candidate into
// protected staging, without activating anything.
func DiscoverLocalRelease(root, distribution, keyPath, currentVersion string, prepare bool) (LocalDiscovery, error) {
	if err := privateStateDir(root); err != nil {
		return LocalDiscovery{}, err
	}
	if prepare {
		lock, err := lockInstallation(root)
		if err != nil {
			return LocalDiscovery{}, err
		}
		defer lock.Close()
	}
	key, err := readBoundedFile(keyPath, maxManifestSize)
	if err != nil {
		return LocalDiscovery{}, err
	}
	exe, err := os.Open("/proc/self/exe")
	if err != nil {
		return LocalDiscovery{}, err
	}
	defer exe.Close()
	status, err := inspectManagedInstallation(root, key, currentVersion, exe)
	if err != nil {
		return LocalDiscovery{}, err
	}
	if status.MaintenanceBlocked {
		return LocalDiscovery{}, fmt.Errorf("maintenance blocked; recover the installation before discovery or preparation")
	}
	active := filepath.Join(root, status.Current)
	m, err := verifyRetainedGeneration(active, status.Installed.Release.Sequence, key)
	if err != nil {
		return LocalDiscovery{}, err
	}
	if m != status.Installed.Release {
		return LocalDiscovery{}, fmt.Errorf("active signed release differs from installed state")
	}
	result, err := discoverLocalCandidate(distribution, active, status.Installed, key, prepare)
	if err != nil {
		return LocalDiscovery{}, err
	}
	name, _, err := currentGeneration(root)
	if err != nil || name != status.Current {
		return LocalDiscovery{}, fmt.Errorf("current generation changed during discovery")
	}
	return result, nil
}

// newestDistributionSequence only accepts canonical release directories.
// Directory names are hints, not trusted release metadata.
func newestDistributionSequence(dir string, installed uint64) (uint64, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return 0, fmt.Errorf("distribution directory must be an absolute clean path")
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return 0, err
	}
	if !info.IsDir() {
		return 0, fmt.Errorf("distribution must be a real directory")
	}
	f, err := os.Open(dir)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if !os.SameFile(info, actual) {
		return 0, fmt.Errorf("distribution directory changed while opening")
	}
	entries, err := f.ReadDir(maxDistributionEntries + 1)
	if err != nil && err != io.EOF {
		return 0, err
	}
	if len(entries) > maxDistributionEntries {
		return 0, fmt.Errorf("too many distribution entries")
	}
	var highest uint64
	for _, entry := range entries {
		raw, ok := strings.CutPrefix(entry.Name(), "release-")
		n, err := strconv.ParseUint(raw, 10, 64)
		if !ok || err != nil || n == 0 || entry.Name() != fmt.Sprintf("release-%d", n) || !entry.IsDir() {
			return 0, fmt.Errorf("invalid distribution entry: %s", entry.Name())
		}
		if n > installed && n > highest {
			highest = n
		}
	}
	return highest, nil
}

// The signed manifest and signature used for selection are the exact bytes
// passed into preparation. No second feed lookup can change the candidate.
func discoverLocalCandidate(distribution, active string, state InstalledState, key []byte, prepare bool) (LocalDiscovery, error) {
	result := LocalDiscovery{Installed: state.Release}
	sequence, err := newestDistributionSequence(distribution, state.Release.Sequence)
	if err != nil {
		return LocalDiscovery{}, err
	}
	if sequence == 0 {
		return result, nil
	}
	dir := filepath.Join(distribution, fmt.Sprintf("release-%d", sequence))
	info, err := os.Lstat(dir)
	if err != nil {
		return LocalDiscovery{}, err
	}
	if !info.IsDir() {
		return LocalDiscovery{}, fmt.Errorf("candidate must be a real directory")
	}
	data, err := readBoundedFile(filepath.Join(dir, "manifest.json"), maxManifestSize)
	if err != nil {
		return LocalDiscovery{}, err
	}
	sig, err := readBoundedFile(filepath.Join(dir, "manifest.sig"), ed25519.SignatureSize)
	if err != nil {
		return LocalDiscovery{}, err
	}
	m, err := verifyManifest(key, data, sig, runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return LocalDiscovery{}, err
	}
	if m.Sequence != sequence {
		return LocalDiscovery{}, fmt.Errorf("distribution directory and signed sequence differ")
	}
	if err := AssessForkUpdate(m, state.Release.Version, state.Release.Sequence); err != nil {
		return LocalDiscovery{}, err
	}
	if m.SourceCommit == state.Release.SourceCommit || m.SHA256 == state.Release.SHA256 {
		return LocalDiscovery{}, fmt.Errorf("candidate must contain a distinct source commit and binary")
	}
	source, err := openRegular(filepath.Join(dir, "opencloud"))
	if err != nil {
		return LocalDiscovery{}, err
	}
	defer source.Close()
	if prepare {
		result.Prepared, result.ReusedStage, err = prepareDiscoveredCandidate(active, state, key, m, data, sig, source)
	} else {
		err = verifyBinary(m, source)
	}
	if err != nil {
		return LocalDiscovery{}, err
	}
	result.Candidate = &m
	return result, nil
}

// prepareDiscoveredCandidate is called under the managed installation lock.
// Repeated preparation may reuse only the exact, still-valid signed stage.
// The incoming candidate must also verify even when a stage already exists.
func prepareDiscoveredCandidate(active string, state InstalledState, key []byte, m ForkManifest, data, sig []byte, source io.Reader) (string, bool, error) {
	target := filepath.Join(active, fmt.Sprintf("staged-%d", m.Sequence))
	if _, err := os.Lstat(target); os.IsNotExist(err) {
		path, err := prepareCandidate(active, state, key, data, sig, source)
		return path, false, err
	} else if err != nil {
		return "", false, err
	}
	if err := privateStateDir(target); err != nil {
		return "", false, err
	}
	for _, file := range []struct {
		name string
		want []byte
		limit int64
	}{
		{"manifest.json", data, maxManifestSize},
		{"manifest.sig", sig, ed25519.SignatureSize},
	} {
		got, err := readBoundedFile(filepath.Join(target, file.name), file.limit)
		if err != nil {
			return "", false, err
		}
		if !bytes.Equal(got, file.want) {
			return "", false, fmt.Errorf("existing stage differs from signed candidate: %s", file.name)
		}
	}
	f, err := openRegular(filepath.Join(target, "opencloud"))
	if err != nil {
		return "", false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", false, err
	}
	if info.Mode().Perm() != 0600 {
		return "", false, fmt.Errorf("existing staged binary must have mode 0600")
	}
	if err := verifyBinary(m, f); err != nil {
		return "", false, fmt.Errorf("existing stage: %w", err)
	}
	if err := verifyBinary(m, source); err != nil {
		return "", false, fmt.Errorf("distribution candidate: %w", err)
	}
	if err := syncDirectory(target); err != nil {
		return "", false, err
	}
	if err := syncDirectory(active); err != nil {
		return "", false, err
	}
	return target, true, nil
}
