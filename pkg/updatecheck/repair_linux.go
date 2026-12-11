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
)

// RepairManagedRelease installs a newly signed release after a completed
// offline rollback. The original maintenance record stays in place.
func RepairManagedRelease(root, keyPath string, sequence uint64, currentVersion string) (string, error) {
	if err := privateStateDir(root); err != nil {
		return "", err
	}
	lock, err := lockInstallation(root)
	if err != nil {
		return "", err
	}
	defer lock.Close()
	name, current, err := currentGeneration(root)
	if err != nil {
		return "", err
	}
	active := filepath.Join(root, name)
	if err := privateStateDir(active); err != nil {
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
	f, err := openRegular(filepath.Join(active, "opencloud"))
	if err != nil {
		return "", err
	}
	defer f.Close()
	actual, err := exe.Stat()
	if err != nil {
		return "", err
	}
	expected, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !os.SameFile(actual, expected) {
		return "", fmt.Errorf("repair must be executed by the current managed binary")
	}
	state, err := loadState(active, key, currentVersion, exe)
	if err != nil {
		return "", err
	}
	if state.Release.Sequence != current {
		return "", fmt.Errorf("current generation and installed state sequence differ")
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
	source, err := openRegular(filepath.Join(stage, "opencloud"))
	if err != nil {
		return "", err
	}
	defer source.Close()
	return repairGeneration(root, name, sequence, state, key, data, sig, source)
}

func assessRepair(m ForkManifest, record rollbackRecord) error {
	if err := AssessForkUpdate(m, record.From.Version, record.From.Sequence); err != nil {
		return err
	}
	if err := AssessForkUpdate(m, record.To.Version, record.To.Sequence); err != nil {
		return err
	}
	if m.SourceCommit == record.From.SourceCommit || m.SourceCommit == record.To.SourceCommit ||
		m.SHA256 == record.From.SHA256 || m.SHA256 == record.To.SHA256 {
		return fmt.Errorf("repair must contain a distinct source commit and binary")
	}
	return nil
}

// repairGeneration is called with the installation lock and verified active
// state. An existing published repair can only be resumed with the identical
// signed manifest. No alternate candidate can supersede an incomplete repair.
func repairGeneration(root, oldName string, sequence uint64, state InstalledState, key, data, sig []byte, source io.Reader) (string, error) {
	name, current, err := currentGeneration(root)
	if err != nil {
		return "", err
	}
	if name != oldName || current != state.Release.Sequence || state.KeySHA256 != keyDigest(key) {
		return "", fmt.Errorf("installed state changed or trust key mismatch")
	}
	record, err := readVerifiedRollbackRecord(root, key)
	if err != nil {
		return "", err
	}
	if current != record.To.Sequence || state.Release != record.To {
		return "", fmt.Errorf("repair requires a completed rollback to the recorded target")
	}
	m, err := verifyManifest(key, data, sig, runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return "", err
	}
	if m.Sequence != sequence {
		return "", fmt.Errorf("candidate manifest sequence mismatch")
	}
	if err := assessRepair(m, record); err != nil {
		return "", err
	}
	floor, err := readHighWater(root, key)
	if err != nil {
		return "", err
	}
	if floor == nil || (floor.Release != record.From && floor.Release != m) {
		return "", fmt.Errorf("repair requires the exact recorded high-water manifest")
	}
	generations, err := generationSequences(root)
	if err != nil {
		return "", err
	}
	// The rollback source must still be the highest retained generation
	// unless this exact repair was already published before interruption.
	n := len(generations)
	if n < 2 {
		return "", fmt.Errorf("missing rollback history")
	}
	published := generations[n-1] == sequence
	if published {
		if n < 3 || generations[n-2] != record.From.Sequence || generations[n-3] != record.To.Sequence {
			return "", fmt.Errorf("unexpected retained repair history")
		}
	} else if generations[n-1] != record.From.Sequence || generations[n-2] != record.To.Sequence || floor.Release != record.From {
		return "", fmt.Errorf("unexpected retained repair history or high-water mark")
	}
	targetName := fmt.Sprintf("release-%d", sequence)
	if published {
		existing, err := verifyRetainedGeneration(filepath.Join(root, targetName), sequence, key)
		if err != nil {
			return "", err
		}
		if existing != m {
			return "", fmt.Errorf("published repair differs from signed staging")
		}
		for _, file := range []struct {
			name string
			want []byte
		}{{"manifest.json", data}, {"manifest.sig", sig}} {
			got, err := readBoundedFile(filepath.Join(root, targetName, file.name), maxManifestSize)
			if err != nil {
				return "", err
			}
			if !bytes.Equal(got, file.want) {
				return "", fmt.Errorf("published repair differs from staged %s", file.name)
			}
		}
		if err := syncDirectory(root); err != nil {
			return "", err
		}
	} else {
		if err := publishGeneration(root, key, m, data, sig, source); err != nil {
			return "", err
		}
	}
	if err := advanceHighWater(root, key, m); err != nil {
		return "", fmt.Errorf("repair published but high-water persistence failed: %w", err)
	}
	return switchGeneration(root, oldName, targetName)
}
