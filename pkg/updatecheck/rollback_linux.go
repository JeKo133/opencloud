//go:build linux

package updatecheck

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"github.com/Masterminds/semver"
	"golang.org/x/sys/unix"
)

const rollbackRecordName = "rollback.json"

type rollbackRecord struct {
	Schema int          `json:"schema"`
	From   ForkManifest `json:"from"`
	To     ForkManifest `json:"to"`
}

// RollbackManagedRelease explicitly returns an offline test installation to
// its immediately preceding retained, signed generation. A durable maintenance
// fence is written before the pointer switch. No data restoration is performed.
func RollbackManagedRelease(root, keyPath string, sequence uint64, currentVersion string) (string, error) {
	return transitionRollback(root, keyPath, sequence, currentVersion, false)
}

// ResumeManagedRollback finishes an already recorded offline rollback without
// clearing the maintenance fence or restoring application data.
func ResumeManagedRollback(root, keyPath string, sequence uint64, currentVersion string) (string, error) {
	return transitionRollback(root, keyPath, sequence, currentVersion, true)
}

func transitionRollback(root, keyPath string, sequence uint64, currentVersion string, resume bool) (string, error) {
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
	if !resume {
		if err := requireNoRollback(root); err != nil {
			return "", err
		}
		if err := checkGenerationHistory(root, current); err != nil {
			return "", err
		}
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
		return "", fmt.Errorf("rollback must be executed by the current managed binary")
	}
	state, err := loadState(active, key, currentVersion, exe)
	if err != nil {
		return "", err
	}
	if state.Release.Sequence != current {
		return "", fmt.Errorf("current generation and installed state sequence differ")
	}
	if resume {
		return resumeRollbackGeneration(root, name, sequence, state, key)
	}
	return rollbackGeneration(root, name, sequence, state, key)
}

func rollbackRecorded(root string) (bool, error) {
	_, err := os.Lstat(filepath.Join(root, rollbackRecordName))
	if os.IsNotExist(err) {
		return false, nil
	}
	return err == nil, err
}

func requireNoRollback(root string) error {
	found, err := rollbackRecorded(root)
	if err != nil {
		return err
	}
	if found {
		return fmt.Errorf("rollback record exists; maintenance is blocked pending explicit recovery")
	}
	return nil
}

// verifyRetainedGeneration authenticates the manifest and the exact binary,
// and checks that the stored state agrees with the manifest.
func verifyRetainedGeneration(dir string, sequence uint64, key []byte) (ForkManifest, error) {
	if err := privateStateDir(dir); err != nil {
		return ForkManifest{}, err
	}
	data, err := readBoundedFile(filepath.Join(dir, "manifest.json"), maxManifestSize)
	if err != nil {
		return ForkManifest{}, err
	}
	sig, err := readBoundedFile(filepath.Join(dir, "manifest.sig"), ed25519.SignatureSize)
	if err != nil {
		return ForkManifest{}, err
	}
	m, err := verifyManifest(key, data, sig, runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return ForkManifest{}, err
	}
	if m.Sequence != sequence {
		return ForkManifest{}, fmt.Errorf("retained generation sequence mismatch")
	}
	f, err := openRegular(filepath.Join(dir, "opencloud"))
	if err != nil {
		return ForkManifest{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return ForkManifest{}, err
	}
	if info.Mode().Perm() != 0700 {
		return ForkManifest{}, fmt.Errorf("retained executable must have mode 0700")
	}
	state, err := loadState(dir, key, m.Version, f)
	if err != nil {
		return ForkManifest{}, err
	}
	if state.Release != m {
		return ForkManifest{}, fmt.Errorf("retained state differs from signed manifest")
	}
	return m, nil
}

// rollbackGeneration requires the installation lock and verified active state.
func rollbackGeneration(root, oldName string, sequence uint64, state InstalledState, key []byte) (string, error) {
	if err := requireNoRollback(root); err != nil {
		return "", err
	}
	name, current, err := currentGeneration(root)
	if err != nil {
		return "", err
	}
	if name != oldName || current != state.Release.Sequence || state.KeySHA256 != keyDigest(key) {
		return "", fmt.Errorf("installed state changed or trust key mismatch")
	}
	generations, err := generationSequences(root)
	if err != nil {
		return "", err
	}
	if len(generations) < 2 || generations[len(generations)-1] != current || generations[len(generations)-2] != sequence {
		return "", fmt.Errorf("rollback requires the immediately preceding retained generation and no newer inactive generation")
	}
	from, err := verifyRetainedGeneration(filepath.Join(root, oldName), current, key)
	if err != nil {
		return "", err
	}
	if from != state.Release {
		return "", fmt.Errorf("active manifest differs from installed state")
	}
	if err := requireNotRejected(root, sequence); err != nil {
		return "", err
	}
	targetName := fmt.Sprintf("release-%d", sequence)
	to, err := verifyRetainedGeneration(filepath.Join(root, targetName), sequence, key)
	if err != nil {
		return "", err
	}
	oldVersion, err := semver.NewVersion(to.Version)
	if err != nil {
		return "", err
	}
	newVersion, err := semver.NewVersion(from.Version)
	if err != nil {
		return "", err
	}
	if oldVersion.Major() != newVersion.Major() || oldVersion.Minor() != newVersion.Minor() || oldVersion.GreaterThan(newVersion) {
		return "", fmt.Errorf("rollback across major/minor versions or to a higher version is not supported")
	}
	if err := advanceHighWater(root, key, from); err != nil {
		return "", err
	}
	// The fence remains even if pointer switching fails. Fail closed rather
	// than infer whether service data was changed or rollback completed.
	record, err := json.MarshalIndent(rollbackRecord{Schema: 1, From: from, To: to}, "", "  ")
	if err != nil {
		return "", err
	}
	temp, err := os.MkdirTemp(root, ".rollback-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(temp)
	path := filepath.Join(temp, rollbackRecordName)
	if err := writePreparedFile(path, append(record, '\n')); err != nil {
		return "", err
	}
	if err := syncDirectory(temp); err != nil {
		return "", err
	}
	if err := unix.Renameat2(unix.AT_FDCWD, path, unix.AT_FDCWD, filepath.Join(root, rollbackRecordName), unix.RENAME_NOREPLACE); err != nil {
		return "", err
	}
	if err := syncDirectory(temp); err != nil {
		return "", err
	}
	if err := syncDirectory(root); err != nil {
		return "", err
	}
	return switchGeneration(root, oldName, targetName)
}

// readVerifiedRollbackRecord checks protected local metadata against both
// retained signed releases. The record itself is not a signed authorization.
func readVerifiedRollbackRecord(root string, key []byte) (rollbackRecord, error) {
	path := filepath.Join(root, rollbackRecordName)
	f, err := openRegular(path)
	if err != nil {
		return rollbackRecord{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return rollbackRecord{}, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return rollbackRecord{}, err
	}
	if info.Mode().Perm() != 0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
		return rollbackRecord{}, fmt.Errorf("rollback record must be owned by the effective user with mode 0600 and one link")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxManifestSize+1))
	if err != nil {
		return rollbackRecord{}, err
	}
	if len(data) > maxManifestSize {
		return rollbackRecord{}, fmt.Errorf("rollback record exceeds size limit")
	}
	var record rollbackRecord
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&record); err != nil {
		return rollbackRecord{}, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return rollbackRecord{}, fmt.Errorf("unexpected trailing rollback record data")
	}
	if record.Schema != 1 || record.To.Sequence == 0 || record.From.Sequence <= record.To.Sequence {
		return rollbackRecord{}, fmt.Errorf("invalid rollback record")
	}
	for _, expected := range []ForkManifest{record.From, record.To} {
		dir := filepath.Join(root, fmt.Sprintf("release-%d", expected.Sequence))
		m, err := verifyRetainedGeneration(dir, expected.Sequence, key)
		if err != nil {
			return rollbackRecord{}, err
		}
		if m != expected {
			return rollbackRecord{}, fmt.Errorf("rollback record differs from signed release")
		}
	}
	return record, nil
}

// inspectRollbackRecord reports pointer position only, never service health.
func inspectRollbackRecord(root string, current uint64, key []byte) (string, error) {
	found, err := rollbackRecorded(root)
	if err != nil {
		return "", err
	}
	if !found {
		return "none", nil
	}
	record, err := readVerifiedRollbackRecord(root, key)
	if err != nil {
		return "", err
	}
	switch current {
	case record.From.Sequence:
		return "pointer-not-switched", nil
	case record.To.Sequence:
		generations, err := generationSequences(root)
		if err != nil {
			return "", err
		}
		n := len(generations)
		if n < 2 {
			return "", fmt.Errorf("missing rollback history")
		}
		if generations[n-1] == record.From.Sequence && generations[n-2] == record.To.Sequence {
			return "pointer-restored", nil
		}
		if n < 3 || generations[n-2] != record.From.Sequence || generations[n-3] != record.To.Sequence || generations[n-1] <= record.From.Sequence {
			return "", fmt.Errorf("unexpected retained repair history")
		}
		sequence := generations[n-1]
		m, err := verifyRetainedGeneration(filepath.Join(root, fmt.Sprintf("release-%d", sequence)), sequence, key)
		if err != nil {
			return "", err
		}
		if err := assessRepair(m, record); err != nil {
			return "", err
		}
		floor, err := readHighWater(root, key)
		if err != nil {
			return "", err
		}
		if floor == nil || (floor.Release != record.From && floor.Release != m) {
			return "", fmt.Errorf("published repair differs from high-water record")
		}
		return "repair-published", nil
	default:
		if current <= record.From.Sequence {
			return "", fmt.Errorf("current generation conflicts with rollback record")
		}
		m, err := verifyRetainedGeneration(filepath.Join(root, fmt.Sprintf("release-%d", current)), current, key)
		if err != nil {
			return "", err
		}
		if err := assessRepair(m, record); err != nil {
			return "", err
		}
		floor, err := readHighWater(root, key)
		if err != nil {
			return "", err
		}
		if floor == nil || floor.Release != m {
			return "", fmt.Errorf("active repair differs from high-water record")
		}
		if err := checkGenerationHistory(root, current); err != nil {
			return "", err
		}
		return "repair-activated", nil
	}
}

// resumeRollbackGeneration requires the installation lock and verified active
// state. It changes only current and never overwrites the rollback record.
func resumeRollbackGeneration(root, oldName string, sequence uint64, state InstalledState, key []byte) (string, error) {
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
	if err := requireNotRejected(root, sequence); err != nil {
		return "", err
	}
	if record.To.Sequence != sequence {
		return "", fmt.Errorf("requested rollback sequence differs from recorded target")
	}
	if current == record.To.Sequence {
		return "", fmt.Errorf("rollback pointer already restored; maintenance remains blocked")
	}
	if current != record.From.Sequence || state.Release != record.From {
		return "", fmt.Errorf("current generation conflicts with rollback record")
	}
	generations, err := generationSequences(root)
	if err != nil {
		return "", err
	}
	if len(generations) < 2 || generations[len(generations)-1] != current || generations[len(generations)-2] != sequence {
		return "", fmt.Errorf("rollback requires the immediately preceding retained generation and no newer inactive generation")
	}
	if err := AssessForkUpdate(record.From, record.To.Version, record.To.Sequence); err != nil {
		return "", fmt.Errorf("recorded rollback violates release policy: %w", err)
	}
	if err := syncDirectory(root); err != nil {
		return "", err
	}
	if err := advanceHighWater(root, key, record.From); err != nil {
		return "", err
	}
	return switchGeneration(root, oldName, fmt.Sprintf("release-%d", sequence))
}
