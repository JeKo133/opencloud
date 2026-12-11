//go:build linux

package updatecheck

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// FinalizeManagedRepair archives the rollback record after explicit operator
// validation. It does not start services or perform a health check itself.
func FinalizeManagedRepair(root, keyPath string, sequence uint64, currentVersion string) (string, error) {
	if err := privateStateDir(root); err != nil {
		return "", err
	}
	lock, err := lockInstallation(root)
	if err != nil {
		return "", err
	}
	defer lock.Close()
	key, err := readBoundedFile(keyPath, maxManifestSize)
	if err != nil {
		return "", err
	}
	exe, err := os.Open("/proc/self/exe")
	if err != nil {
		return "", err
	}
	defer exe.Close()
	status, err := inspectManagedInstallation(root, key, currentVersion, exe)
	if err != nil {
		return "", err
	}
	if status.Installed.Release.Sequence != sequence || status.RollbackStatus != "repair-activated" {
		return "", fmt.Errorf("finalization requires the explicitly selected active verified repair")
	}
	return finalizeRepair(root, sequence, status.Installed, key)
}

func rejectedRecordPath(root string, sequence uint64) string {
	return filepath.Join(root, fmt.Sprintf("rejected-%d.json", sequence))
}

// A recorded rejection is a permanent exclusion from the rollback target
// selection. Even an invalid or unexpected file at this path fails closed.
func requireNotRejected(root string, sequence uint64) error {
	_, err := os.Lstat(rejectedRecordPath(root, sequence))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("generation %d was rejected and cannot be a rollback target", sequence)
}

// finalizeRepair requires the installation lock and verified active state.
// A single no-replace rename archives the record and releases the fence.
func finalizeRepair(root string, sequence uint64, state InstalledState, key []byte) (string, error) {
	_, current, err := currentGeneration(root)
	if err != nil {
		return "", err
	}
	if current != sequence || state.Release.Sequence != current || state.KeySHA256 != keyDigest(key) {
		return "", fmt.Errorf("finalization sequence or trust key mismatch")
	}
	record, err := readVerifiedRollbackRecord(root, key)
	if err != nil {
		return "", err
	}
	if err := assessRepair(state.Release, record); err != nil {
		return "", err
	}
	generations, err := generationSequences(root)
	if err != nil {
		return "", err
	}
	n := len(generations)
	if n < 3 || generations[n-1] != current || generations[n-2] != record.From.Sequence || generations[n-3] != record.To.Sequence {
		return "", fmt.Errorf("unexpected retained repair history")
	}
	m, err := verifyRetainedGeneration(filepath.Join(root, fmt.Sprintf("release-%d", current)), current, key)
	if err != nil {
		return "", err
	}
	floor, err := readHighWater(root, key)
	if err != nil {
		return "", err
	}
	if m != state.Release || floor == nil || floor.Release != m {
		return "", fmt.Errorf("active repair differs from verified state or high-water record")
	}
	target := rejectedRecordPath(root, record.From.Sequence)
	if err := unix.Renameat2(unix.AT_FDCWD, filepath.Join(root, rollbackRecordName), unix.AT_FDCWD, target, unix.RENAME_NOREPLACE); err != nil {
		return "", fmt.Errorf("archive rollback record without overwrite: %w", err)
	}
	if err := syncDirectory(root); err != nil {
		return "", fmt.Errorf("maintenance finalization may have completed; inspect before retrying: %w", err)
	}
	return target, nil
}
