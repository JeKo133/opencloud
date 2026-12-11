//go:build linux

package updatecheck

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
)

// InspectManagedInstallation verifies the active executable and installed state
// and reports retained generations. It never writes to the installation.
// Call only while no other maintenance operation is running.
func InspectManagedInstallation(root, keyPath, currentVersion string) (ManagedStatus, error) {
	key, err := readBoundedFile(keyPath, maxManifestSize)
	if err != nil {
		return ManagedStatus{}, err
	}
	exe, err := os.Open("/proc/self/exe")
	if err != nil {
		return ManagedStatus{}, err
	}
	defer exe.Close()
	return inspectManagedInstallation(root, key, currentVersion, exe)
}

func inspectManagedInstallation(root string, key []byte, currentVersion string, exe *os.File) (ManagedStatus, error) {
	if err := privateStateDir(root); err != nil {
		return ManagedStatus{}, err
	}
	name, seq, err := currentGeneration(root)
	if err != nil {
		return ManagedStatus{}, err
	}
	active := filepath.Join(root, name)
	if err := privateStateDir(active); err != nil {
		return ManagedStatus{}, err
	}
	binary, err := openRegular(filepath.Join(active, "opencloud"))
	if err != nil {
		return ManagedStatus{}, err
	}
	defer binary.Close()
	actual, err := exe.Stat()
	if err != nil {
		return ManagedStatus{}, err
	}
	expected, err := binary.Stat()
	if err != nil {
		return ManagedStatus{}, err
	}
	if !os.SameFile(actual, expected) {
		return ManagedStatus{}, fmt.Errorf("inspection must be executed by the current managed binary")
	}
	state, err := loadState(active, key, currentVersion, exe)
	if err != nil {
		return ManagedStatus{}, err
	}
	if state.Release.Sequence != seq {
		return ManagedStatus{}, fmt.Errorf("current generation and installed state sequence differ")
	}
	generations, err := generationSequences(root)
	if err != nil {
		return ManagedStatus{}, err
	}
	if !slices.Contains(generations, seq) {
		return ManagedStatus{}, fmt.Errorf("active generation is missing from retained history")
	}
	highest := generations[len(generations)-1]
	after, _, err := currentGeneration(root)
	if err != nil || after != name {
		return ManagedStatus{}, fmt.Errorf("current generation changed during inspection")
	}
	rollback, err := inspectRollbackRecord(root, seq, key)
	if err != nil {
		return ManagedStatus{}, err
	}
	floor, err := readHighWater(root, key)
	if err != nil {
		return ManagedStatus{}, err
	}
	var highWater uint64
	if floor != nil {
		highWater = floor.Release.Sequence
		if highWater == seq && floor.Release != state.Release {
			return ManagedStatus{}, fmt.Errorf("active release differs from high-water record")
		}
	}
	recorded := rollback != "none"
	blocked := recorded || highest > seq || highWater > seq
	return ManagedStatus{
		RollbackRecorded: recorded, RollbackStatus: rollback,
		MaintenanceBlocked: blocked, HighWaterSequence: highWater,
		Current: name, Installed: state, RetainedSequences: generations,
		HighestRetained: highest, RecoveryRequired: blocked,
	}, nil
}
