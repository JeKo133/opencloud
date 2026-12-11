package updatecheck

// ManagedStatus describes a read-only snapshot of a managed installation.
// Retained sequences describe directory names, not verified historical binaries.
type ManagedStatus struct {
	RollbackRecorded bool `json:"rollback_recorded"`
	Current            string         `json:"current"`
	Installed          InstalledState `json:"installed"`
	RetainedSequences  []uint64       `json:"retained_sequences"`
	HighestRetained    uint64         `json:"highest_retained_sequence"`
	RecoveryRequired   bool           `json:"recovery_required"`
}
