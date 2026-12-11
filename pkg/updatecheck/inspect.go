package updatecheck

// ManagedStatus describes a read-only snapshot of a managed installation.
// Retained sequences describe directory names, not verified historical binaries.
type ManagedStatus struct {
	Current            string         `json:"current"`
	Installed          InstalledState `json:"installed"`
	RetainedSequences  []uint64       `json:"retained_sequences"`
	HighWaterSequence  uint64         `json:"high_water_sequence"`
	HighestRetained    uint64         `json:"highest_retained_sequence"`
	RecoveryRequired   bool           `json:"recovery_required"`
	RollbackRecorded   bool           `json:"rollback_recorded"`
	RollbackStatus     string         `json:"rollback_status"`
	MaintenanceBlocked bool           `json:"maintenance_blocked"`
}
