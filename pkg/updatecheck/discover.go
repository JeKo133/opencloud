package updatecheck

// LocalDiscovery reports the verified active release and, when available, the
// highest newer signed candidate from a local distribution directory.
type LocalDiscovery struct {
	Installed ForkManifest  `json:"installed"`
	Candidate *ForkManifest `json:"candidate,omitempty"`
	Prepared  string        `json:"prepared,omitempty"`
	ReusedStage bool        `json:"reused_stage,omitempty"`
}
