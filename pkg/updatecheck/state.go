package updatecheck

// InstalledState records a verified, locally provisioned release.
// It is protected by the administrator's filesystem permissions.
type InstalledState struct {
	Schema      int          `json:"schema"`
	Release     ForkManifest `json:"release"`
	KeySHA256   string       `json:"key_sha256"`
}
