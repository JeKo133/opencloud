package updatecheck

import "testing"

func TestAssessForkUpdate(t *testing.T) {
	for _, tt := range []struct {
		name      string
		installed string
		current   uint64
		candidate string
		sequence  uint64
		ok        bool
	}{
		{"new fork build", "9.3.0+00bcafab", 1, "9.3.0+abcdef01", 2, true},
		{"patch release", "9.3.0+00bcafab", 1, "9.3.1+abcdef01", 2, true},
		{"replay", "9.3.0+00bcafab", 2, "9.3.1+abcdef01", 2, false},
		{"older sequence", "9.3.0+00bcafab", 3, "9.3.1+abcdef01", 2, false},
		{"unknown sequence", "9.3.0+00bcafab", 0, "9.3.1+abcdef01", 2, false},
		{"downgrade despite sequence", "9.3.1+00bcafab", 1, "9.3.0+abcdef01", 2, false},
		{"same exact version", "9.3.0+00bcafab", 1, "9.3.0+00bcafab", 2, false},
		{"minor migration", "9.3.0+00bcafab", 1, "9.4.0+abcdef01", 2, false},
		{"major migration", "9.3.0+00bcafab", 1, "10.0.0+abcdef01", 2, false},
		{"invalid installed", "invalid", 1, "9.3.1+abcdef01", 2, false},
		{"invalid candidate", "9.3.0+00bcafab", 1, "invalid", 2, false},
		{"prerelease", "9.3.0+00bcafab", 1, "9.3.1-rc.1", 2, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := ForkManifest{Schema: 1, Channel: "local", Version: tt.candidate, Sequence: tt.sequence}
			if err := AssessForkUpdate(m, tt.installed, tt.current); (err == nil) != tt.ok {
				t.Fatalf("unexpected policy decision: %v", err)
			}
		})
	}
}
