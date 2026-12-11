package updatecheck

import (
	"fmt"

	"github.com/Masterminds/semver"
)

// AssessForkUpdate checks the version transition for an already verified local
// release. The installed sequence must come from trusted state, not the feed.
// This function is read-only and does not persist or reserve a sequence.
func AssessForkUpdate(candidate ForkManifest, installed string, installedSequence uint64) error {
	if candidate.Schema != 1 || candidate.Channel != "local" {
		return fmt.Errorf("unsupported local release manifest")
	}
	if installedSequence == 0 {
		return fmt.Errorf("trusted installed sequence is required; initial provisioning is separate")
	}
	if candidate.Sequence <= installedSequence {
		return fmt.Errorf("release sequence %d is not newer than installed sequence %d", candidate.Sequence, installedSequence)
	}
	current, err := semver.NewVersion(installed)
	if err != nil || current.String() != installed || current.Prerelease() != "" {
		return fmt.Errorf("invalid installed release version")
	}
	next, err := semver.NewVersion(candidate.Version)
	if err != nil || next.String() != candidate.Version || next.Prerelease() != "" {
		return fmt.Errorf("invalid candidate release version")
	}
	if next.LessThan(current) {
		return fmt.Errorf("version downgrade is not allowed")
	}
	if next.Major() != current.Major() || next.Minor() != current.Minor() {
		return fmt.Errorf("major or minor version change requires a separate migration procedure")
	}
	if next.String() == current.String() {
		return fmt.Errorf("candidate version is already installed")
	}
	// SemVer ignores build metadata for ordering. A different fork build of
	// the same upstream version is ordered by the trusted release sequence.
	return nil
}
