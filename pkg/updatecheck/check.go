// Package updatecheck reports updates advertised by the OpenCloud server feed.
// It does not authorize or perform an installation.
package updatecheck

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Masterminds/semver"
)

const (
	feedURL     = "https://update.opencloud.eu/server.json"
	maxFeedSize = 1 << 20
)

// Result describes the advertised release, not its installation eligibility.
type Result struct {
	Channel         string `json:"channel"`
	Installed       string `json:"installed"`
	Latest          string `json:"latest"`
	ReleaseURL      string `json:"release_url"`
	UpdateAvailable bool   `json:"update_available"`
	Critical        bool   `json:"critical"`
	MajorUpgrade    bool   `json:"major_upgrade"`
	InstalledAhead  bool   `json:"installed_ahead"`
}

type channel struct {
	CurrentVersion string   `json:"current_version"`
	URL            string   `json:"url"`
	Critical       []string `json:"critical"`
	CriticalRange  string   `json:"critical_range"`
}

type feed struct {
	Channels map[string]channel `json:"channels"`
}

// Check queries the official upstream feed with a bounded request.
// A newer upstream release is informational; it may not contain fork changes.
func Check(ctx context.Context, installed, edition string) (Result, error) {
	client := &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return check(ctx, client, feedURL, installed, edition)
}

func check(ctx context.Context, client *http.Client, endpoint, installed, edition string) (Result, error) {
	if edition != "rolling" && edition != "stable" {
		return Result{}, fmt.Errorf("unsupported update channel %q; explicitly select rolling or stable", edition)
	}
	current, err := semver.NewVersion(installed)
	if err != nil {
		return Result{}, fmt.Errorf("invalid installed version: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return Result{}, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return Result{}, fmt.Errorf("retrieve update feed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Result{}, fmt.Errorf("update feed returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxFeedSize+1))
	if err != nil {
		return Result{}, fmt.Errorf("read update feed: %w", err)
	}
	if len(data) > maxFeedSize {
		return Result{}, fmt.Errorf("update feed exceeds %d bytes", maxFeedSize)
	}

	var metadata feed
	if err := json.Unmarshal(data, &metadata); err != nil {
		return Result{}, fmt.Errorf("decode update feed: %w", err)
	}
	release, ok := metadata.Channels[edition]
	if !ok {
		return Result{}, fmt.Errorf("update feed has no %q channel", edition)
	}
	latest, err := semver.NewVersion(release.CurrentVersion)
	if err != nil {
		return Result{}, fmt.Errorf("invalid advertised version: %w", err)
	}
	if latest.Prerelease() != "" || latest.Metadata() != "" || release.CurrentVersion != latest.String() {
		return Result{}, fmt.Errorf("advertised version is not a canonical release version")
	}
	expectedURL := "https://github.com/opencloud-eu/opencloud/releases/tag/v" + latest.String()
	if release.URL != expectedURL {
		return Result{}, fmt.Errorf("unexpected upstream release URL")
	}

	critical := false
	for _, value := range release.Critical {
		v, err := semver.NewVersion(value)
		if err != nil {
			return Result{}, fmt.Errorf("invalid critical version: %w", err)
		}
		if current.Equal(v) {
			critical = true
		}
	}
	if strings.TrimSpace(release.CriticalRange) != "" {
		constraint, err := semver.NewConstraint(release.CriticalRange)
		if err != nil {
			return Result{}, fmt.Errorf("invalid critical version range: %w", err)
		}
		critical = critical || constraint.Check(current)
	}

	available := current.LessThan(latest)
	return Result{
		Channel:         edition,
		Installed:       current.String(),
		Latest:          latest.String(),
		ReleaseURL:      release.URL,
		UpdateAvailable: available,
		Critical:        critical,
		MajorUpgrade:    available && latest.Major() > current.Major(),
		InstalledAhead:  latest.LessThan(current),
	}, nil
}
