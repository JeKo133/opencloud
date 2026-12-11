package updatecheck

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const maxAssetSize int64 = 512 << 20

type releaseAsset struct {
	Name   string `json:"name"`
	URL    string `json:"browser_download_url"`
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
	State  string `json:"state"`
}

type githubRelease struct {
	Tag        string         `json:"tag_name"`
	Draft      bool           `json:"draft"`
	Prerelease bool           `json:"prerelease"`
	Assets     []releaseAsset `json:"assets"`
}

// DownloadResult identifies a staged, non-executable upstream binary.
type DownloadResult struct {
	Path   string
	SHA256 string
	Size   int64
}

// DownloadUpstream downloads only the explicitly selected, advertised release.
// This is not an installation authorization or a fork release mechanism.
func DownloadUpstream(ctx context.Context, installed, edition, requested, outputDir string) (DownloadResult, error) {
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		return DownloadResult{}, fmt.Errorf("upstream download supports Linux amd64 and arm64")
	}
	result, err := Check(ctx, installed, edition)
	if err != nil {
		return DownloadResult{}, err
	}
	if requested != result.Latest || result.InstalledAhead {
		return DownloadResult{}, fmt.Errorf("requested version must match the advertised release and must not downgrade the installed version")
	}
	client := &http.Client{
		Timeout: 10 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 || !allowedRedirect(req.URL) {
				return fmt.Errorf("untrusted release redirect")
			}
			return nil
		},
	}
	apiClient := &http.Client{
		Timeout: 20 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	apiURL := "https://api.github.com/repos/opencloud-eu/opencloud/releases/tags/v" + requested
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return DownloadResult{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := apiClient.Do(req)
	if err != nil {
		return DownloadResult{}, fmt.Errorf("retrieve release metadata: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return DownloadResult{}, fmt.Errorf("release API returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxFeedSize+1))
	if err != nil {
		return DownloadResult{}, err
	}
	if len(data) > maxFeedSize {
		return DownloadResult{}, fmt.Errorf("release metadata exceeds size limit")
	}
	var release githubRelease
	if err := json.Unmarshal(data, &release); err != nil {
		return DownloadResult{}, fmt.Errorf("decode release metadata: %w", err)
	}
	asset, err := selectAsset(release, requested, runtime.GOARCH)
	if err != nil {
		return DownloadResult{}, err
	}
	req, err = http.NewRequestWithContext(ctx, http.MethodGet, asset.URL, nil)
	if err != nil {
		return DownloadResult{}, err
	}
	req.Header.Set("Accept-Encoding", "identity")
	respAsset, err := client.Do(req)
	if err != nil {
		return DownloadResult{}, fmt.Errorf("download release: %w", err)
	}
	defer respAsset.Body.Close()
	if respAsset.StatusCode != http.StatusOK {
		return DownloadResult{}, fmt.Errorf("asset download returned HTTP %d", respAsset.StatusCode)
	}
	return saveAsset(respAsset.Body, asset, outputDir)
}

func allowedRedirect(u *url.URL) bool {
	if u.Scheme != "https" || u.User != nil || u.Port() != "" {
		return false
	}
	switch u.Hostname() {
	case "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com":
		return true
	default:
		return false
	}
}

func selectAsset(release githubRelease, version, arch string) (releaseAsset, error) {
	if release.Tag != "v"+version || release.Draft || release.Prerelease {
		return releaseAsset{}, fmt.Errorf("unexpected release tag or release state")
	}
	name := "opencloud-" + version + "-linux-" + arch
	expectedURL := "https://github.com/opencloud-eu/opencloud/releases/download/v" + version + "/" + name
	var selected releaseAsset
	found := false
	for _, asset := range release.Assets {
		if asset.Name != name {
			continue
		}
		if found {
			return releaseAsset{}, fmt.Errorf("ambiguous release asset")
		}
		found = true
		selected = asset
	}
	if !found || selected.URL != expectedURL || selected.State != "uploaded" || selected.Size <= 0 || selected.Size > maxAssetSize {
		return releaseAsset{}, fmt.Errorf("missing or invalid release asset %q", name)
	}
	digest, ok := strings.CutPrefix(selected.Digest, "sha256:")
	decoded, err := hex.DecodeString(digest)
	if !ok || err != nil || len(decoded) != sha256.Size {
		return releaseAsset{}, fmt.Errorf("missing or invalid SHA256 digest")
	}
	return selected, nil
}

// saveAsset publishes a verified file without replacing an existing path.
// The caller must provide a trusted local directory; no executable bit is set.
func saveAsset(reader io.Reader, asset releaseAsset, outputDir string) (DownloadResult, error) {
	if asset.Name == "" || asset.Name == "." || asset.Name == ".." || filepath.Base(asset.Name) != asset.Name || asset.Size <= 0 || asset.Size > maxAssetSize {
		return DownloadResult{}, fmt.Errorf("invalid asset")
	}
	dir, err := filepath.Abs(outputDir)
	if err != nil {
		return DownloadResult{}, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return DownloadResult{}, err
	}
	if !info.IsDir() {
		return DownloadResult{}, fmt.Errorf("output must be an existing directory, not a symlink")
	}
	target := filepath.Join(dir, asset.Name)
	temp, err := os.CreateTemp(dir, ".opencloud-download-*")
	if err != nil {
		return DownloadResult{}, err
	}
	defer os.Remove(temp.Name())
	defer temp.Close()
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(temp, hash), io.LimitReader(reader, asset.Size+1))
	if err != nil {
		return DownloadResult{}, err
	}
	sum := hex.EncodeToString(hash.Sum(nil))
	if n != asset.Size || !strings.EqualFold(asset.Digest, "sha256:"+sum) {
		return DownloadResult{}, fmt.Errorf("release asset size or SHA256 mismatch")
	}
	if err := temp.Sync(); err != nil {
		return DownloadResult{}, err
	}
	if err := temp.Close(); err != nil {
		return DownloadResult{}, err
	}
	// Link is atomic and refuses to replace an existing file or symlink.
	if err := os.Link(temp.Name(), target); err != nil {
		return DownloadResult{}, fmt.Errorf("publish verified asset without overwrite: %w", err)
	}
	return DownloadResult{Path: target, SHA256: sum, Size: n}, nil
}
