package updatecheck

import (
	"crypto/sha256"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testAsset() releaseAsset {
	return releaseAsset{
		Name:   "opencloud-9.3.0-linux-amd64",
		URL:    "https://github.com/opencloud-eu/opencloud/releases/download/v9.3.0/opencloud-9.3.0-linux-amd64",
		Digest: fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("test binary"))),
		Size:   int64(len("test binary")),
		State:  "uploaded",
	}
}

func TestSelectAsset(t *testing.T) {
	tests := []struct {
		name   string
		change func(*githubRelease)
	}{
		{"valid", nil},
		{"wrong tag", func(r *githubRelease) { r.Tag = "v9.2.0" }},
		{"draft", func(r *githubRelease) { r.Draft = true }},
		{"prerelease", func(r *githubRelease) { r.Prerelease = true }},
		{"missing asset", func(r *githubRelease) { r.Assets = nil }},
		{"duplicate asset", func(r *githubRelease) { r.Assets = append(r.Assets, r.Assets[0]) }},
		{"wrong URL", func(r *githubRelease) { r.Assets[0].URL = "https://example.com/file" }},
		{"missing digest", func(r *githubRelease) { r.Assets[0].Digest = "" }},
		{"invalid digest", func(r *githubRelease) { r.Assets[0].Digest = "sha256:abc" }},
		{"invalid size", func(r *githubRelease) { r.Assets[0].Size = maxAssetSize + 1 }},
		{"not uploaded", func(r *githubRelease) { r.Assets[0].State = "new" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := githubRelease{Tag: "v9.3.0", Assets: []releaseAsset{testAsset()}}
			if tt.change != nil {
				tt.change(&r)
			}
			_, err := selectAsset(r, "9.3.0", "amd64")
			if (err != nil) != (tt.change != nil) {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestSaveAsset(t *testing.T) {
	for _, tt := range []struct {
		name string
		data string
		ok   bool
	}{
		{"correct", "test binary", true},
		{"wrong hash", "evil binary", false},
		{"truncated", "test", false},
		{"oversized", "test binary extra", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			asset := testAsset()
			result, err := saveAsset(strings.NewReader(tt.data), asset, dir)
			if (err == nil) != tt.ok {
				t.Fatalf("unexpected error: %v", err)
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if !tt.ok {
				if len(entries) != 0 {
					t.Fatal("failed download left files")
				}
				return
			}
			if len(entries) != 1 || result.Path != filepath.Join(dir, asset.Name) {
				t.Fatalf("unexpected output: %+v", result)
			}
			info, err := os.Stat(result.Path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm()&0111 != 0 {
				t.Fatal("download is executable")
			}
			if _, err := saveAsset(strings.NewReader(tt.data), asset, dir); err == nil {
				t.Fatal("existing asset was overwritten")
			}
		})
	}
}

func TestAllowedRedirect(t *testing.T) {
	for _, tt := range []struct {
		raw string
		ok  bool
	}{
		{"https://release-assets.githubusercontent.com/file", true},
		{"https://github.com/file", true},
		{"http://github.com/file", false},
		{"https://github.com.example.com/file", false},
		{"https://github.com:8443/file", false},
		{"https://user@github.com/file", false},
		{"https://localhost/file", false},
	} {
		u, err := url.Parse(tt.raw)
		if err != nil {
			t.Fatal(err)
		}
		if allowedRedirect(u) != tt.ok {
			t.Errorf("unexpected redirect decision for %s", tt.raw)
		}
	}
}
