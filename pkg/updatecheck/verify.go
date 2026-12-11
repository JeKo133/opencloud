package updatecheck

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"runtime"

	"github.com/Masterminds/semver"
)

const maxManifestSize = 16 << 10

// ForkManifest describes a locally built release. The signature covers the
// exact manifest bytes, including the binary digest and release sequence.
type ForkManifest struct {
	Schema       int    `json:"schema"`
	Channel      string `json:"channel"`
	Version      string `json:"version"`
	Sequence     uint64 `json:"sequence"`
	SourceCommit string `json:"source_commit"`
	OS           string `json:"os"`
	Arch         string `json:"arch"`
	Size         int64  `json:"size"`
	SHA256       string `json:"sha256"`
}

// VerifyForkFiles verifies staged release files using a separately trusted PEM
// Ed25519 public key. It neither installs files nor authorizes a version change.
// All paths must be in trusted local directories.
func VerifyForkFiles(keyPath, manifestPath, signaturePath, binaryPath string) (ForkManifest, error) {
	key, err := readBoundedFile(keyPath, maxManifestSize)
	if err != nil {
		return ForkManifest{}, err
	}
	manifest, err := readBoundedFile(manifestPath, maxManifestSize)
	if err != nil {
		return ForkManifest{}, err
	}
	signature, err := readBoundedFile(signaturePath, ed25519.SignatureSize)
	if err != nil {
		return ForkManifest{}, err
	}
	verified, err := verifyManifest(key, manifest, signature, runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return ForkManifest{}, err
	}
	f, err := openRegular(binaryPath)
	if err != nil {
		return ForkManifest{}, err
	}
	defer f.Close()
	if err := verifyBinary(verified, f); err != nil {
		return ForkManifest{}, err
	}
	return verified, nil
}

func openRegular(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("expected a regular file: %s", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	actual, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !actual.Mode().IsRegular() || !os.SameFile(info, actual) {
		f.Close()
		return nil, fmt.Errorf("file changed while opening: %s", path)
	}
	return f, nil
}

func readBoundedFile(path string, limit int64) ([]byte, error) {
	f, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("file exceeds size limit: %s", path)
	}
	return data, nil
}

func verifyManifest(key, data, signature []byte, goos, arch string) (ForkManifest, error) {
	block, rest := pem.Decode(key)
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return ForkManifest{}, fmt.Errorf("expected a single PEM public key")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return ForkManifest{}, fmt.Errorf("parse public key: %w", err)
	}
	public, ok := parsed.(ed25519.PublicKey)
	if !ok || len(public) != ed25519.PublicKeySize {
		return ForkManifest{}, fmt.Errorf("expected Ed25519 public key")
	}
	if len(signature) != ed25519.SignatureSize || !ed25519.Verify(public, data, signature) {
		return ForkManifest{}, fmt.Errorf("invalid release manifest signature")
	}
	var m ForkManifest
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&m); err != nil {
		return ForkManifest{}, fmt.Errorf("decode signed manifest: %w", err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return ForkManifest{}, fmt.Errorf("unexpected trailing manifest data")
	}
	if m.Schema != 1 || m.Channel != "local" || m.Sequence == 0 {
		return ForkManifest{}, fmt.Errorf("unsupported manifest schema, channel or sequence")
	}
	version, err := semver.NewVersion(m.Version)
	if err != nil || version.String() != m.Version || version.Prerelease() != "" {
		return ForkManifest{}, fmt.Errorf("invalid fork release version")
	}
	if m.OS != goos || m.Arch != arch || goos != "linux" || (arch != "amd64" && arch != "arm64") {
		return ForkManifest{}, fmt.Errorf("release platform mismatch or unsupported platform")
	}
	if m.Size <= 0 || m.Size > maxAssetSize || !canonicalHex(m.SourceCommit, 20) || !canonicalHex(m.SHA256, sha256.Size) {
		return ForkManifest{}, fmt.Errorf("invalid release size, source commit or digest")
	}
	return m, nil
}

func canonicalHex(value string, length int) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == length && hex.EncodeToString(decoded) == value
}

func verifyBinary(m ForkManifest, r io.Reader) error {
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(r, m.Size+1))
	if err != nil {
		return err
	}
	if n != m.Size || hex.EncodeToString(hash.Sum(nil)) != m.SHA256 {
		return fmt.Errorf("signed release binary size or SHA256 mismatch")
	}
	return nil
}
