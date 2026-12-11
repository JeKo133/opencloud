package updatecheck

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"
)

func TestVerifyForkManifest(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	sum := sha256.Sum256([]byte("fork binary"))
	base := ForkManifest{
		Schema: 1, Channel: "local", Version: "9.3.0+c8d39d7b",
		Sequence: 1, SourceCommit: "c8d39d7b19cc7c98b5c736024175bc6f2cbdcf48",
		OS: "linux", Arch: "amd64", Size: int64(len("fork binary")), SHA256: hex.EncodeToString(sum[:]),
	}
	for _, tt := range []struct {
		name   string
		change func(*ForkManifest)
	}{
		{"valid", nil},
		{"schema", func(m *ForkManifest) { m.Schema = 2 }},
		{"channel", func(m *ForkManifest) { m.Channel = "rolling" }},
		{"sequence", func(m *ForkManifest) { m.Sequence = 0 }},
		{"version", func(m *ForkManifest) { m.Version = "invalid" }},
		{"arch", func(m *ForkManifest) { m.Arch = "arm64" }},
		{"size", func(m *ForkManifest) { m.Size = maxAssetSize + 1 }},
		{"digest", func(m *ForkManifest) { m.SHA256 = "bad" }},
		{"commit", func(m *ForkManifest) { m.SourceCommit = "bad" }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := base
			if tt.change != nil {
				tt.change(&m)
			}
			data, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			sig := ed25519.Sign(private, data)
			verified, err := verifyManifest(key, data, sig, "linux", "amd64")
			if (err != nil) != (tt.change != nil) {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.change == nil {
				if err := verifyBinary(verified, strings.NewReader("fork binary")); err != nil {
					t.Fatal(err)
				}
				for _, bad := range []string{"fake binary", "fork", "fork binary extra"} {
					if err := verifyBinary(verified, strings.NewReader(bad)); err == nil {
						t.Fatal("accepted altered binary")
					}
				}
				if _, err := verifyManifest(key, append(data, ' '), sig, "linux", "amd64"); err == nil {
					t.Fatal("accepted altered manifest")
				}
				sig[0] ^= 1
				if _, err := verifyManifest(key, data, sig, "linux", "amd64"); err == nil {
					t.Fatal("accepted altered signature")
				}
				_, other, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := verifyManifest(key, data, ed25519.Sign(other, data), "linux", "amd64"); err == nil {
					t.Fatal("accepted unknown signing key")
				}
			}
		})
	}
}
