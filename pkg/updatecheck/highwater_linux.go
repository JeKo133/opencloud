//go:build linux

package updatecheck

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

const highWaterName = "high-water.json"

// highWater records the highest verified published release independently of
// the active pointer. It is trusted local metadata, not a hardware counter.
func readHighWater(root string, key []byte) (*InstalledState, error) {
	path := filepath.Join(root, highWaterName)
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return nil, nil // Legacy installation, not yet provisioned.
	} else if err != nil {
		return nil, err
	}
	f, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || info.Mode().Perm() != 0600 {
		return nil, fmt.Errorf("high-water record must be owned by the effective user with mode 0600 and one link")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxManifestSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxManifestSize {
		return nil, fmt.Errorf("high-water record exceeds size limit")
	}
	var s InstalledState
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&s); err != nil {
		return nil, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, fmt.Errorf("unexpected trailing high-water record data")
	}
	if s.Schema != 1 || s.Release.Schema != 1 || s.Release.Channel != "local" || s.Release.Sequence == 0 || s.KeySHA256 != keyDigest(key) {
		return nil, fmt.Errorf("invalid high-water record or trust key mismatch")
	}
	return &s, nil
}

// checkHighWater prevents normal activation from a rolled-back generation.
// Resume may only complete the exact high-water sequence when it is ahead.
func checkHighWater(root string, key []byte, current ForkManifest, sequence uint64, resume bool) error {
	floor, err := readHighWater(root, key)
	if err != nil || floor == nil {
		return err
	}
	if floor.Release.Sequence == current.Sequence && floor.Release != current {
		return fmt.Errorf("active release differs from high-water record")
	}
	if floor.Release.Sequence > current.Sequence && (!resume || sequence != floor.Release.Sequence) {
		return fmt.Errorf("high-water sequence %d is ahead of active sequence %d; explicit recovery required", floor.Release.Sequence, current.Sequence)
	}
	return nil
}

// advanceHighWater is called with the installation lock held, only after
// verifying and durably publishing a release. Equal sequences must identify
// exactly the same manifest. A lower sequence is never written.
func advanceHighWater(root string, key []byte, m ForkManifest) error {
	floor, err := readHighWater(root, key)
	if err != nil {
		return err
	}
	if m.Sequence == 0 {
		return fmt.Errorf("invalid high-water sequence")
	}
	if floor != nil {
		if m.Sequence < floor.Release.Sequence {
			return fmt.Errorf("cannot lower high-water sequence")
		}
		if m.Sequence == floor.Release.Sequence {
			if floor.Release != m {
				return fmt.Errorf("release differs from recorded high-water manifest")
			}
			return syncDirectory(root)
		}
	}
	s := InstalledState{Schema: 1, Release: m, KeySHA256: keyDigest(key)}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(root, ".high-water-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err := f.Write(append(data, '\n')); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), filepath.Join(root, highWaterName)); err != nil {
		return err
	}
	return syncDirectory(root)
}
