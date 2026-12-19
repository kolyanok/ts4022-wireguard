package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// The caller holds the installer, management and config directory locks.
// Never change ctl, boot.sh, its hardlink, the module, or the private profile.
// Staged files live outside the six-file installation so a power cut before
// promotion cannot interfere with commands handled by the legacy service.
const swapPrefix = ".ts4022-swap-v1-"

func (s storage) swapPath(modern, name string) string {
	return filepath.Join(s.base, swapPrefix+modern+"."+name)
}

func swapHash(path string) ([]byte, error) {
	if _, err := storageInfo(path, 0600); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

func (s storage) swapPublish(modern, name string) error {
	if err := os.Rename(s.swapPath(modern, name), s.file(name)); err != nil {
		return err
	}
	return errors.Join(syncStorageDir(s.file("")), syncStorageDir(s.base))
}

func (s storage) swapDiscard(paths []string) error {
	var err error
	for _, path := range paths {
		if e := os.Remove(path); e != nil && !errors.Is(e, os.ErrNotExist) {
			err = errors.Join(err, e)
		}
	}
	return errors.Join(err, syncStorageDir(s.base))
}

// Exactly one side of the transaction is the legacy release. The installer
// authenticates target against its own pinned hash before calling this method.
func (s storage) swapService(fromHash string, target []byte) error {
	if len(target) == 0 || len(target) > 4<<20 {
		return errors.New("invalid service size")
	}
	to := sha256.Sum256(target)
	toHash := hex.EncodeToString(to[:])
	if (fromHash == legacyHash) == (toHash == legacyHash) {
		return errors.New("expected upgrade or downgrade across 0.6.1")
	}
	if err := s.verify(); err != nil {
		return err
	}
	current, err := swapHash(s.file("wgsvc.gz"))
	if err != nil {
		return err
	}
	if hex.EncodeToString(current) != fromHash {
		return errors.New("unexpected installed service version")
	}
	module, err := swapHash(s.file("wireguard.ko"))
	if err != nil {
		return err
	}
	modern := toHash
	first, second := "wgsvc.gz", "manifest"
	if toHash == legacyHash {
		modern = fromHash
		first, second = second, first
	}
	names := []string{first, second}
	var staged []string
	stage := func() error {
		for _, name := range names {
			data := target
			if name == "manifest" {
				data = []byte(storageManifest(module, to[:]))
			}
			path := s.swapPath(modern, name)
			f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
			if e != nil {
				return e
			}
			staged = append(staged, path)
			if e = writeStorageFile(f, data, 0600); e != nil {
				return e
			}
			got, e := swapHash(path)
			if e != nil {
				return e
			}
			expected := sha256.Sum256(data)
			if !bytes.Equal(got, expected[:]) {
				return errors.New("staged service or manifest failed readback")
			}
		}
		return syncStorageDir(s.base)
	}
	if err = stage(); err != nil {
		return errors.Join(err, s.swapDiscard(staged))
	}
	// From here on, never discard pending files on error. A rename may already
	// be durable even when fsync failed. recoverSwap recognizes both outcomes.
	if err = s.swapPublish(modern, first); err != nil {
		return fmt.Errorf("swap first publication: %w", err)
	}
	if err = s.swapPublish(modern, second); err != nil {
		return fmt.Errorf("swap second publication: %w", err)
	}
	return s.verify()
}

// Only the new binary can ever see a mixed pair. It runs this before its
// normal disk.verify(). Recovery never generates a manifest for unknown bytes.
func (s storage) recoverSwap() error {
	entries, err := os.ReadDir(s.base)
	if err != nil {
		return err
	}
	var modern string
	var paths []string
	var pending string
	for _, entry := range entries {
		suffix, ok := strings.CutPrefix(entry.Name(), swapPrefix)
		if !ok {
			continue
		}
		hash, name, ok := strings.Cut(suffix, ".")
		if !ok || len(hash) != 64 || (name != "wgsvc.gz" && name != "manifest") {
			continue
		}
		if _, e := hex.DecodeString(hash); e != nil || strings.ToLower(hash) != hash || hash == legacyHash {
			continue
		}
		if modern != "" && modern != hash {
			return errors.New("ambiguous service swap")
		}
		modern, pending = hash, name
		path := s.swapPath(modern, name)
		st, e := os.Lstat(path)
		if e != nil {
			return e
		}
		stat := st.Sys().(*syscall.Stat_t)
		if st.Mode() != 0600 || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 {
			return errors.New("unsafe swap file")
		}
		paths = append(paths, path)
	}
	if len(paths) == 0 {
		return nil
	}
	if _, err = storageInfo(s.file(""), os.ModeDir|0700); err != nil {
		return err
	}
	cur, err := swapHash(s.file("wgsvc.gz"))
	if err != nil {
		return err
	}
	current := hex.EncodeToString(cur)
	if current != modern && current != legacyHash {
		return errors.New("swap for a different installed service")
	}
	if s.verify() == nil {
		// Interrupted during staging, before the first rename. The installed
		// pair still matches and the only possible partial files are disposable.
		return s.swapDiscard(paths)
	}
	if current != modern || len(paths) != 1 {
		return errors.New("inconsistent service swap")
	}
	mod, err := swapHash(s.file("wireguard.ko"))
	if err != nil {
		return err
	}
	old, err := hex.DecodeString(legacyHash)
	if err != nil {
		return err
	}
	if err = storageMatches(s.file("manifest"), 0600, storageManifest(mod, old)); err != nil {
		return err
	}
	if pending == "manifest" {
		// Upgrade interrupted after publishing the new executable.
		if err = storageMatches(paths[0], 0600, storageManifest(mod, cur)); err != nil {
			return err
		}
	} else {
		// Downgrade interrupted after publishing the legacy manifest.
		b, e := swapHash(paths[0])
		if e != nil {
			return e
		}
		if !bytes.Equal(b, old) {
			return errors.New("incorrect pending legacy service")
		}
	}
	if err = s.swapPublish(modern, pending); err != nil {
		return err
	}
	return s.verify()
}
