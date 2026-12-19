package main

// Only the explicitly requested install/update/enable/disable/remove operations
// write to persistent storage. Network state and logs never belong here.

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

type storage struct{ base string }

const hookScript = "#!/bin/sh\n/var/config/ts4022-wg/ctl boot </dev/null >/dev/null 2>&1 &\nexit 0\n"

func (s storage) file(name string) string { return filepath.Join(s.base, "ts4022-wg", name) }
func (s storage) hook() string            { return filepath.Join(s.base, "run_test.sh") }

func syncStorageDir(dir string) error {
	d, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// Serialize management commands without adding a lock file to flash.
func (s storage) change(fn func() error) error {
	d, err := os.OpenFile(s.base, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer d.Close()
	if err = syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("config directory lock: %w", err)
	}
	return fn()
}

func storageInfo(path string, mode os.FileMode) (os.FileInfo, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	meta := st.Sys().(*syscall.Stat_t)
	links := meta.Nlink
	validLinks := st.IsDir() || links == 1 || (links == 2 && filepath.Base(path) == "boot.sh")
	if st.Mode() != mode || meta.Uid != uint32(os.Geteuid()) || !validLinks || (!st.IsDir() && st.Size() == 0) {
		return nil, fmt.Errorf("unsafe or empty %s", filepath.Base(path))
	}
	return st, nil
}

func storageMatches(path string, mode os.FileMode, want string) error {
	st, err := storageInfo(path, mode)
	if err != nil {
		return err
	}
	if st.Size() == int64(len(want)) {
		b, err := os.ReadFile(path)
		if err == nil && bytes.Equal(b, []byte(want)) {
			return nil
		}
	}
	return fmt.Errorf("unexpected contents of %s", filepath.Base(path))
}

// Do not include the mutable private profile, or its hash, in the manifest.
func storageManifest(moduleHash, serviceHash []byte) string {
	return fmt.Sprintf("TS4022-WG 1\n%x  wireguard.ko\n%x  wgsvc.gz\n", moduleHash, serviceHash)
}

func (s storage) verify() error {
	base, err := os.Lstat(s.base)
	if err != nil || !base.IsDir() {
		return errors.New("expected real config directory")
	}
	if _, err := storageInfo(s.file(""), os.ModeDir|0700); err != nil {
		return err
	}
	if _, err := storageInfo(s.file("profile.json"), 0600); err != nil {
		return err
	}
	if err := storageMatches(s.file("ctl"), 0700, ctlScript); err != nil {
		return err
	}
	if err := storageMatches(s.file("boot.sh"), 0700, hookScript); err != nil {
		return err
	}
	var sums [2][]byte
	for i, name := range []string{"wireguard.ko", "wgsvc.gz"} {
		path := s.file(name)
		if _, err := storageInfo(path, 0600); err != nil {
			return err
		}
		f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return err
		}
		h := sha256.New()
		_, err = io.Copy(h, f)
		f.Close()
		if err != nil {
			return err
		}
		sums[i] = h.Sum(nil)
	}
	return storageMatches(s.file("manifest"), 0600, storageManifest(sums[0], sums[1]))
}

func (s storage) enabled() (bool, error) {
	hook, err := os.Lstat(s.hook())
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// A file with similar contents from another install is still foreign.
	dir, derr := storageInfo(s.file(""), os.ModeDir|0700)
	if derr == nil && dir.IsDir() && storageMatches(s.file("boot.sh"), 0700, hookScript) == nil {
		marker, err := os.Lstat(s.file("boot.sh"))
		if err == nil && os.SameFile(hook, marker) {
			return true, nil
		}
	}
	return false, errors.New("run_test.sh is not ours, refusing to modify it")
}

func (s storage) enable() error  { return s.change(s.linkBoot) }
func (s storage) disable() error { return s.change(s.unlinkBoot) }

// link(2) publishes a complete file in one operation, with no overwrite. Both
// names refer to a single inode on the same UBIFS filesystem.
func (s storage) linkBoot() error {
	if err := s.verify(); err != nil {
		return err
	}
	if enabled, err := s.enabled(); err != nil || enabled {
		return err
	}
	marker, err := storageInfo(s.file("boot.sh"), 0700)
	if err != nil || marker.Sys().(*syscall.Stat_t).Nlink != 1 {
		return errors.New("boot marker has unexpected links")
	}
	if err := os.Link(s.file("boot.sh"), s.hook()); err != nil {
		return err
	}
	if err := syncStorageDir(s.base); err != nil {
		return errors.Join(err, s.unlinkBoot())
	}
	return nil
}

func (s storage) unlinkBoot() error {
	if enabled, err := s.enabled(); err != nil || !enabled {
		return err
	}
	if err := os.Remove(s.hook()); err != nil {
		return err
	}
	return syncStorageDir(s.base)
}

func writeStorageFile(f *os.File, b []byte, mode os.FileMode) (err error) {
	defer func() { err = errors.Join(err, f.Close()) }()
	if _, err := f.Write(b); err != nil {
		return err
	}
	if err := f.Chmod(mode); err != nil {
		return err
	}
	return f.Sync()
}

func (s storage) install(profile, module, service []byte) error {
	return s.installWith(profile, module, service, writeStorageFile)
}

func (s storage) installWith(profile, module, service []byte, write func(*os.File, []byte, os.FileMode) error) error {
	return s.change(func() (err error) {
		if len(profile) == 0 || len(module) == 0 || len(service) == 0 {
			return errors.New("incomplete installation data")
		}
		if _, err := os.Lstat(s.hook()); !errors.Is(err, os.ErrNotExist) {
			return errors.New("run_test.sh exists or unavailable")
		}
		dir := s.file("")
		if err := os.Mkdir(dir, 0700); err != nil {
			return err
		}
		// Roll back only files actually created by this invocation, including
		// a partial file if a write or sync exhausted the available space.
		created := []string{dir}
		defer func() {
			if err == nil {
				return
			}
			if linked, _ := s.enabled(); linked {
				return // keep a complete install if unlink itself failed
			}
			for i := len(created) - 1; i >= 0; i-- {
				err = errors.Join(err, os.Remove(created[i]))
			}
			err = errors.Join(err, syncStorageDir(s.base))
		}()
		mh, sh := sha256.Sum256(module), sha256.Sum256(service)
		for _, item := range []struct {
			name string
			data []byte
			mode os.FileMode
		}{
			{"profile.json", profile, 0600},
			{"wireguard.ko", module, 0600},
			{"wgsvc.gz", service, 0600},
			{"ctl", []byte(ctlScript), 0700},
			{"boot.sh", []byte(hookScript), 0700},
			{"manifest", []byte(storageManifest(mh[:], sh[:])), 0600},
		} {
			name := s.file(item.name)
			f, e := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if e != nil {
				return e
			}
			created = append(created, name)
			if err := write(f, item.data, item.mode); err != nil {
				return err
			}
		}
		if err := syncStorageDir(dir); err != nil {
			return err
		}
		if err := syncStorageDir(s.base); err != nil {
			return err
		}
		return s.linkBoot()
	})
}

func (s storage) updateProfile(profile []byte) error {
	return s.change(func() error {
		if len(profile) == 0 {
			return errors.New("empty profile")
		}
		if err := s.verify(); err != nil {
			return err
		}
		f, err := os.CreateTemp(s.file(""), ".new-profile-*")
		if err != nil {
			return err
		}
		if err = writeStorageFile(f, profile, 0600); err == nil {
			err = os.Rename(f.Name(), s.file("profile.json"))
		}
		if err != nil {
			return errors.Join(err, os.Remove(f.Name()))
		}
		return syncStorageDir(s.file(""))
	})
}

func (s storage) remove() error {
	return s.change(func() error {
		if err := s.verify(); err != nil {
			return err
		}
		names := []string{"profile.json", "wgsvc.gz", "wireguard.ko", "manifest", "boot.sh", "ctl"}
		entries, err := os.ReadDir(s.file(""))
		if err != nil || len(entries) != len(names) {
			return errors.New("unexpected files in service directory, leaving installation intact")
		}
		if err := s.unlinkBoot(); err != nil {
			return err
		}
		for _, name := range names {
			if err := os.Remove(s.file(name)); err != nil {
				return err
			}
		}
		if err := os.Remove(s.file("")); err != nil {
			return err
		}
		return syncStorageDir(s.base)
	})
}
