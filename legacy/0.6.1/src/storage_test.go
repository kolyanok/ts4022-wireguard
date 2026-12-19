package main

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func storeOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func storeRefused(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("operation should have been refused")
	}
}

func storeStart(t *testing.T) storage {
	t.Helper()
	s := storage{base: t.TempDir()}
	storeOK(t, s.install([]byte("profile"), []byte("module"), []byte("service")))
	return s
}

func storeAssertContents(t *testing.T, path, value string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil || string(got) != value {
		t.Fatalf("unexpected contents of %s", path)
	}
}

func TestStorageLifecycle(t *testing.T) {
	s := storeStart(t)
	check := func(want bool) {
		t.Helper()
		storeOK(t, s.verify())
		got, err := s.enabled()
		storeOK(t, err)
		if got != want {
			t.Fatal("wrong enabled state")
		}
	}
	check(true)
	storeAssertContents(t, s.hook(), hookScript)
	storeAssertContents(t, s.file("ctl"), ctlScript)
	storeRefused(t, s.install([]byte("new"), []byte("mod"), []byte("svc")))
	storeAssertContents(t, s.file("profile.json"), "profile")
	storeOK(t, s.disable())
	storeOK(t, s.disable())
	check(false)
	storeRefused(t, s.install([]byte("new"), []byte("mod"), []byte("svc")))
	p, err := os.Stat(s.file("profile.json"))
	storeOK(t, err)
	storeOK(t, s.updateProfile([]byte("next")))
	next, err := os.Stat(s.file("profile.json"))
	storeOK(t, err)
	if os.SameFile(p, next) {
		t.Fatal("profile not replaced atomically")
	}
	storeRefused(t, s.updateProfile(nil))
	storeAssertContents(t, s.file("profile.json"), "next")
	check(false)
	storeOK(t, s.enable())
	storeOK(t, s.enable())
	check(true)
	storeOK(t, s.remove())
	storeOK(t, s.disable())
	entries, err := os.ReadDir(s.base)
	storeOK(t, err)
	if len(entries) != 0 {
		t.Fatal("left files behind")
	}
}

func TestStorageRefusesExisting(t *testing.T) {
	for _, kind := range []string{"file", "dir", "hook symlink", "service symlink", "base symlink"} {
		t.Run(kind, func(t *testing.T) {
			s := storage{base: t.TempDir()}
			switch kind {
			case "file":
				storeOK(t, os.WriteFile(s.hook(), []byte(hookScript), 0700))
			case "dir":
				storeOK(t, os.Mkdir(s.file(""), 0700))
			case "hook symlink":
				storeOK(t, os.Symlink("missing", s.hook()))
			case "service symlink":
				storeOK(t, os.Symlink("missing", s.file("")))
			case "base symlink":
				alias := filepath.Join(t.TempDir(), "foreign")
				storeOK(t, os.Symlink(s.base, alias))
				s.base = alias
			}
			storeRefused(t, s.install([]byte("p"), []byte("m"), []byte("s")))
			storeRefused(t, s.enable())
			storeRefused(t, s.remove())
			if kind == "file" || kind == "hook symlink" {
				storeRefused(t, s.disable())
			}
			entries, err := os.ReadDir(s.base)
			storeOK(t, err)
			want := 1
			if kind == "base symlink" {
				want = 0
			}
			if len(entries) != want {
				t.Fatal("changed unrelated entry")
			}
		})
	}
}

func TestStorageNoForeignRemoval(t *testing.T) {
	s := storeStart(t)
	storeOK(t, s.disable())
	storeOK(t, os.WriteFile(s.hook(), []byte(hookScript), 0700))
	storeRefused(t, s.enable())
	storeRefused(t, s.disable())
	storeRefused(t, s.remove())
	storeAssertContents(t, s.hook(), hookScript)
	storeAssertContents(t, s.file("profile.json"), "profile")
}

func TestStorageRejectsTampering(t *testing.T) {
	for _, kind := range []string{"mode", "symlink", "hardlink", "manifest", "module", "service", "ctl", "directory", "boot", "extra"} {
		t.Run(kind, func(t *testing.T) {
			s := storeStart(t)
			p := s.file("profile.json")
			switch kind {
			case "mode":
				storeOK(t, os.Chmod(p, 0644))
			case "symlink":
				storeOK(t, os.Remove(p))
				storeOK(t, os.Symlink(s.file("wgsvc.gz"), p))
			case "hardlink":
				storeOK(t, os.Link(p, filepath.Join(s.base, "extra")))
			case "manifest":
				storeOK(t, os.WriteFile(s.file("manifest"), []byte("changed"), 0600))
			case "module":
				storeOK(t, os.WriteFile(s.file("wireguard.ko"), []byte("changed"), 0600))
			case "service":
				storeOK(t, os.WriteFile(s.file("wgsvc.gz"), []byte("changed"), 0600))
			case "ctl":
				storeOK(t, os.Chmod(s.file("ctl"), 0755))
			case "directory":
				storeOK(t, os.Chmod(s.file(""), 0755))
			case "boot":
				storeOK(t, os.WriteFile(s.file("boot.sh"), []byte("changed"), 0700))
			case "extra":
				storeOK(t, os.WriteFile(s.file("unrelated"), []byte("mine"), 0600))
			}
			if kind != "extra" {
				storeRefused(t, s.verify())
				storeRefused(t, s.updateProfile([]byte("next")))
				storeRefused(t, s.enable())
			}
			storeRefused(t, s.remove())
			if _, err := os.Lstat(p); err != nil {
				t.Fatal("removed unowned path")
			}
			if kind == "extra" {
				storeAssertContents(t, s.file("unrelated"), "mine")
			}
			if kind == "boot" || kind == "directory" {
				storeRefused(t, s.disable())
			} else {
				storeOK(t, s.disable())
			}
		})
	}
}

func TestStorageLock(t *testing.T) {
	s := storeStart(t)
	f, e := os.Open(s.base)
	storeOK(t, e)
	defer f.Close()
	storeOK(t, syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB))
	storeRefused(t, s.disable())
	storeRefused(t, s.remove())
	storeRefused(t, s.updateProfile([]byte("changed")))
	storeAssertContents(t, s.file("profile.json"), "profile")
	storeAssertContents(t, s.hook(), hookScript)
}

func TestStorageInterruptedInstall(t *testing.T) {
	for _, last := range []string{"profile.json", "wireguard.ko", "wgsvc.gz", "ctl", "boot.sh", "manifest"} {
		t.Run(last, func(t *testing.T) {
			s := storage{base: t.TempDir()}
			unrelated := filepath.Join(s.base, "other-config")
			storeOK(t, os.WriteFile(unrelated, []byte("other"), 0600))
			err := s.installWith([]byte("profile"), []byte("module"), []byte("service"), func(f *os.File, b []byte, mode os.FileMode) error {
				if _, err := os.Lstat(s.hook()); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("boot hook published before commit")
				}
				if filepath.Base(f.Name()) != last {
					return writeStorageFile(f, b, mode)
				}
				_, err := f.Write(b[:1])
				storeOK(t, err)
				storeOK(t, f.Close())
				return syscall.ENOSPC
			})
			if !errors.Is(err, syscall.ENOSPC) {
				t.Fatalf("lost write error: %v", err)
			}
			storeAssertContents(t, unrelated, "other")
			entries, err := os.ReadDir(s.base)
			storeOK(t, err)
			if len(entries) != 1 {
				t.Fatal("left partial installation behind")
			}
		})
	}
}

func TestStorageForeignLink(t *testing.T) {
	s := storeStart(t)
	storeOK(t, s.disable())
	storeOK(t, os.Link(s.file("boot.sh"), filepath.Join(s.base, "other")))
	storeRefused(t, s.enable())
	if _, err := os.Lstat(s.hook()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("installed third link")
	}
}
