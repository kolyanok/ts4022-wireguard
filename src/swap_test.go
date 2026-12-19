package main

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
)

func swapTestFixture(t *testing.T, down bool) (storage, string, []byte) {
	t.Helper()
	orig := legacyHash
	legacyHash = digest([]byte("old"))
	t.Cleanup(func() { legacyHash = orig })
	s := storage{base: t.TempDir()}
	from, to := "old", "new"
	if down {
		from, to = to, from
	}
	storeOK(t, s.install([]byte("profile"), []byte("module"), []byte(from)))
	return s, digest([]byte(from)), []byte(to)
}

func swapCheckResult(t *testing.T, s storage, want string) {
	t.Helper()
	storeOK(t, s.verify())
	storeOK(t, s.recoverSwap())
	storeAssertContents(t, s.file("wgsvc.gz"), want)
	storeAssertContents(t, s.file("wireguard.ko"), "module")
	storeAssertContents(t, s.file("profile.json"), "profile")
	enabled, e := s.enabled()
	storeOK(t, e)
	if !enabled {
		t.Fatal("boot hook was lost")
	}
	items, e := os.ReadDir(s.base)
	storeOK(t, e)
	if len(items) != 2 {
		t.Fatalf("staging files remain: %v", items)
	}
	storeOK(t, s.remove())
}

func TestServiceSwap(t *testing.T) {
	s, from, to := swapTestFixture(t, false)
	storeRefused(t, s.swapService("bad", []byte("old")))
	storeRefused(t, s.swapService(from, nil))
	storeRefused(t, s.swapService(from, []byte("old")))
	storeOK(t, s.swapService(from, to))
	storeAssertContents(t, s.file("wgsvc.gz"), "new")
	storeOK(t, s.swapService(digest(to), []byte("old")))
	swapCheckResult(t, s, "old")
}

func TestServiceSwapCrash(t *testing.T) {
	for _, down := range []bool{false, true} {
		for _, phase := range []string{"partial", "first", "both", "mixed", "damaged", "done"} {
			dir := "up"
			if down {
				dir = "down"
			}
			t.Run(dir+"/"+phase, func(t *testing.T) {
				s, _, to := swapTestFixture(t, down)
				mod := sha256.Sum256([]byte("module"))
				next := sha256.Sum256(to)
				modern := digest([]byte("new"))
				data := map[string][]byte{"wgsvc.gz": to, "manifest": []byte(storageManifest(mod[:], next[:]))}
				a, b := "wgsvc.gz", "manifest"
				want := "old"
				if down {
					a, b = b, a
					want = "new"
				}
				put := func(name string, x []byte) { storeOK(t, os.WriteFile(s.swapPath(modern, name), x, 0600)) }
				if phase == "partial" {
					put(a, nil)
				} else {
					put(a, data[a])
				}
				if phase != "first" && phase != "partial" {
					put(b, data[b])
				}
				if phase == "mixed" || phase == "damaged" || phase == "done" {
					storeOK(t, s.swapPublish(modern, a))
					storeAssertContents(t, s.file("wgsvc.gz"), "new")
					storeRefused(t, s.verify())
					want = string(to)
					if phase == "damaged" {
						put(b, []byte("corrupt"))
						storeRefused(t, s.recoverSwap())
						storeAssertContents(t, s.file("wgsvc.gz"), "new")
						put(b, data[b])
					}
					if phase == "done" {
						storeOK(t, s.swapPublish(modern, b))
					}
				}
				storeOK(t, s.recoverSwap())
				swapCheckResult(t, s, want)
			})
		}
	}
}

func TestServiceSwapOwnership(t *testing.T) {
	s, from, to := swapTestFixture(t, false)
	path := s.swapPath(digest(to), "manifest")
	other := filepath.Join(s.base, "owner")
	storeOK(t, os.WriteFile(other, []byte("untouched"), 0600))
	storeOK(t, os.Symlink(other, path))
	storeRefused(t, s.swapService(from, to))
	storeRefused(t, s.recoverSwap())
	storeAssertContents(t, path, "untouched")
	storeAssertContents(t, other, "untouched")
	storeOK(t, os.Remove(path))
	storeOK(t, os.Remove(other))
	swapCheckResult(t, s, "old")
}
