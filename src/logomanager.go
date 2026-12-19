//go:build logomanager

package main

import (
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"syscall"
)

// Both versions are fixed assets in the offline installer. There are no
// arbitrary paths or commands in the upgrade protocol and no config transfer.
//
//go:embed assets/0.6.1.gz assets/0.6.2.gz
var releases embed.FS
var modernHash string // pinned by the build script

func fileHash(path string) (string, error) {
	b, e := swapHash(path)
	return hex.EncodeToString(b), e
}
func versionBlob(version string) ([]byte, error) {
	path := "assets/0.6.2.gz"
	if version == legacyHash {
		path = "assets/0.6.1.gz"
	} else if version != modernHash {
		return nil, errors.New("unsupported WG release")
	}
	data, e := releases.ReadFile(path)
	if e != nil || digest(data) != version {
		return nil, errors.New("embedded runtime failed verification")
	}
	return data, nil
}

func applyBrand(m string) error {
	if m == "undo" {
		m = "off"
	} else if !validMode(m) || m == "off" {
		return errors.New("expected both, login, header or undo")
	}
	if e := mountsOK(0); e != nil {
		return e
	}
	if e := checkPlatform(); e != nil {
		return e
	}
	if !memOK() {
		return errors.New("low RAM")
	}
	i, e := lock(volatile + "/installer")
	if e != nil {
		return errors.New("another installer is running")
	}
	defer i.Close()
	l, e := lock(volatile + "/management")
	if e != nil {
		return errors.New("another operation in progress")
	}
	defer l.Close()
	return disk.change(func() error {
		if e := disk.recoverSwap(); e != nil {
			return e
		}
		if e := disk.verify(); e != nil {
			return fmt.Errorf("installed WG files: %w", e)
		}
		yes, e := disk.enabled()
		if e != nil {
			return e
		}
		if !yes && m != "off" {
			return errors.New("WG autostart is disabled, nothing changed")
		}
		if h, e := fileHash(disk.file("wireguard.ko")); e != nil || h != driverHash {
			return errors.New("wrong wireguard.ko")
		}
		current, e := fileHash(disk.file("wgsvc.gz"))
		if e != nil {
			return e
		}
		if current != legacyHash && current != modernHash {
			return errors.New("expected WG 0.6.1 or matching 0.6.2")
		}
		goal := modernHash
		if m == "off" {
			goal = legacyHash
		}
		var payload []byte
		if current != goal {
			payload, e = versionBlob(goal)
			if e != nil {
				return e
			}
			if e = mountsOK(len(payload) + 65536); e != nil {
				return e
			}
		}
		before, e := modeRead()
		if e != nil {
			return e
		}
		was, e := currentArt()
		if e != nil {
			return e
		}
		fmt.Println("Verified TS-4022, WG and web assets. Checking RAM overlays.")
		if e = setArt(m); e != nil {
			return errors.Join(e, setArt(was))
		}
		after, e := currentArt()
		if e != nil || after != m {
			return errors.Join(errors.New("logo check failed"), e, setArt(was))
		}
		if e = modeWrite(m); e != nil {
			return errors.Join(e, modeWrite(before), setArt(was))
		}
		if current != goal {
			fmt.Println("Saving runtime and manifest. Running tunnel stays up.")
			e = disk.swapService(current, payload)
			if e != nil {
				rec := disk.recoverSwap()
				now, err := fileHash(disk.file("wgsvc.gz"))
				if rec != nil || err != nil {
					return errors.Join(e, rec, err, errors.New("rerun logo.py to check interrupted upgrade"))
				}
				if now != goal {
					return errors.Join(e, modeWrite(before), setArt(was))
				}
			}
		}
		if e = disk.verify(); e != nil {
			return e
		}
		final, e := fileHash(disk.file("wgsvc.gz"))
		if e != nil || final != goal {
			return errors.New("runtime readback failed")
		}
		chosen, e := modeRead()
		if e != nil || chosen != m {
			return errors.New("mode readback failed")
		}
		if m == "off" {
			fmt.Println("LOGO_OFF WG=0.6.1")
		} else {
			fmt.Printf("LOGO_OK logos=%s WG=0.6.2 autostart=on\n", m)
		}
		return nil
	})
}
func main() {
	runtime.GOMAXPROCS(1)
	debug.SetMemoryLimit(10 << 20)
	syscall.Umask(0077)
	if len(os.Args) != 2 {
		os.Exit(2)
	}
	if e := applyBrand(os.Args[1]); e != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", e)
		os.Exit(1)
	}
}
