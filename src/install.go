//go:build installer

package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"

	"io"
	"os"
	"os/exec"
)

// Extract only the pinned executable for the RAM trial. The profile reaches
// the probe over a pipe, never in process arguments or a scratch file.
func trial(p *request, b []byte, commit func() error) error {
	d, e := os.MkdirTemp(volatile, "trial-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(d)
	if e = os.WriteFile(d+"/wireguard.ko", p.module, 0600); e != nil {
		return e
	}
	r, e := gzip.NewReader(bytes.NewReader(p.service))
	if e != nil {
		return e
	}
	defer r.Close()
	f, e := os.OpenFile(d+"/wgsvc", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0700)
	if e != nil {
		return e
	}
	n, e := io.Copy(f, io.LimitReader(r, 8<<20))
	if e = errors.Join(e, f.Close()); e != nil {
		return e
	}
	if n >= 8<<20 {
		return errors.New("oversize service")
	}
	return launch(d+"/wgsvc", false, b, commit)
}
func control(op string) error {
	c := exec.Command(home+"/ctl", op)
	c.Dir = "/"
	c.Stdout = os.Stdout
	c.Stderr = os.Stderr
	return c.Run()
}
func applyRequest(p *request) (result error) {
	need := 0
	if p.Install || p.Update {
		need = len(p.module) + len(p.service) + 64*1024
	}
	if p.Update {
		need = 65536
	}
	if e := mountsOK(need); e != nil {
		return e
	}
	b, e := json.Marshal(p.profile)
	if e != nil {
		return e
	}
	defer clear(b)
	active, e := running()
	if e != nil {
		return e
	}
	if active && !p.Update {
		return errors.New("service already running, use --update to change the profile")
	}
	if p.Install {
		for _, n := range []string{home, disk.hook()} {
			if _, e := os.Lstat(n); !os.IsNotExist(e) {
				return errors.New("install directory or startup file occupied, nothing overwritten")
			}
		}
	}
	var old []byte
	if p.Update {
		if e := disk.verify(); e != nil {
			return e
		}
		if _, e := disk.enabled(); e != nil {
			return e
		}
		s, e := os.ReadFile(home + "/wgsvc.gz")
		if e != nil || digest(s) != serviceHash {
			return errors.New("use --update only with the installed service version")
		}
		old, e = os.ReadFile(home + "/profile.json")
		if e != nil {
			return e
		}
		defer clear(old)
		if active {
			if e := control("stop"); e != nil {
				return fmt.Errorf("previous service stop: %w", e)
			}
		}
	}
	restore := active && p.Update
	defer func() {
		if result != nil && restore {
			fmt.Println("Trying previous profile.")
			result = errors.Join(result, control("start"))
		}
	}()
	mg, e := lock(volatile + "/management")
	if e != nil {
		return errors.New("another management operation is running")
	}
	defer mg.Close()
	fmt.Println("Testing in RAM. Waiting for a fresh handshake; default route unchanged.")
	var commit func() error
	written := false
	if p.Install {
		commit = func() error {
			fmt.Println("Saving verified service and enabling startup.")
			if err := disk.install(b, p.module, p.service); err != nil {
				return fmt.Errorf("install: %w", err)
			}
			written = true
			return nil
		}
	} else if p.Update {
		commit = func() error {
			// Rename may have succeeded even if a later sync failed.
			written = true
			return disk.updateProfile(b)
		}
	}
	if e := trial(p, b, commit); e != nil {
		if !written {
			return fmt.Errorf("RAM test or save: %w", e)
		}
		fmt.Println("Activation failed. Rolling back.")
		if p.Install {
			return errors.Join(e, disk.disable(), disk.remove())
		}
		if err := disk.updateProfile(old); err != nil {
			restore = false
			return errors.Join(e, err)
		}
		return e
	}
	restore = false
	if p.Install {
		fmt.Println("INSTALL_OK autostart=on")
	} else if p.Update {
		fmt.Println("UPDATE_OK autostart=unchanged")
	} else {
		fmt.Println("PROBE_OK service stopped, no changes saved")
		return nil
	}
	fmt.Println(home + "/ctl status")
	return nil
}
