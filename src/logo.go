//go:build !installer

package main

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// Bind mounts affect only these two static resources. No login template,
// form action, JavaScript or authentication data is read or changed.
//
//go:embed assets/header.css
var headerCSS []byte

//go:embed assets/login.jpg
var loginJPEG []byte

const logoDir = volatile + "/logos"
const logoModeFile = "/var/config/ts4022-logo.mode"
const modePrefix = "TS4022-Logos/1 "
const site = "/home/httpd/web/admin/"

type artwork struct {
	name, file, stock, themed string
}

var art = [2]artwork{
	{"header", site + "style.css", "47130d4acb76176d0339abfd7a2db3a021e41d3a37a2e83acabf948e3828a11f", "5d0e7b3378e87c284cca13267a4840d0b6537321872cbe96bda842f4301150b0"},
	{"login", site + "LoginFiles/logo.jpg", "f0293d50c84e819d94c701d33ac5ff53d45e31d1c60eb1f117b1fdbb1d86a035", "07416d9f9dd7569126d8fe9ebe80250bbee82fd53cbecfe9d7219b1efc679ff1"},
}

func validMode(m string) bool { return m == "both" || m == "header" || m == "login" || m == "off" }
func modeRead() (string, error) {
	if _, e := os.Lstat(logoModeFile); os.IsNotExist(e) {
		return "off", nil
	}
	s, e := storageInfo(logoModeFile, 0600)
	if e != nil || s.Size() > 64 {
		return "", errors.New("unknown logo mode file")
	}
	b, e := os.ReadFile(logoModeFile)
	if e != nil {
		return "", e
	}
	m := strings.TrimSuffix(strings.TrimPrefix(string(b), modePrefix), "\n")
	if !validMode(m) || string(b) != modePrefix+m+"\n" {
		return "", errors.New("foreign logo mode file")
	}
	return m, nil
}
func modeWrite(m string) error {
	if !validMode(m) {
		return errors.New("invalid logo mode")
	}
	prev, e := modeRead()
	if e != nil {
		return e
	}
	if m == prev {
		return nil
	}
	if m == "off" {
		if e = os.Remove(logoModeFile); e != nil {
			return e
		}
	} else {
		f, e := os.CreateTemp(disk.base, ".ts4022-mode-")
		if e != nil {
			return e
		}
		defer os.Remove(f.Name())
		if e = writeStorageFile(f, []byte(modePrefix+m+"\n"), 0600); e != nil {
			return e
		}
		if e = os.Rename(f.Name(), logoModeFile); e != nil {
			return e
		}
	}
	return syncStorageDir(disk.base)
}

// Recognize an overlay only when the mount root, file identity and contents match.
// The earlier temporary logo tool used /run/ts4022-logo/s for the same header.
func (a artwork) inspect() (string, []byte, error) {
	rows, e := os.ReadFile("/proc/self/mountinfo")
	if e != nil {
		return "", nil, e
	}
	var src string
	for _, line := range strings.Split(string(rows), "\n") {
		v := strings.Fields(line)
		if len(v) < 7 || v[4] != a.file {
			continue
		}
		path := "/run" + v[3]
		local := filepath.Dir(path) == logoDir && strings.HasPrefix(filepath.Base(path), a.name+"-")
		temp := a.name == "header" && path == "/run/ts4022-logo/s"
		if src != "" || (!local && !temp) || !strings.Contains(line, " - tmpfs ") {
			return "", nil, fmt.Errorf("foreign mount at %s", a.file)
		}
		src = path
	}
	st, e := os.Lstat(a.file)
	if e != nil || !st.Mode().IsRegular() || st.Size() > 65536 {
		return "", nil, fmt.Errorf("unexpected file at %s", a.file)
	}
	expected := a.stock
	if src != "" {
		from, e := os.Lstat(src)
		if e != nil || !os.SameFile(from, st) {
			return "", nil, fmt.Errorf("unknown source at %s", a.file)
		}
		expected = a.themed
	}
	b, e := os.ReadFile(a.file)
	if e != nil || digest(b) != expected {
		return "", nil, fmt.Errorf("file differs from expected %s", a.file)
	}
	return src, b, nil
}

func (a artwork) set(on bool) error {
	src, orig, e := a.inspect()
	if e != nil {
		return e
	}
	if on == (src != "") {
		return nil
	}
	if !on {
		if e = unix.Unmount(a.file, 0); e != nil {
			return e
		}
		if _, _, e = a.inspect(); e != nil {
			return e
		}
		_ = os.Remove(src)
		if src == "/run/ts4022-logo/s" {
			_ = os.Remove("/run/ts4022-logo")
		}
		return nil
	}
	data := loginJPEG
	if a.name == "header" {
		data = append(bytes.Clone(orig), headerCSS...)
	}
	if digest(data) != a.themed {
		return errors.New("built-in artwork damaged")
	}
	if e = privateDir(logoDir); e != nil {
		return e
	}
	f, e := os.CreateTemp(logoDir, a.name+"-")
	if e != nil {
		return e
	}
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(f.Name())
		}
	}()
	if e = writeStorageFile(f, data, 0444); e != nil {
		return e
	}
	if e = unix.Mount(f.Name(), a.file, "", unix.MS_BIND, ""); e != nil {
		return fmt.Errorf("mount %s: %w", a.name, e)
	}
	src, _, e = a.inspect()
	if e != nil || src != f.Name() {
		undo := unix.Unmount(a.file, 0)
		keep = undo != nil
		return errors.Join(fmt.Errorf("verify mount %s", a.name), e, undo)
	}
	keep = true
	return nil
}

func currentArt() (string, error) {
	var m string
	for _, a := range art {
		s, _, e := a.inspect()
		if e != nil {
			return "", e
		}
		if s != "" {
			if m != "" {
				return "both", nil
			}
			m = a.name
		}
	}
	if m == "" {
		m = "off"
	}
	return m, nil
}
func setArt(m string) error {
	if !validMode(m) {
		return errors.New("invalid logo selection")
	}
	var out error
	for _, a := range art {
		if e := a.set(m == "both" || m == a.name); e != nil {
			out = errors.Join(out, e)
		}
	}
	return out
}
func logoStatus() {
	m, e := modeRead()
	if e != nil {
		fmt.Println("LOGO_STATUS:", e)
		return
	}
	current, err := currentArt()
	if err != nil {
		fmt.Printf("logos=%s visible=unknown reason=%s\n", m, err)
		return
	}
	fmt.Printf("logos=%s visible=%s\n", m, current)
}
func bootArt() {
	m, e := modeRead()
	if e == nil && m != "off" {
		if e = checkPlatform(); e == nil {
			e = setArt(m)
		}
	}
	msg := "logos=" + m + "\n"
	if e != nil {
		msg = "LOGO_ERROR " + e.Error() + "\n"
	}
	_ = os.WriteFile(volatile+"/logo.log", []byte(msg), 0600)
}
