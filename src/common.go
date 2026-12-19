package main

import (
	"compress/gzip"
	"errors"

	"golang.org/x/sys/unix"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
)

var disk = storage{base: "/var/config"}

func privateDir(path string) error {
	if err := os.Mkdir(path, 0700); err != nil && !os.IsExist(err) {
		return err
	}
	f, err := os.Lstat(path)
	if err != nil || !f.IsDir() || f.Mode().Perm() != 0700 {
		return errors.New("unsafe runtime directory")
	}
	var st unix.Stat_t
	if unix.Lstat(path, &st) != nil || st.Uid != 0 {
		return errors.New("runtime directory not root-owned")
	}
	return nil
}
func lock(path string) (*os.File, error) {
	f, e := os.OpenFile(path, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, e
	}
	if e = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); e != nil {
		f.Close()
		return nil, e
	}
	return f, nil
}
func memOK() bool {
	b, e := os.ReadFile("/proc/meminfo")
	if e != nil {
		return false
	}
	for _, l := range strings.Split(string(b), "\n") {
		v := strings.Fields(l)
		if len(v) > 1 && v[0] == "MemAvailable:" {
			n, e := strconv.Atoi(v[1])
			return e == nil && n >= 16384
		}
	}
	return false
}
func mountsOK(needSpace int) error {
	if os.Geteuid() != 0 {
		return errors.New("local administrator required")
	}
	m, e := os.ReadFile("/proc/mounts")
	if e != nil {
		return e
	}
	cfg, ram := false, false
	for _, s := range strings.Split(string(m), "\n") {
		f := strings.Fields(s)
		if len(f) < 4 {
			continue
		}
		if f[1] == "/run" {
			ram = f[2] == "tmpfs" && strings.HasPrefix(f[3], "rw,")
		}
		if f[1] == "/var/config" {
			cfg = f[0] == "ubi0:ubi_Config" && f[2] == "ubifs" && strings.HasPrefix(f[3], "rw,")
		}
	}
	if !ram || !cfg {
		return errors.New("expected /run tmpfs and /var/config UBIFS")
	}
	if needSpace > 0 {
		var fs unix.Statfs_t
		if e = unix.Statfs("/var/config", &fs); e != nil {
			return e
		}
		if int64(fs.Bavail)*int64(fs.Bsize) < int64(needSpace)+2*1024*1024 {
			return errors.New("need at least 2 MiB free after installation")
		}
		b, e := os.ReadFile("/etc/init.d/rc35")
		if e != nil || digest(b) != "b53baf1b909c9822045bd6da81d753f9b9d3290d8cb9fcb22b301eac50acab16" {
			return errors.New("rc35 differs from TS-4022 V4.0.0-240112")
		}
	}
	return privateDir(volatile)
}

const configHash = "6f05140bea6c9642f25f15a74be3337dc456ec4cc9e18b81bb36c6cc3ff3d62d"
const kernelBuild = "Linux version 4.4.140 (igor@igor-GP73-Leopard-8RD) (gcc version 4.8.5 20150209 (prerelease) (Realtek MSDK-4.8.5p1 Build 3068) ) #1 SMP Fri Jan 12 14:16:34 MSK 2024"

func configOK(r io.Reader) bool {
	in, e := gzip.NewReader(r)
	if e != nil {
		return false
	}
	defer in.Close()
	b, e := io.ReadAll(io.LimitReader(in, 256*1024))
	return e == nil && digest(b) == configHash
}

func checkPlatform() error {
	if runtime.GOARCH != "mips" {
		return errors.New("unexpected architecture")
	}
	v, e := os.ReadFile("/proc/version")
	if e != nil || strings.TrimSpace(string(v)) != kernelBuild {
		return errors.New("expected original TS-4022 Linux 4.4.140 build of 2024-01-12")
	}
	b, e := os.ReadFile("/proc/cpuinfo")
	machine := ""
	if e == nil {
		for _, line := range strings.Split(string(b), "\n") {
			name, value, ok := strings.Cut(line, ":")
			if ok && strings.TrimSpace(name) == "machine" {
				machine = strings.TrimSpace(value)
				break
			}
		}
	}
	if machine != "rtk,9607c" {
		return errors.New("expected rtk,9607c")
	}
	f, e := os.Open("/proc/config.gz")
	if e != nil {
		return errors.New("cannot verify kernel configuration")
	}
	defer f.Close()
	if !configOK(f) {
		return errors.New("kernel config SHA-256 does not match TS-4022 V4.0.0-240112")
	}
	v, e = os.ReadFile("/proc/sys/kernel/modules_disabled")
	if e != nil || strings.TrimSpace(string(v)) != "0" {
		return errors.New("module loading unavailable")
	}
	return nil
}
