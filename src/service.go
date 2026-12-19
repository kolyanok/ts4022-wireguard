//go:build !installer && !logomanager

package main

import (
	"context"
	"errors"
	"fmt"

	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
	"time"
)

func stopService() error {
	active, e := running()
	if e != nil {
		return e
	}
	if !active {
		return nil
	}
	if e = os.WriteFile(stopFile, []byte("stop\n"), 0600); e != nil {
		return e
	}
	for i := 0; i < 180; i++ {
		time.Sleep(200 * time.Millisecond)
		active, e = running()
		if e != nil {
			return e
		}
		if !active {
			if msg := report(); msg != "STOPPED" {
				return fmt.Errorf("confirm cleanup before retry: %s", msg)
			}
			return nil
		}
	}
	return errors.New("stop timed out; check status")
}
func startService(boot bool) error {
	active, e := running()
	if e != nil {
		return e
	}
	if active {
		fmt.Println("Already running:", report())
		return nil
	}
	if err := disk.verify(); err != nil {
		return err
	}
	if err := checkPlatform(); err != nil {
		return err
	}
	if driverPresent() {
		return errors.New("WireGuard already loaded; finish the old test first")
	}
	return launch(os.Args[0], boot, nil, nil)
}
func serve(dir string, staged bool) (result error) {
	state("LOCKING")
	l, e := lock(liveFile)
	if e != nil {
		return fmt.Errorf("lock service: %w", e)
	}
	defer l.Close()
	defer func() {
		if result != nil {
			state("FAILED " + result.Error())
		} else {
			state("STOPPED")
		}
	}()
	state("READING_PROFILE")
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer cancel()
	if !staged {
		if e = disk.verify(); e != nil {
			return e
		}
	}
	go func() {
		for wait(ctx, 400*time.Millisecond) {
			if _, e := os.Lstat(stopFile); e == nil {
				cancel()
				return
			}
		}
	}()
	var b []byte
	if staged {
		b, e = io.ReadAll(io.LimitReader(os.Stdin, 4097))
	} else {
		b, e = os.ReadFile(dir + "/profile.json")
	}
	if e != nil {
		return e
	}
	defer clear(b)
	p, e := readProfile(b)
	if e != nil {
		return e
	}
	defer p.destroy()
	data, e := os.ReadFile(dir + "/wireguard.ko")
	if e != nil {
		return e
	}
	state("LOADING_MODULE")
	owned, e := loadDriver(data)
	if e != nil {
		return e
	}
	if owned {
		defer func() { result = errors.Join(result, unloadOwned()) }()
	}
	state("MODULE_LOADED")
	var gate *admission
	if staged {
		pipe := os.NewFile(3, "activation")
		if pipe == nil {
			return errors.New("activation pipe unavailable")
		}
		defer pipe.Close()
		gate = &admission{pipe: pipe}
	}
	return runService(ctx, p, gate)
}
func command(op string) error {
	if e := mountsOK(0); e != nil {
		return e
	}
	if op == "serve" {
		return serve(home, false)
	}
	if op == "stage" {
		cwd := filepath.Dir(os.Args[0])
		if !strings.HasPrefix(cwd, volatile+"/trial-") {
			return errors.New("test must run from RAM")
		}
		return serve(cwd, true)
	}
	if op == "status" {
		defer logoStatus()
		enabled, e := disk.enabled()
		if e != nil {
			return e
		}
		active, e := running()
		if e != nil {
			return e
		}
		fmt.Printf("autostart=%t running=%t module=%t\n", enabled, active, driverPresent())
		if line := report(); line != "" {
			fmt.Println(line)
		}
		return nil
	}
	if op == "boot" {
		installLock, err := lock(volatile + "/installer")
		if err != nil {
			return errors.New("installation in progress")
		}
		defer installLock.Close()
	}
	l, e := lock(volatile + "/management")
	if e != nil {
		return errors.New("management operation in progress")
	}
	defer l.Close()
	switch op {
	case "boot":
		yes, e := disk.enabled()
		if e != nil || !yes {
			return e
		}
		if e := disk.change(disk.recoverSwap); e != nil {
			return e
		}
		// Boot the VPN independently. Even a missing web file is nonfatal.
		result := startService(true)
		bootArt()
		return result
	case "start":
		return startService(false)
	case "stop":
		return stopService()
	case "restart":
		if e = stopService(); e != nil {
			return e
		}
		return startService(false)
	case "disable", "uninstall":
		if e = disk.disable(); e != nil {
			return e
		}
		if e = stopService(); e != nil {
			return e
		}
		if op == "uninstall" {
			if mode, err := modeRead(); err == nil && mode != "off" {
				if err = setArt("off"); err != nil {
					fmt.Fprintln(os.Stderr, "logo cleanup:", err)
				}
				if err = modeWrite("off"); err != nil {
					return err
				}
			}
			return disk.remove()
		}
		return nil
	case "enable":
		if e = checkPlatform(); e != nil {
			return e
		}
		return disk.enable()
	default:
		return errors.New("unknown command")
	}
}
func main() {
	runtime.GOMAXPROCS(1)
	debug.SetMemoryLimit(8 << 20)
	debug.SetGCPercent(60)
	syscall.Umask(0077)
	if len(os.Args) != 2 {
		os.Exit(2)
	}
	op := os.Args[1]
	isWorker := op == "serve" || op == "stage"
	if isWorker {
		state("WORKER_ENTERED")
	}
	if err := command(op); err != nil {
		if isWorker {
			state("FAILED " + err.Error())
		}
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}
	if op != "status" && !isWorker {
		fmt.Println("OK", op)
	}
}
