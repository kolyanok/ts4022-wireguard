package main

import (
	"bytes"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"
	"time"
)

const liveFile = volatile + "/live"
const stopFile = volatile + "/stop"
const stateFile = volatile + "/state"
const logFile = volatile + "/worker.log"

func writeState(text string) error {
	if err := os.WriteFile(stateFile+".new", []byte(text+"\n"), 0600); err != nil {
		return err
	}
	return os.Rename(stateFile+".new", stateFile)
}
func state(text string) {
	if err := writeState(text); err != nil {
		fmt.Fprintln(os.Stderr, "state:", err)
	}
}
func report() string { b, _ := os.ReadFile(stateFile); return strings.TrimSpace(string(b)) }
func running() (bool, error) {
	l, e := lock(liveFile)
	if errors.Is(e, unix.EWOULDBLOCK) {
		return true, nil
	}
	if e != nil {
		return false, e
	}
	return false, l.Close()
}

// A candidate is held at the first successful handshake. Before the activating
// parent acknowledges it, losing the parent closes the pipe and drops the link.
// No tunnel credentials are sent over this one-byte control channel.
type admission struct {
	pipe      *os.File
	committed bool
}

func (g *admission) acknowledge() (bool, error) {
	defer g.pipe.Close()
	if err := writeState("READY"); err != nil {
		return false, err
	}
	var v [1]byte

	deadline := time.Now().Add(60 * time.Second)
	for {
		left := time.Until(deadline)
		if left <= 0 {
			return false, errors.New("activation timed out")
		}
		fs := []unix.PollFd{{Fd: int32(g.pipe.Fd()), Events: unix.POLLIN}}
		count, err := unix.Poll(fs, 1+int(left/time.Millisecond))
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return false, err
		}
		if count > 0 {
			break
		}
	}
	if _, err := io.ReadFull(g.pipe, v[:]); err != nil {
		return false, errors.New("activation cancelled or timed out")
	}
	switch v[0] {
	case 'T':
		return true, nil
	case 'C':
		if e := disk.verify(); e != nil {
			return false, fmt.Errorf("verify installed files: %w", e)
		}
		g.committed = true
		return false, nil
	}
	return false, errors.New("unknown activation request")
}

// Exec the known absolute path from tmpfs. No re-exec through /proc/self/exe.
// A regular file avoids a pipe lifetime tied to the installing terminal.
func launch(exe string, boot bool, profileBytes []byte, commit func() error) (res error) {
	if !filepath.IsAbs(exe) {
		return errors.New("service executable must be an absolute path")
	}
	active, e := running()
	if e != nil {
		return e
	}
	if active {
		return errors.New("a service is already running")
	}
	if e = os.Remove(stopFile); e != nil && !os.IsNotExist(e) {
		return e
	}
	if e = writeState("STARTING"); e != nil {
		return e
	}
	stage := profileBytes != nil
	op := "serve"
	if stage {
		op = "stage"
	}
	c := exec.Command(exe, op)
	c.Dir = "/"
	c.Env = []string{"PATH=/bin:/sbin:/usr/bin:/usr/sbin", "HOME=/", "GOMAXPROCS=1", "GOTRACEBACK=none"}
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	log, e := os.OpenFile(logFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|unix.O_NOFOLLOW, 0600)
	if e != nil {
		return e
	}
	defer log.Close()
	c.Stderr = log
	var r, w *os.File
	if stage {
		r, w, e = os.Pipe()
		if e != nil {
			return e
		}
		defer r.Close()
		defer w.Close()
		c.ExtraFiles = []*os.File{r}
		c.Stdin = bytes.NewReader(profileBytes)
	}
	debug.FreeOSMemory()
	if e = c.Start(); e != nil {
		return fmt.Errorf("launch: %w", e)
	}
	if r != nil {
		_ = r.Close()
	}
	done := make(chan struct{})
	var exitErr error
	go func() { exitErr = c.Wait(); close(done) }()
	// Errors must show the actual wait status, even if the child died before main.
	describe := func() error {
		phase := report()
		detail := "exit status 0"
		if exitErr != nil {
			detail = exitErr.Error()
		}
		return fmt.Errorf("worker stopped (%s), phase=%s, log=%s", detail, phase, logFile)
	}
	if stage {
		defer func() {
			if res == nil {
				return
			}
			_ = w.Close()
			select {
			case <-done:
				return
			default:
			}
			_ = c.Process.Signal(syscall.SIGTERM)
			select {
			case <-done:
			case <-time.After(20 * time.Second):
				res = errors.Join(res, errors.New("worker cleanup timed out"))
			}
		}()
	}
	deadline := time.NewTimer(55 * time.Second)
	defer deadline.Stop()
	poll := time.NewTicker(120 * time.Millisecond)
	defer poll.Stop()
	sent := false
	for {
		select {
		case <-done:
			if stage && sent && commit == nil && exitErr == nil && report() == "STOPPED" {
				return nil
			}
			return describe()
		case <-deadline.C:
			return fmt.Errorf("start timed out at %s, log=%s", report(), logFile)
		case <-poll.C:
			line := report()
			if stage && !sent && line == "READY" {
				fmt.Println("HANDSHAKE_OK default=unchanged")
				fmt.Println("RAM_TEST_OK")
				action := byte('T')
				if commit != nil {
					if err := commit(); err != nil {
						return err
					}
					action = 'C'
				}
				if _, err := w.Write([]byte{action}); err != nil {
					return fmt.Errorf("acknowledge: %w", err)
				}
				sent = true
				_ = w.Close()
				deadline.Reset(35 * time.Second)
				continue
			}
			if boot && (line == "CONNECTING" || strings.HasPrefix(line, "RETRY ")) {
				return nil
			}
			if strings.HasPrefix(line, "UP ") && (!stage || sent && commit != nil) {
				active, e := running()
				if e != nil {
					return e
				}
				if active {
					fmt.Println(line)
					return nil
				}
			}
		}
	}
}
