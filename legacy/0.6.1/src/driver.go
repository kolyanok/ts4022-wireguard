//go:build !installer

package main

import (
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"time"
)

func driverPresent() bool {
	st, e := os.Stat("/sys/module/wireguard")
	return e == nil && st.IsDir()
}

func loadDriver(data []byte) (bool, error) {
	if digest(data) != driverHash {
		return false, errors.New("wrong driver SHA-256")
	}
	if driverPresent() {
		return false, errors.New("another WireGuard module already loaded; stop previous trial first")
	}
	if !memOK() {
		return false, errors.New("low RAM before module load")
	}
	if err := checkPlatform(); err != nil {
		return false, err
	}
	if err := unix.InitModule(data, ""); err != nil {
		return false, fmt.Errorf("load WireGuard: %w", err)
	}
	return true, nil
}
func unloadOwned() error {
	var err error
	for i := 0; i < 5; i++ {
		err = unix.DeleteModule("wireguard", unix.O_NONBLOCK)
		if err == nil || err == unix.ENOENT {
			fmt.Println("WIREGUARD_UNLOADED")
			return nil
		}
		if err != unix.EBUSY && err != unix.EAGAIN {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("WireGuard remains loaded, no forced unload: %w", err)
}
