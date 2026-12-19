//go:build vmlab && !installer

package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
	"testing"
)

func TestVM(t *testing.T) {
	if err := privateDir(volatile); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("/run/fixture.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := readProfile(b)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	if err := runService(ctx, p, nil); err != nil {
		t.Fatal(err)
	}
	state("STOPPED")
}
