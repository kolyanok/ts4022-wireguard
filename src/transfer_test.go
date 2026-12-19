//go:build installer

package main

import (
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"strconv"
	"testing"
	"time"
)

// This test invokes just the profile decoder with a loopback connection.
// It never invokes the installation, storage or module-loading routines.
func TestLoopbackTransfer(t *testing.T) {
	if os.Getenv("TSWG_TEST_TLS") != "loopback" {
		t.Skip("run with tests/tls_loop.py on Linux")
	}
	port, err := strconv.ParseUint(os.Getenv("TSWG_TEST_PORT"), 10, 16)
	if err != nil || port == 0 {
		t.Fatal("missing loopback port")
	}
	commit, err := hex.DecodeString(os.Getenv("TSWG_TEST_HASH"))
	if err != nil || len(commit) != 32 {
		t.Fatal("bad commitment")
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	conn, err := net.DialTimeout("tcp4", addr, 5*time.Second)
	if err != nil {
		t.Fatal("no local test listener")
	}
	defer conn.Close()
	result, err := receiveProfile(conn, [32]byte(commit), func(pin string) {
		fmt.Println("FP", pin)
	})
	mode := os.Getenv("TSWG_TEST_MODE")
	switch mode {
	case "pin", "digest", "module", "service":
		if err == nil || result != nil {
			t.Fatal("unexpected acceptance of broken transfer")
		}
		return
	case "probe", "install", "update":
	default:
		t.Fatal("unknown loopback test")
	}
	if err != nil || result == nil {
		t.Fatal("profile not accepted", err)
	}
	defer result.destroy()
	if result.Install != (mode == "install") || result.Update != (mode == "update") ||
		len(result.Key) != 32 || len(result.PeerKey) != 32 || len(result.Nonce) != 32 ||
		len(result.PSK) != 32 || result.Keep != 25 || result.Address != "10.77.0.2" ||
		result.Endpoint != "198.51.100.7:51820" || result.EndpointHost != "" {
		t.Fatal("profile changed")
	}
	if mode == "probe" {
		if len(result.Routes) != 0 {
			t.Fatal("unexpected default routes")
		}
	} else if len(result.Routes) != 2 || result.Routes[0] != "192.168.228.0/24" || result.Routes[1] != "10.8.0.1/32" {
		t.Fatal("incorrect route selection")
	}
	if result.ModuleSHA256 != driverHash || result.ServiceSHA256 != serviceHash ||
		digest(result.module) != driverHash || digest(result.service) != serviceHash {
		t.Fatal("binary transfer mismatch")
	}
}
