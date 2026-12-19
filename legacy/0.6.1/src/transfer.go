//go:build installer

// Client TCP connection, TLS server role. Public fingerprint is shown at the local console.
// TLS carries a single profile and two pinned binaries. No listener on the router.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"runtime"
	"runtime/debug"
	"syscall"
	"time"
)

var serviceHash string // pinned at build time

type request struct {
	profile
	Install, Update                    bool
	ModuleSHA256, ServiceSHA256, Nonce string
	module, service                    []byte
}

func receiveFile(r io.Reader, expected string, limit uint32) ([]byte, error) {
	var n uint32
	if e := binary.Read(r, binary.BigEndian, &n); e != nil || n < 1024 || n > limit {
		return nil, errors.New("invalid payload size")
	}
	b := make([]byte, n)
	if _, e := io.ReadFull(r, b); e != nil || digest(b) != expected {
		return nil, errors.New("file not received intact")
	}
	return b, nil
}
func newTLS() (*tls.Config, string, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	c := x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, &c, &c, &k.PublicKey, k)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(der)
	fp := base64.RawURLEncoding.EncodeToString(sum[:])
	return &tls.Config{MinVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}, SessionTicketsDisabled: true, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}}, fp, nil
}
func receiveProfile(conn net.Conn, commit [32]byte, show func(string)) (*request, error) {
	defer conn.Close()
	cfg, fp, err := newTLS()
	if err != nil {
		return nil, err
	}
	s := tls.Server(conn, cfg)
	defer s.Close()
	if e := s.SetDeadline(time.Now().Add(180 * time.Second)); e != nil {
		return nil, e
	}
	if e := s.Handshake(); e != nil {
		return nil, errors.New("profile TLS handshake failed")
	}
	show(fp)
	var n uint32
	if e := binary.Read(s, binary.BigEndian, &n); e != nil {
		return nil, errors.New("transfer cancelled or fingerprint not verified")
	}
	if n == 0 || n > 4096 {
		return nil, errors.New("invalid profile size")
	}
	b := make([]byte, n)
	defer clear(b)
	if _, e := io.ReadFull(s, b); e != nil {
		return nil, errors.New("profile transfer interrupted")
	}
	if sha256.Sum256(b) != commit {
		return nil, errors.New("profile digest mismatch")
	}
	var p request
	if e := json.Unmarshal(b, &p); e != nil {
		return nil, errors.New("invalid profile format")
	}
	if e := p.validate(); e != nil {
		return nil, e
	}

	nonce, err := hex.DecodeString(p.Nonce)
	if err != nil || len(nonce) != 16 || p.Install && p.Update || len(serviceHash) != 64 || p.ModuleSHA256 != driverHash || p.ServiceSHA256 != serviceHash {
		return nil, errors.New("invalid request or package version")
	}
	if p.module, err = receiveFile(s, driverHash, 1<<20); err != nil {
		return nil, err
	}
	if p.service, err = receiveFile(s, serviceHash, 4<<20); err != nil {
		return nil, err
	}
	if _, e := s.Write([]byte("OK\n")); e != nil {
		return nil, errors.New("profile acknowledgment failed")
	}
	return &p, nil
}
func importLAN(address, expected string) error {
	ep, err := netip.ParseAddrPort(address)
	if err != nil || !netip.MustParsePrefix("192.168.0.0/24").Contains(ep.Addr()) || ep.Addr().As4()[3] < 2 || ep.Addr().As4()[3] == 255 || ep.Port() < 1024 {
		return errors.New("expected Mac on local LAN")
	}
	digest, err := hex.DecodeString(expected)
	if err != nil || len(digest) != 32 {
		return errors.New("invalid digest")
	}
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(192, 168, 0, 1)}, Timeout: 12 * time.Second}
	c, e := d.Dial("tcp4", ep.String())
	if e != nil {
		return fmt.Errorf("connection to Mac: %w", e)
	}
	p, e := receiveProfile(c, [32]byte(digest), func(fp string) { fmt.Println("Copy this fingerprint to the Mac:"); fmt.Println(fp) })

	if e != nil {
		return e
	}
	defer clear(p.Key)
	defer clear(p.PSK)

	return applyRequest(p)
}
func main() {
	runtime.GOMAXPROCS(1)
	debug.SetMemoryLimit(10 << 20)
	debug.SetGCPercent(60)
	syscall.Umask(0077)
	if len(os.Args) != 4 || os.Args[1] != "import" {
		os.Exit(2)
	}
	if e := runSetup(); e != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", e)
		os.Exit(1)
	}
}
func runSetup() error {
	if e := mountsOK(0); e != nil {
		return e
	}
	if e := checkPlatform(); e != nil {
		return e
	}
	if !memOK() {
		return errors.New("low memory")
	}
	l, e := lock(volatile + "/installer")
	if e != nil {
		return errors.New("another installation is running")
	}
	defer l.Close()
	return importLAN(os.Args[2], os.Args[3])
}
