package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

const (
	home       = "/var/config/ts4022-wg"
	volatile   = "/run/ts4022-wg"
	driverHash = "d4ed55e44eb4caf92bd55c13be8535963de33dec2128f54aca864f0444789bd2"
	hostName   = "tswg0"
	subnet     = "192.168.0.0/24"
	gatewayLAN = "192.168.0.1"
	mtu        = 1320
)

func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

type profile struct {
	Key, PeerKey, PSK []byte
	Address           string
	Endpoint          string
	EndpointHost      string
	Keep              int
	Routes            []string
}

func (p *profile) destroy() { clear(p.Key); clear(p.PSK) }
func readProfile(b []byte) (*profile, error) {
	var p profile
	if len(b) > 4096 || json.Unmarshal(b, &p) != nil {
		return nil, errors.New("invalid configuration file")
	}
	return &p, p.validate()
}
func vpnIP(a netip.Addr) bool {
	return a.Is4() && a.IsGlobalUnicast() && a.As4()[0] != 0 && a.As4()[0] < 224 && !netip.MustParsePrefix(subnet).Contains(a)
}
func (p *profile) validate() error {
	a, e := netip.ParseAddr(p.Address)
	if e != nil || !vpnIP(a) {
		return errors.New("invalid tunnel address or overlap with local LAN")
	}
	ep, e := netip.ParseAddrPort(p.Endpoint)
	if e != nil || ep.Port() == 0 || !vpnIP(ep.Addr()) || ep.Addr() == a {
		return errors.New("invalid WG endpoint")
	}
	if h := p.EndpointHost; h != "" {
		if len(h) > 254 || strings.ContainsAny(h, "\x00 \t\n/:%") {
			return errors.New("invalid endpoint name")
		}
		for _, label := range strings.Split(strings.TrimSuffix(h, "."), ".") {
			if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return errors.New("invalid DNS label")
			}
			for _, r := range label {
				if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
					return errors.New("invalid DNS label")
				}
			}
		}
	}
	if p.Keep < 1 || p.Keep > 120 {
		return errors.New("keepalive must be 1..120")
	}
	if len(p.Routes) > 8 {
		return errors.New("too many routes")
	}
	prefixes := make([]netip.Prefix, 0, len(p.Routes))
	for _, route := range p.Routes {
		x, e := netip.ParsePrefix(route)
		if e != nil || !vpnIP(x.Addr()) || x.Masked().String() != route || x.Bits() < 16 || x.Overlaps(netip.MustParsePrefix(subnet)) || x.Contains(ep.Addr()) || (x.Bits() >= 31 && x.Contains(a)) {
			return errors.New("refusing broad, invalid or conflicting route")
		}
		for _, y := range prefixes {
			if x.Overlaps(y) {
				return errors.New("overlapping routes")
			}
		}
		prefixes = append(prefixes, x)
	}
	nz := func(k []byte) bool { return len(k) == 32 && !bytes.Equal(k, make([]byte, 32)) }
	if !nz(p.Key) || !nz(p.PeerKey) || (p.PSK != nil && !nz(p.PSK)) {
		return errors.New("invalid WireGuard key")
	}
	k, _ := ecdh.X25519().NewPrivateKey(p.Key)
	r, _ := ecdh.X25519().NewPublicKey(p.PeerKey)
	if _, e := k.ECDH(r); e != nil || k.PublicKey().Equal(r) {
		return errors.New("invalid remote public key")
	}
	return nil
}
