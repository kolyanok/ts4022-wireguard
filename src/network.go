//go:build !installer

package main

import (
	"context"
	"errors"
	"fmt"
	nl "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const trialAlias = "ts4022-wg6"

func ensureAddressFree(a netip.Addr, routes []string) error {
	if _, err := os.Lstat("/sys/class/net/" + hostName); !os.IsNotExist(err) {
		return errors.New("tswg0 name unavailable")
	}
	existing, e := nl.RouteListFiltered(nl.FAMILY_V4, &nl.Route{Table: unix.RT_TABLE_UNSPEC}, nl.RT_FILTER_TABLE)
	if e != nil {
		return e
	}
	for _, r := range existing {
		if r.Dst == nil {
			continue
		}
		bits, _ := r.Dst.Mask.Size()
		if bits > 0 {
			if x, e := netip.ParsePrefix(r.Dst.String()); e == nil {
				for _, s := range routes {
					if x.Overlaps(netip.MustParsePrefix(s)) {
						return fmt.Errorf("route conflict with %s", r.Dst.String())
					}
				}
			}
		}
		if bits > 0 && r.Dst.Contains(a.AsSlice()) {
			return errors.New("tunnel IP conflicts with an existing route")
		}
	}
	return nil
}

func matchingLink(l nl.Link, idx int) bool {
	return l != nil && l.Type() == "wireguard" && l.Attrs().Index == idx && idx > 0 && l.Attrs().Name == hostName && l.Attrs().MasterIndex == 0
}
func ours(l nl.Link, idx int) bool { return matchingLink(l, idx) && l.Attrs().Alias == trialAlias }
func removeLink(idx int) error {
	l, e := nl.LinkByIndex(idx)
	if e != nil {
		var missing nl.LinkNotFoundError
		if errors.As(e, &missing) || errors.Is(e, unix.ENODEV) {
			return nil
		}
		return e
	}
	if !ours(l, idx) {
		return errors.New("the device changed, refusing removal")
	}
	return nl.LinkDel(l)
}
func addLink(src netip.Addr) (index int, err error) {
	attrs := nl.NewLinkAttrs()
	attrs.Name = hostName
	attrs.MTU = mtu
	attrs.Alias = trialAlias
	wg := &nl.Wireguard{LinkAttrs: attrs}
	if e := nl.LinkAdd(wg); e != nil {
		return 0, fmt.Errorf("create kernel WireGuard interface: %w", e)
	}
	idx := wg.Attrs().Index
	initializing := true
	defer func() {
		if err != nil && idx > 0 {
			if x, geterr := nl.LinkByIndex(idx); initializing && geterr == nil && matchingLink(x, idx) && x.Attrs().Flags&net.FlagUp == 0 && x.Attrs().Alias == "" {
				_ = nl.LinkDel(x)
			} else {
				_ = removeLink(idx)
			}
		}
	}()
	l, e := nl.LinkByName(hostName)
	if e != nil {
		return 0, e
	}
	if idx == 0 {
		idx = l.Attrs().Index
	}
	// Some older kernels ignore IFLA_IFALIAS in RTM_NEWLINK.
	if matchingLink(l, idx) && l.Attrs().Flags&net.FlagUp == 0 && l.Attrs().Alias == "" {
		if e = nl.LinkSetAlias(l, trialAlias); e != nil {
			return 0, fmt.Errorf("set WireGuard link alias: %w", e)
		}
		l, e = nl.LinkByIndex(idx)
		if e != nil {
			return 0, e
		}
	}
	if !ours(l, idx) || l.Attrs().Flags&net.FlagUp != 0 {
		return 0, errors.New("new WireGuard link failed identity check")
	}
	initializing = false
	if e = nl.LinkSetMTU(l, mtu); e != nil {
		return 0, e
	}
	for _, opt := range [][2]string{{"rp_filter", "2"}, {"forwarding", "1"}, {"send_redirects", "0"}} {
		if err = os.WriteFile("/proc/sys/net/ipv4/conf/"+hostName+"/"+opt[0], []byte(opt[1]+"\n"), 0600); err != nil {
			return 0, err
		}
	}
	if e = nl.AddrAdd(l, &nl.Addr{IPNet: &net.IPNet{IP: src.AsSlice(), Mask: net.CIDRMask(32, 32)}}); e != nil {
		return 0, e
	}
	return idx, nil
}

type undoList []func() error

func (u *undoList) push(f func() error) { *u = append(*u, f) }
func (u *undoList) clean() error {
	var last error
	for i := len(*u) - 1; i >= 0; i-- {
		if e := (*u)[i](); e != nil {
			fmt.Fprintln(os.Stderr, "Rollback:", e)
			last = e
		}
	}
	return last
}
func cidr(s string) *net.IPNet { _, n, _ := net.ParseCIDR(s); return n }
func lanName() (string, error) {
	a, e := nl.AddrList(nil, nl.FAMILY_V4)
	if e != nil {
		return "", e
	}
	var name string
	for _, v := range a {
		if v.IP.String() != gatewayLAN {
			continue
		}
		ones, _ := v.Mask.Size()
		if ones != 24 || name != "" {
			return "", errors.New("expected exactly one 192.168.0.1/24 LAN")
		}
		l, e := nl.LinkByIndex(v.LinkIndex)
		if e != nil {
			return "", e
		}
		name = l.Attrs().Name
	}
	if name == "" || name == "lo" || strings.ContainsAny(name, " +\t\n") {
		return "", errors.New("LAN 192.168.0.1/24 not found")
	}
	return name, nil
}

type rule struct {
	table, chain string
	args         []string
}

func (r rule) call(verb string) error {
	ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	fields := append([]string{"-t", r.table, verb, r.chain}, r.args...)
	out, e := exec.CommandContext(ctx, "iptables", fields...).CombinedOutput()
	if e != nil {
		return fmt.Errorf("iptables %s %s: %w %s", verb, r.chain, e, strings.TrimSpace(string(out)))
	}
	return nil
}
func firewall(lan, src string, routed bool) []rule {
	var rules []rule
	add := func(t, ch string, args ...string) {
		rules = append(rules, rule{t, ch, args})
	}
	// Drop all unsolicited tunnel traffic. Only allow replies to initiated flows.
	for _, chain := range []string{"INPUT", "FORWARD"} {
		add("filter", chain, "-i", hostName, "-j", "DROP")
		args := []string{"-i", hostName}
		if chain == "FORWARD" {
			args = append(args, "-o", lan, "-d", subnet)
		}
		add("filter", chain, append(args, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT")...)
	}
	if routed {
		add("filter", "FORWARD", "-i", lan, "-s", subnet, "-o", hostName, "-j", "ACCEPT")
		add("nat", "POSTROUTING", "-o", hostName, "-s", subnet, "-j", "SNAT", "--to-source", src)
		for _, dir := range []string{"-o", "-i"} {
			add("mangle", "FORWARD", dir, hostName, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--set-mss", strconv.Itoa(mtu-40))
		}
	}
	return rules
}
func wait(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}
func resolved(ctx context.Context, p *profile, try int) (*profile, error) {
	if p.EndpointHost == "" || try == 0 {
		return p, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", p.EndpointHost)
	if err != nil || len(addrs) == 0 {
		return p, nil
	}
	orig := netip.MustParseAddrPort(p.Endpoint)
	for n := 0; n < len(addrs); n++ {
		ip := addrs[(try-1+n)%len(addrs)].Unmap()
		alt := *p
		alt.Endpoint = netip.AddrPortFrom(ip, orig.Port()).String()
		if alt.validate() == nil {
			return &alt, nil
		}
	}
	return nil, errors.New("DNS result conflicts with local addresses or VPN route")
}

var cleanupFailed = errors.New("cleanup incomplete; check status before restarting")

func connected(ctx context.Context, p *profile, gate *admission) (ret error) {
	a := netip.MustParseAddr(p.Address)
	lan, e := lanName()
	if e != nil {
		return e
	}
	if len(p.Routes) > 0 {
		b, e := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
		if e != nil || strings.TrimSpace(string(b)) != "1" {
			return errors.New("IPv4 forwarding disabled")
		}
	}
	if e = ensureAddressFree(a, p.Routes); e != nil {
		return e
	}
	idx, e := addLink(a)
	if e != nil {
		return e
	}
	var undo undoList
	defer func() {
		// Removing the link also removes its kernel routes. Only our own alias may be removed.
		if e := removeLink(idx); e != nil {
			ret = errors.Join(ret, cleanupFailed, e)
			return
		}
		if e := undo.clean(); e != nil {
			ret = errors.Join(ret, cleanupFailed, e)
		}
	}()
	rules := firewall(lan, a.String(), len(p.Routes) > 0)
	for _, r := range rules {
		if e := r.call("-I"); e != nil {
			return e
		}
		undo.push(func() error {
			for i := 0; i < 3; i++ {
				if r.call("-D") == nil {
					return nil
				}
				if r.call("-C") != nil {
					return nil
				}
				time.Sleep(200 * time.Millisecond)
			}
			return errors.New("cannot remove firewall rule")
		})
	}
	if e = configureWG(idx, p); e != nil {
		return fmt.Errorf("WG configuration: %w", e)
	}
	link, e := nl.LinkByIndex(idx)
	if e != nil || !ours(link, idx) {
		return errors.New("WG interface changed")
	}
	if e = nl.LinkSetUp(link); e != nil {
		return e
	}
	state("CONNECTING")
	start := time.Now()
	var last uint64
	var seen time.Time
	var nextCheck time.Time
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		hs, tx, rx, e := readWG(idx, p.PeerKey)
		if e != nil {
			return fmt.Errorf("WG statistics: %w", e)
		}
		if hs == 0 {
			if time.Since(start) > 36*time.Second {
				return errors.New("no handshake within 36 s")
			}
			if !wait(ctx, time.Second) {
				return ctx.Err()
			}
			continue
		}
		if last == 0 {
			for _, x := range p.Routes {
				if e = nl.RouteAdd(&nl.Route{LinkIndex: idx, Dst: cidr(x), Src: a.AsSlice(), Scope: nl.SCOPE_LINK, Table: unix.RT_TABLE_MAIN}); e != nil {
					return fmt.Errorf("add %s: %w", x, e)
				}
			}
			if gate != nil && !gate.committed {
				stop, err := gate.acknowledge()
				if err != nil || stop {
					return err
				}
			}
			nextCheck = time.Now().Add(60 * time.Second)
		}
		if last != hs {
			last = hs
			seen = time.Now()
		}
		if time.Since(seen) > 6*time.Minute {
			return errors.New("peer handshake expired")
		}
		if time.Now().After(nextCheck) {
			// Stock firmware may reload its firewall after the WAN comes back.
			for _, r := range rules {
				if r.call("-C") != nil {
					return errors.New("firewall changed")
				}
			}
			l, e := nl.LinkByIndex(idx)
			if e != nil || !ours(l, idx) || l.Attrs().Flags&net.FlagUp == 0 {
				return errors.New("link state changed")
			}
			for _, r := range p.Routes {
				t, e := nl.RouteListFiltered(nl.FAMILY_V4, &nl.Route{LinkIndex: idx, Dst: cidr(r)}, nl.RT_FILTER_OIF|nl.RT_FILTER_DST)
				if e != nil || len(t) == 0 {
					return errors.New("route changed")
				}
			}
			nextCheck = time.Now().Add(60 * time.Second)
		}
		state(fmt.Sprintf("UP %s routes=%s keepalive=%ds handshake_unix=%d tx=%d rx=%d", hostName, strings.Join(p.Routes, ","), p.Keep, hs, tx, rx))
		if !wait(ctx, 5*time.Second) {
			return ctx.Err()
		}
	}
}
func runService(ctx context.Context, p *profile, gate *admission) error {
	if err := p.validate(); err != nil {
		return err
	}
	for i := 0; ; i++ {
		if ctx.Err() != nil {
			return nil
		}
		q, e := resolved(ctx, p, i)
		if e == nil {
			e = connected(ctx, q, gate)
		}
		if errors.Is(e, cleanupFailed) {
			return e
		}
		if ctx.Err() != nil {
			if gate != nil && !gate.committed {
				return ctx.Err()
			}
			return nil
		}
		if gate != nil && !gate.committed {
			return e
		}
		if e == nil {
			return nil
		}
		state("RETRY " + e.Error())
		if !wait(ctx, time.Duration(min(60, 10+i*5))*time.Second) {
			return nil
		}
	}
}
