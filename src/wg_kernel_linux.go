//go:build linux && !installer

package main

// WireGuard Generic Netlink v1. This adapter handles exactly one newly created
// local device, one peer, up to eight explicit prefixes, and no default route.
// Native byte order is explicitly required on MIPS BE for most UAPI fields.
import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"

	nl "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

var errWGReply = errors.New("unexpected WireGuard kernel reply")
var errWGRequest = errors.New("invalid kernel WireGuard settings")

func wgFamily(idx int) (uint16, error) {
	if idx <= 0 || int(uint32(idx)) != idx {
		return 0, errWGRequest
	}
	l, e := nl.LinkByIndex(idx)
	if e != nil || l == nil || l.Type() != "wireguard" || l.Attrs().Name != "tswg0" || l.Attrs().Index != idx || l.Attrs().MasterIndex != 0 {
		return 0, errors.New("expected temporary tswg0 WireGuard device")
	}
	f, e := nl.GenlFamilyGet(unix.WG_GENL_NAME)
	if e != nil || f == nil || f.ID < unix.NLMSG_MIN_TYPE || f.Name != unix.WG_GENL_NAME || f.Version != unix.WG_GENL_VERSION || f.HdrSize != 0 {
		return 0, errors.New("WireGuard generic netlink v1 unavailable")
	}
	return f.ID, nil
}

func wgAlign(n int) int { return (n + 3) &^ 3 }

// A request always fits within one 1024-byte allocation; avoid intermediate
// serializations of the private key and PSK. Clear the request after sending it.
type wgPacket []byte

func (m *wgPacket) attr(kind uint16, data []byte) {
	start := len(*m)
	n := unix.NLA_HDRLEN + len(data)
	*m = (*m)[:start+wgAlign(n)]
	binary.NativeEndian.PutUint16((*m)[start:], uint16(n))
	binary.NativeEndian.PutUint16((*m)[start+2:], kind)
	copy((*m)[start+4:], data)
}
func (m *wgPacket) nest(kind uint16, fill func()) {
	n := len(*m)
	m.attr(kind|unix.NLA_F_NESTED, nil)
	fill()
	binary.NativeEndian.PutUint16((*m)[n:], uint16(len(*m)-n))
}

// p == nil encodes a WG_CMD_GET_DEVICE dump. Endpoint ports alone use
// network byte order; sockaddr_in.sin_family and keepalive are native.
func wgRequest(family uint16, idx int, p *profile) (wgPacket, error) {
	ne := binary.NativeEndian
	msg := make(wgPacket, unix.NLMSG_HDRLEN+unix.GENL_HDRLEN, 1024)
	ne.PutUint16(msg[4:], family)
	ne.PutUint32(msg[8:], 1) // exclusive netlink socket, exactly one request
	msg[17] = unix.WG_GENL_VERSION
	msg.attr(unix.WGDEVICE_A_IFINDEX, ne.AppendUint32(nil, uint32(idx)))
	if p == nil {
		ne.PutUint16(msg[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
		msg[16] = unix.WG_CMD_GET_DEVICE
	} else {
		ep, e := netip.ParseAddrPort(p.Endpoint)
		if e != nil || !ep.Addr().Is4() || ep.Port() == 0 || !ep.Addr().IsGlobalUnicast() || p.Keep < 0 || p.Keep > 65535 ||
			len(p.Key) != unix.WG_KEY_LEN || len(p.PeerKey) != unix.WG_KEY_LEN || (p.PSK != nil && len(p.PSK) != unix.WG_KEY_LEN) {
			return nil, errWGRequest
		}
		ne.PutUint16(msg[6:], unix.NLM_F_REQUEST|unix.NLM_F_ACK)
		msg[16] = unix.WG_CMD_SET_DEVICE
		msg.attr(unix.WGDEVICE_A_FLAGS, ne.AppendUint32(nil, unix.WGDEVICE_F_REPLACE_PEERS))
		msg.attr(unix.WGDEVICE_A_PRIVATE_KEY, p.Key)
		msg.nest(unix.WGDEVICE_A_PEERS, func() {
			msg.nest(0, func() {
				msg.attr(unix.WGPEER_A_PUBLIC_KEY, p.PeerKey)
				if p.PSK != nil {
					msg.attr(unix.WGPEER_A_PRESHARED_KEY, p.PSK)
				}
				msg.attr(unix.WGPEER_A_FLAGS, ne.AppendUint32(nil, unix.WGPEER_F_REPLACE_ALLOWEDIPS))
				var endpoint [unix.SizeofSockaddrInet4]byte
				ne.PutUint16(endpoint[:], unix.AF_INET)
				binary.BigEndian.PutUint16(endpoint[2:], ep.Port())
				copy(endpoint[4:8], ep.Addr().AsSlice())
				msg.attr(unix.WGPEER_A_ENDPOINT, endpoint[:])
				msg.attr(unix.WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL, ne.AppendUint16(nil, uint16(p.Keep)))
				if len(p.Routes) > 0 {
					msg.nest(unix.WGPEER_A_ALLOWEDIPS, func() {
						for _, route := range p.Routes {
							x := netip.MustParsePrefix(route)
							msg.nest(0, func() {
								msg.attr(unix.WGALLOWEDIP_A_FAMILY, ne.AppendUint16(nil, unix.AF_INET))
								msg.attr(unix.WGALLOWEDIP_A_IPADDR, x.Addr().AsSlice())
								msg.attr(unix.WGALLOWEDIP_A_CIDR_MASK, []byte{byte(x.Bits())})
							})
						}
					})
				}
			})
		})

	}
	ne.PutUint32(msg, uint32(len(msg)))
	return msg, nil
}

// Accept old kernels' unflagged nests as well as nests with NLA_F_NESTED.
// Attribute payloads are views into one short-lived, zeroed receive buffer.
func wgAttrs(b []byte, fn func(uint16, []byte) error) error {
	for len(b) > 0 {
		if len(b) < 4 {
			return errWGReply
		}
		n := int(binary.NativeEndian.Uint16(b))
		if n < 4 || wgAlign(n) > len(b) {
			return errWGReply
		}
		kind := binary.NativeEndian.Uint16(b[2:]) &^ (unix.NLA_F_NESTED | unix.NLA_F_NET_BYTEORDER)
		if err := fn(kind, b[4:n]); err != nil {
			return err
		}
		b = b[wgAlign(n):]
	}
	return nil
}

type wgStats struct {
	handshake uint64
	tx, rx    uint64
	seen      bool
}

// With this client's lone peer and limited prefixes, all fields fit in one data
// message. Reject extra peers, partial statistics, and unexpected identities.
func (s *wgStats) decode(data []byte, idx int, peer []byte) error {
	if len(data) < 4 || data[0] != unix.WG_CMD_GET_DEVICE || data[1] != unix.WG_GENL_VERSION || s.seen {
		return errWGReply
	}
	ne := binary.NativeEndian
	indexOK, nameOK := false, false
	err := wgAttrs(data[4:], func(kind uint16, b []byte) error {
		switch kind {
		case unix.WGDEVICE_A_IFINDEX:
			indexOK = len(b) == 4 && ne.Uint32(b) == uint32(idx)
		case unix.WGDEVICE_A_IFNAME:
			nameOK = bytes.Equal(b, []byte("tswg0\x00"))
		case unix.WGDEVICE_A_PEERS:
			return wgAttrs(b, func(k uint16, p []byte) error {
				if s.seen || k != 0 {
					return errWGReply
				}
				var matched, stamp, tx, rx bool
				err := wgAttrs(p, func(field uint16, x []byte) error {
					switch field {
					case unix.WGPEER_A_PUBLIC_KEY:
						matched = len(x) == unix.WG_KEY_LEN && bytes.Equal(peer, x)
					case unix.WGPEER_A_LAST_HANDSHAKE_TIME:
						if len(x) != 16 {
							return errWGReply
						}
						stamp = true
						s.handshake = ne.Uint64(x)
					case unix.WGPEER_A_TX_BYTES:
						if len(x) != 8 {
							return errWGReply
						}
						s.tx = ne.Uint64(x)
						tx = true
					case unix.WGPEER_A_RX_BYTES:
						if len(x) != 8 {
							return errWGReply
						}
						s.rx = ne.Uint64(x)
						rx = true
					}
					return nil
				})
				if err != nil || !matched || !stamp || !tx || !rx {
					return errWGReply
				}
				s.seen = true
				return nil
			})
		}
		return nil
	})
	if err != nil || !indexOK || !nameOK || !s.seen {
		return errWGReply
	}
	return nil
}

// Every reply, including an error ACK, may carry raw keys. No response bytes
// are logged, converted to strings or returned; only integer counters survive.
func wgExchange(idx int, p *profile, peer []byte) (wgStats, error) {
	var stats wgStats
	family, err := wgFamily(idx)
	if err != nil {
		return stats, err
	}
	msg, err := wgRequest(family, idx, p)
	if err != nil {
		return stats, err
	}
	defer clear(msg)
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_GENERIC)
	if err != nil {
		return stats, err
	}
	defer unix.Close(fd)
	tv := unix.Timeval{Sec: 2}
	for _, mode := range []int{unix.SO_RCVTIMEO, unix.SO_SNDTIMEO} {
		if err = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, mode, &tv); err != nil {
			return stats, err
		}
	}
	if err = unix.Sendto(fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return stats, err
	}
	clear(msg)
	buf := make([]byte, 8192)
	defer clear(buf)
	ne := binary.NativeEndian
	for tries := 0; tries < 8; tries++ {
		n, src, e := unix.Recvfrom(fd, buf, unix.MSG_TRUNC)
		if e == unix.EINTR {
			continue
		}
		if e != nil {
			return stats, e
		}
		from, ok := src.(*unix.SockaddrNetlink)
		if !ok || from.Pid != 0 || n < 16 || n > len(buf) {
			return stats, errWGReply
		}
		for b := buf[:n]; len(b) > 0; {
			if len(b) < 16 {
				return stats, errWGReply
			}
			size := int(ne.Uint32(b))
			if size < 16 || size > len(b) || wgAlign(size) > len(b) || ne.Uint32(b[8:]) != 1 || ne.Uint16(b[6:])&unix.NLM_F_DUMP_INTR != 0 {
				return stats, errWGReply
			}
			typ, data := ne.Uint16(b[4:]), b[16:size]
			switch typ {
			case unix.NLMSG_ERROR, unix.NLMSG_DONE:
				if len(data) < 4 {
					return stats, errWGReply
				}
				status := int32(ne.Uint32(data))
				if status < 0 {
					return stats, unix.Errno(-status)
				}
				if status != 0 || (p == nil && (typ != unix.NLMSG_DONE || !stats.seen)) || (p != nil && typ != unix.NLMSG_ERROR) {
					return stats, errWGReply
				}
				return stats, nil
			case family:
				if p != nil || stats.decode(data, idx, peer) != nil {
					return stats, errWGReply
				}
			default:
				return stats, errWGReply
			}
			b = b[wgAlign(size):]
		}
	}
	return stats, errWGReply
}

func configureWG(idx int, p *profile) error {
	if p == nil || p.validate() != nil {
		return errWGRequest
	}
	_, err := wgExchange(idx, p, nil)
	return err
}

func readWG(idx int, peer []byte) (handshake uint64, tx uint64, rx uint64, err error) {
	if len(peer) != unix.WG_KEY_LEN {
		return 0, 0, 0, errWGRequest
	}
	s, e := wgExchange(idx, nil, peer)
	if e != nil {
		return 0, 0, 0, e
	}
	return s.handshake, s.tx, s.rx, nil
}
