package filter

import (
	"bytes"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/mazdakn/darkoob/internal/netutil"
	"github.com/mazdakn/darkoob/internal/util"
	"github.com/mazdakn/darkoob/net/flow"
	"github.com/mazdakn/darkoob/net/packet"
)

// byteSet is an immutable 256-bit lookup table for uint8-backed values
// (protocol numbers, ICMP types, ICMP codes).
type byteSet[T ~uint8] [4]uint64

func newByteSet[T ~uint8](vals []T) *byteSet[T] {
	if len(vals) == 0 {
		return nil
	}
	var bs byteSet[T]
	for _, v := range vals {
		bs[v>>6] |= 1 << (v & 63)
	}
	return &bs
}

func (b *byteSet[T]) match(v T) bool {
	return b[v>>6]&(1<<(v&63)) != 0
}

// flagSet is an immutable OR-list of bitmask flag specs (TCP or IP flags).
// A zero spec matches only when no flags are set (e.g. TCP NULL scan); a
// non-zero spec matches when all bits in the spec are set.
type flagSet[T ~uint8] []T

func newFlagSet[T ~uint8](vals []T) flagSet[T] {
	if len(vals) == 0 {
		return nil
	}
	return slices.Clone(vals)
}

func (s flagSet[T]) match(flags T) bool {
	for _, want := range s {
		if want == 0 {
			if flags == 0 {
				return true
			}
			continue
		}
		if flags&want == want {
			return true
		}
	}
	return false
}

// portSet is an immutable set of uint16 ports.
type portSet map[uint16]struct{}

func newPortSet(ports []uint16) portSet {
	if len(ports) == 0 {
		return nil
	}
	ps := make(portSet, len(ports))
	for _, p := range ports {
		ps[p] = struct{}{}
	}
	return ps
}

func (p portSet) match(port uint16) bool {
	_, ok := p[port]
	return ok
}

// ifaceSet is an immutable set of validated interface names.
type ifaceSet map[string]struct{}

func newIfaceSet(ifaces []string) (ifaceSet, error) {
	if len(ifaces) == 0 {
		return nil, nil
	}
	s := make(ifaceSet, len(ifaces))
	for _, name := range ifaces {
		if err := netutil.ValidateIfaceName(name); err != nil {
			return nil, err
		}
		s[name] = struct{}{}
	}
	return s, nil
}

func (s ifaceSet) match(iface string) bool {
	_, ok := s[iface]
	return ok
}

func normalizeAddr(a netip.Addr) netip.Addr {
	return a.Unmap().WithZone("")
}

func normalizePrefix(p netip.Prefix) netip.Prefix {
	if p.Addr().Is4In6() {
		if p.Bits() >= 96 {
			return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked()
		}
		return netip.PrefixFrom(p.Addr().WithZone(""), p.Bits()).Masked()
	}
	return netip.PrefixFrom(normalizeAddr(p.Addr()), p.Bits()).Masked()
}

func parseCIDROrIP(v string) (netip.Prefix, error) {
	if prefix, err := netip.ParsePrefix(v); err == nil {
		return normalizePrefix(prefix), nil
	}
	if addr, err := netip.ParseAddr(v); err == nil {
		addr = normalizeAddr(addr)
		return netip.PrefixFrom(addr, addr.BitLen()), nil
	}
	return netip.Prefix{}, fmt.Errorf("invalid IP/CIDR %q", v)
}

// ipSet is an immutable set of exact IPs and CIDR blocks.
type ipSet struct {
	exact map[netip.Addr]struct{}
	nets  []netip.Prefix
}

func newIPSet(entries []string) (*ipSet, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	s := &ipSet{}
	for _, raw := range entries {
		prefix, err := parseCIDROrIP(raw)
		if err != nil {
			return nil, err
		}
		if prefix.IsSingleIP() {
			if s.exact == nil {
				s.exact = make(map[netip.Addr]struct{})
			}
			s.exact[prefix.Addr()] = struct{}{}
			continue
		}
		if !slices.Contains(s.nets, prefix) {
			s.nets = append(s.nets, prefix)
		}
	}
	return s, nil
}

func (s *ipSet) match(ip netip.Addr) bool {
	ip = normalizeAddr(ip)
	if _, ok := s.exact[ip]; ok {
		return true
	}
	for _, prefix := range s.nets {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

type portRange struct {
	start, end uint16
}

func (r portRange) contains(p uint16) bool {
	return p >= r.start && p <= r.end
}

var wellKnownPorts = map[string]uint16{
	"ftp":        21,
	"ssh":        22,
	"telnet":     23,
	"smtp":       25,
	"dns":        53,
	"http":       80,
	"pop3":       110,
	"imap":       143,
	"ldap":       389,
	"https":      443,
	"smb":        445,
	"mysql":      3306,
	"rdp":        3389,
	"postgresql": 5432,
	"redis":      6379,
	"mongodb":    27017,
}

func parsePortRange(s string) (portRange, error) {
	if startStr, endStr, ok := strings.Cut(s, "-"); ok && startStr != "" {
		start, err := strconv.ParseUint(startStr, 10, 16)
		if err != nil {
			return portRange{}, fmt.Errorf("invalid port range start %q in %q", startStr, s)
		}
		end, err := strconv.ParseUint(endStr, 10, 16)
		if err != nil {
			return portRange{}, fmt.Errorf("invalid port range end %q in %q", endStr, s)
		}
		if end < start {
			return portRange{}, fmt.Errorf("port range end %d must be >= start %d", end, start)
		}
		return portRange{start: uint16(start), end: uint16(end)}, nil
	}
	if n, ok := wellKnownPorts[strings.ToLower(s)]; ok {
		return portRange{start: n, end: n}, nil
	}
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil {
		return portRange{}, fmt.Errorf("unknown port: %s", s)
	}
	return portRange{start: uint16(n), end: uint16(n)}, nil
}

type ipPortMember struct {
	net   netip.Prefix
	ports portRange
}

func (m ipPortMember) isExact() bool {
	return m.net.IsSingleIP() && m.ports.start == m.ports.end
}

// ipPortSet is an immutable set of exact ip:port pairs and CIDR/port-range
// members.
type ipPortSet struct {
	exact   map[netip.AddrPort]struct{}
	members []ipPortMember
}

func newIPPortSet(entries []string) (*ipPortSet, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	s := &ipPortSet{}
	for _, raw := range entries {
		m, err := parseIPPortMember(raw)
		if err != nil {
			return nil, err
		}
		if m.isExact() {
			if s.exact == nil {
				s.exact = make(map[netip.AddrPort]struct{})
			}
			s.exact[netip.AddrPortFrom(m.net.Addr(), m.ports.start)] = struct{}{}
			continue
		}
		if !slices.Contains(s.members, m) {
			s.members = append(s.members, m)
		}
	}
	return s, nil
}

func (s *ipPortSet) match(ap netip.AddrPort) bool {
	ip := normalizeAddr(ap.Addr())
	p := ap.Port()
	if _, ok := s.exact[netip.AddrPortFrom(ip, p)]; ok {
		return true
	}
	for _, m := range s.members {
		if m.net.Contains(ip) && m.ports.contains(p) {
			return true
		}
	}
	return false
}

func parseIPPortMember(v string) (ipPortMember, error) {
	ipExpr, portExpr, ok := strings.Cut(v, ",")
	if !ok {
		if ap, err := netip.ParseAddrPort(v); err == nil {
			addr := normalizeAddr(ap.Addr())
			p := ap.Port()
			return ipPortMember{
				net:   netip.PrefixFrom(addr, addr.BitLen()),
				ports: portRange{start: p, end: p},
			}, nil
		}
		return ipPortMember{}, fmt.Errorf("invalid ipport member %q: expected format ip-or-cidr,port", v)
	}
	if strings.Contains(portExpr, ",") {
		return ipPortMember{}, fmt.Errorf("invalid ipport member %q: expected format ip-or-cidr,port", v)
	}
	ipnet, err := parseCIDROrIP(strings.TrimSpace(ipExpr))
	if err != nil {
		return ipPortMember{}, fmt.Errorf("invalid ip in %q: %w", v, err)
	}
	pr, err := parsePortRange(strings.TrimSpace(portExpr))
	if err != nil {
		return ipPortMember{}, fmt.Errorf("invalid port in %q: %w", v, err)
	}
	return ipPortMember{net: ipnet, ports: pr}, nil
}

type metaEntry struct {
	key string
	val any
}

// metaMatcher is an immutable, sorted list of metadata key/value assertions.
type metaMatcher []metaEntry

func newMetaMatcher(entries map[string]any) (metaMatcher, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	out := make(metaMatcher, 0, len(entries))
	for _, k := range slices.Sorted(maps.Keys(entries)) {
		if k == "" {
			return nil, fmt.Errorf("meta key must not be empty")
		}
		out = append(out, metaEntry{
			key: k,
			val: util.CloneValue(entries[k]),
		})
	}
	return out, nil
}

func (m metaMatcher) matchPacket(pkt *packet.Packet, negate bool) bool {
	if len(m) == 0 {
		return true
	}
	for _, e := range m {
		got, ok := pkt.GetMeta(e.key)
		matched := ok && metaEqual(got, e.val)
		if matched == negate {
			return false
		}
	}
	return true
}

func (m metaMatcher) matchFlow(f *flow.Flow, negate bool) bool {
	if len(m) == 0 {
		return true
	}
	if f == nil {
		return negate
	}
	for _, e := range m {
		want := e.val
		matched := f.MatchMeta(e.key, func(got any) bool {
			return metaEqual(got, want)
		})
		if matched == negate {
			return false
		}
	}
	return true
}

func metaEqual(a, b any) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	switch x := a.(type) {
	case string:
		y, ok := b.(string)
		return ok && x == y
	case bool:
		y, ok := b.(bool)
		return ok && x == y
	case int:
		if y, ok := b.(int); ok {
			return x == y
		}
	case float64:
		if y, ok := b.(float64); ok {
			return x == y
		}
	case []byte:
		y, ok := b.([]byte)
		return ok && bytes.Equal(x, y)
	}

	va, vb := reflect.ValueOf(a), reflect.ValueOf(b)
	switch {
	case va.CanInt() && vb.CanInt():
		return va.Int() == vb.Int()
	case va.CanUint() && vb.CanUint():
		return va.Uint() == vb.Uint()
	case va.CanInt() && vb.CanUint():
		i := va.Int()
		return i >= 0 && uint64(i) == vb.Uint()
	case va.CanUint() && vb.CanInt():
		i := vb.Int()
		return i >= 0 && va.Uint() == uint64(i)
	case va.CanFloat() && vb.CanFloat():
		return va.Float() == vb.Float()
	default:
		return reflect.DeepEqual(a, b)
	}
}
