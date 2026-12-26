package filter

import (
	"bytes"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"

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

// ipPortSet is an immutable set of exact ip:port endpoints.
type ipPortSet map[netip.AddrPort]struct{}

func newIPPortSet(entries []string) (ipPortSet, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	s := make(ipPortSet, len(entries))
	for _, raw := range entries {
		ap, err := netip.ParseAddrPort(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid addr:port %q: %w", raw, err)
		}
		s[netip.AddrPortFrom(normalizeAddr(ap.Addr()), ap.Port())] = struct{}{}
	}
	return s, nil
}

func (s ipPortSet) match(ap netip.AddrPort) bool {
	if !ap.IsValid() {
		return false
	}
	_, ok := s[netip.AddrPortFrom(normalizeAddr(ap.Addr()), ap.Port())]
	return ok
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
