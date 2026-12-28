package filter

import (
	"bytes"
	"cmp"
	"encoding/binary"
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

const smallValueSetMax = 8

// valueSet is an immutable set for comparable matcher values using a compact
// slice for small sets (<= 8 elements) and a hash map for larger sets.
type valueSet[T comparable] struct {
	small []T
	set   map[T]struct{}
}

func newValueSet[T comparable](vals []T) *valueSet[T] {
	if len(vals) == 0 {
		return nil
	}
	if len(vals) <= smallValueSetMax {
		small := make([]T, 0, len(vals))
		for _, v := range vals {
			if !slices.Contains(small, v) {
				small = append(small, v)
			}
		}
		return &valueSet[T]{small: small}
	}
	s := make(map[T]struct{}, len(vals))
	for _, v := range vals {
		s[v] = struct{}{}
	}
	return &valueSet[T]{set: s}
}

func parseValueSet[In any, K comparable](vals []In, parse func(In) (K, error)) (*valueSet[K], error) {
	if len(vals) == 0 {
		return nil, nil
	}
	parsed := make([]K, len(vals))
	for i, raw := range vals {
		k, err := parse(raw)
		if err != nil {
			return nil, err
		}
		parsed[i] = k
	}
	return newValueSet(parsed), nil
}

func (s *valueSet[T]) match(v T) bool {
	if s.set != nil {
		_, ok := s.set[v]
		return ok
	}
	return slices.Contains(s.small, v)
}

func newIfaceSet(ifaces []string) (*valueSet[string], error) {
	return parseValueSet(ifaces, func(name string) (string, error) {
		return name, netutil.ValidateIfaceName(name)
	})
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

type trieNode struct {
	child [2]uint32
	match bool
}

func insertPrefixTrie(nodes *[]trieNode, addr []byte, bits int) {
	if len(*nodes) == 0 {
		*nodes = append(*nodes, trieNode{})
	}
	cur := uint32(0)
	for i := range bits {
		if (*nodes)[cur].match {
			return
		}
		bit := (addr[i>>3] >> (7 - uint(i&7))) & 1
		next := (*nodes)[cur].child[bit]
		if next == 0 {
			next = uint32(len(*nodes))
			*nodes = append(*nodes, trieNode{})
			(*nodes)[cur].child[bit] = next
		}
		cur = next
	}
	(*nodes)[cur].match = true
}

func lookupTrie4(nodes []trieNode, ip uint32) bool {
	if len(nodes) == 0 {
		return false
	}
	cur := uint32(0)
	for shift := 31; ; shift-- {
		n := nodes[cur]
		if n.match {
			return true
		}
		if shift < 0 {
			return false
		}
		cur = n.child[(ip>>uint(shift))&1]
		if cur == 0 {
			return false
		}
	}
}

func lookupTrie6(nodes []trieNode, hi, lo uint64) bool {
	if len(nodes) == 0 {
		return false
	}
	cur := uint32(0)
	for i := range 64 {
		n := nodes[cur]
		if n.match {
			return true
		}
		cur = n.child[(hi>>uint(63-i))&1]
		if cur == 0 {
			return false
		}
	}
	for i := range 64 {
		n := nodes[cur]
		if n.match {
			return true
		}
		cur = n.child[(lo>>uint(63-i))&1]
		if cur == 0 {
			return false
		}
	}
	return nodes[cur].match
}

// ipSet is an immutable set of exact IPs and CIDR blocks backed by a hash map
// for exact addresses and flat-array binary prefix tries for IPv4/IPv6 CIDRs.
type ipSet struct {
	exact  map[netip.Addr]struct{}
	v4Trie []trieNode
	v6Trie []trieNode
}

func newIPSet(entries []string) (*ipSet, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	s := &ipSet{}
	var cidrs []netip.Prefix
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
		cidrs = append(cidrs, prefix)
	}
	// Insert broader prefixes first so narrower CIDRs covered by a broader
	// prefix short-circuit without allocating unreachable trie nodes.
	slices.SortFunc(cidrs, func(a, b netip.Prefix) int {
		return cmp.Compare(a.Bits(), b.Bits())
	})
	for _, prefix := range cidrs {
		if prefix.Addr().Is4() {
			b := prefix.Addr().As4()
			insertPrefixTrie(&s.v4Trie, b[:], prefix.Bits())
		} else {
			b := prefix.Addr().As16()
			insertPrefixTrie(&s.v6Trie, b[:], prefix.Bits())
		}
	}
	return s, nil
}

func (s *ipSet) match(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = normalizeAddr(ip)
	if _, ok := s.exact[ip]; ok {
		return true
	}
	if ip.Is4() {
		if len(s.v4Trie) == 0 {
			return false
		}
		b := ip.As4()
		return lookupTrie4(s.v4Trie, binary.BigEndian.Uint32(b[:]))
	}
	if len(s.v6Trie) == 0 {
		return false
	}
	b := ip.As16()
	return lookupTrie6(s.v6Trie, binary.BigEndian.Uint64(b[0:8]), binary.BigEndian.Uint64(b[8:16]))
}

// ipPortSet is an immutable set of exact ip:port endpoints.
type ipPortSet valueSet[netip.AddrPort]

func newIPPortSet(entries []string) (*ipPortSet, error) {
	s, err := parseValueSet(entries, func(raw string) (netip.AddrPort, error) {
		ap, err := netip.ParseAddrPort(raw)
		if err != nil {
			return netip.AddrPort{}, fmt.Errorf("invalid addr:port %q: %w", raw, err)
		}
		return netip.AddrPortFrom(normalizeAddr(ap.Addr()), ap.Port()), nil
	})
	return (*ipPortSet)(s), err
}

func (s *ipPortSet) match(ap netip.AddrPort) bool {
	if !ap.IsValid() {
		return false
	}
	return (*valueSet[netip.AddrPort])(s).match(netip.AddrPortFrom(normalizeAddr(ap.Addr()), ap.Port()))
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
	case int, int64:
		var xi int64
		if v, ok := x.(int); ok {
			xi = int64(v)
		} else {
			xi = x.(int64)
		}
		switch y := b.(type) {
		case int:
			return xi == int64(y)
		case int64:
			return xi == y
		case uint64:
			return xi >= 0 && uint64(xi) == y
		case string, bool, []byte, float32, float64:
			return false
		}
	case uint64:
		switch y := b.(type) {
		case uint64:
			return x == y
		case int:
			return y >= 0 && x == uint64(y)
		case int64:
			return y >= 0 && x == uint64(y)
		case string, bool, []byte, float32, float64:
			return false
		}
	case float64:
		switch y := b.(type) {
		case float64:
			return x == y
		case float32:
			return x == float64(y)
		case string, bool, []byte, int, int64, uint64:
			return false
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
