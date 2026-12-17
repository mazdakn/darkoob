package set

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/mazdakn/darkoob/net/port"
)

type ipPortMember struct {
	net   netip.Prefix
	ports portRange
}

func exactIPPortMember(ap netip.AddrPort) ipPortMember {
	addr := normalizeAddr(ap.Addr())
	p := ap.Port()
	return ipPortMember{
		net:   netip.PrefixFrom(addr, addr.BitLen()),
		ports: portRange{p, p},
	}
}

func (m ipPortMember) isExact() bool {
	return m.net.IsSingleIP() && m.ports.start == m.ports.end
}

func (m ipPortMember) addrPort() netip.AddrPort {
	return netip.AddrPortFrom(m.net.Addr(), m.ports.start)
}

func (m ipPortMember) String() string {
	return m.net.String() + "," + m.ports.String()
}

// IPPortSet matches an IP and port pair. Exact (single-IP, single-port)
// entries are stored in the embedded set[netip.AddrPort] for O(1) lookup,
// while CIDR or port-range entries are stored in members.
// IPPortSet is safe for concurrent use.
type IPPortSet struct {
	mu sync.RWMutex
	set[netip.AddrPort]
	members []ipPortMember
}

// NewIPPortSet returns an empty IPPortSet.
func NewIPPortSet() *IPPortSet {
	return &IPPortSet{
		set: *newSet[netip.AddrPort](),
	}
}

// Add inserts a value into the set.
// v must be a netip.AddrPort or a string in the form "ip-or-cidr,port-or-range"
// or "ip:port" / "[ipv6]:port".
func (s *IPPortSet) Add(v any) error {
	member, err := toIPPortMember(v)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if member.isExact() {
		s.add(member.addrPort())
		return nil
	}
	if !slices.Contains(s.members, member) {
		s.members = append(s.members, member)
	}
	return nil
}

func toIPPortMember(v any) (ipPortMember, error) {
	switch val := v.(type) {
	case netip.AddrPort:
		if !val.IsValid() {
			return ipPortMember{}, fmt.Errorf("IPPortSet.Add: netip.AddrPort must be valid")
		}
		return exactIPPortMember(val), nil
	case string:
		return parseIPPortMember(val)
	default:
		return ipPortMember{}, fmt.Errorf("IPPortSet.Add: unsupported type %T", v)
	}
}

// Match reports whether ap is contained in the set.
func (s *IPPortSet) Match(ap netip.AddrPort) bool {
	ip := normalizeAddr(ap.Addr())
	p := ap.Port()
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.exists(netip.AddrPortFrom(ip, p)) {
		return true
	}
	for _, member := range s.members {
		if member.net.Contains(ip) && member.ports.contains(p) {
			return true
		}
	}
	return false
}

// MatchEndpoint implements EndpointSet by matching against ap.
func (s *IPPortSet) MatchEndpoint(ap netip.AddrPort, _ string) bool {
	return s.Match(ap)
}

// String returns a human-readable representation of the IPPortSet.
func (s *IPPortSet) String() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	memberStrings := make([]string, 0, len(s.items)+len(s.members))
	for ap := range s.items {
		memberStrings = append(memberStrings, exactIPPortMember(ap).String())
	}
	for _, member := range s.members {
		memberStrings = append(memberStrings, member.String())
	}
	return formatSortedStrings(memberStrings)
}

func parseIPPortMember(v string) (ipPortMember, error) {
	ipExpr, portExpr, ok := strings.Cut(v, ",")
	if !ok {
		if ap, err := netip.ParseAddrPort(v); err == nil {
			return exactIPPortMember(ap), nil
		}
		return ipPortMember{}, fmt.Errorf("invalid ipport member %q: expected format ip-or-cidr,port", v)
	}
	if strings.Contains(portExpr, ",") {
		return ipPortMember{}, fmt.Errorf("invalid ipport member %q: expected format ip-or-cidr,port", v)
	}
	ipExpr = strings.TrimSpace(ipExpr)
	portExpr = strings.TrimSpace(portExpr)

	ipnet, err := parseCIDROrIP(ipExpr)
	if err != nil {
		return ipPortMember{}, fmt.Errorf("invalid ip in %q: %w", v, err)
	}
	parsedPort, err := port.Parse(portExpr)
	if err != nil {
		return ipPortMember{}, fmt.Errorf("invalid port in %q: %w", v, err)
	}
	end := parsedPort.Number
	if parsedPort.IsRange() {
		end = parsedPort.End
	}
	return ipPortMember{
		net:   ipnet,
		ports: portRange{parsedPort.Number, end},
	}, nil
}
