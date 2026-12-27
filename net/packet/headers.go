package packet

import (
	"fmt"
	"strings"
	"time"
)

// CaptureMeta holds raw wire capture metadata populated by L3 capture inputs
// (such as modules/io/afpacket, modules/io/tun, modules/io/wireguard, and
// modules/io/pcap) and consumed by wire-level sinks (such as modules/io/pcap,
// modules/io/tun, and modules/io/wireguard).
type CaptureMeta struct {
	Raw         []byte
	Timestamp   time.Time
	LinkType    uint32
	HasLinkType bool
	OrigLen     uint32
}

type flagEntry[T ~uint8] struct {
	bit  T
	name string
}

func formatFlags[T ~uint8](v T, table []flagEntry[T]) string {
	if v == 0 {
		return ""
	}
	var first string
	var b strings.Builder
	for _, e := range table {
		if v&e.bit == 0 {
			continue
		}
		if first == "" {
			first = e.name
			continue
		}
		if b.Len() == 0 {
			b.WriteString(first)
		}
		b.WriteByte(',')
		b.WriteString(e.name)
	}
	if b.Len() == 0 {
		return first
	}
	return b.String()
}

func parseFlags[T ~uint8](kind, supported, s string, table []flagEntry[T]) (T, error) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return 0, fmt.Errorf("%s flags must not be empty (supported: %s)", kind, supported)
	}
	if strings.EqualFold(trimmed, "none") {
		return 0, nil
	}
	var out T
	for part := range strings.SplitSeq(trimmed, ",") {
		tok := strings.TrimSpace(part)
		if strings.EqualFold(tok, "none") {
			return 0, fmt.Errorf("%s flags %q: \"none\" cannot be combined with other flags", kind, s)
		}
		matched := false
		for _, e := range table {
			if strings.EqualFold(tok, e.name) {
				out |= e.bit
				matched = true
				break
			}
		}
		if !matched {
			return 0, fmt.Errorf("unknown %s flag %q (supported: %s)", kind, strings.ToLower(tok), supported)
		}
	}
	return out, nil
}

// IPFlags represents IP header flags (IPv4 header flags and IPv6 Fragment M flag).
type IPFlags uint8

const (
	// IPFlagEvil is the IPv4 reserved / RFC 3514 evil bit (0x8000).
	IPFlagEvil IPFlags = 1 << iota
	// IPFlagDF is the IPv4 Don't Fragment bit (0x4000).
	IPFlagDF
	// IPFlagMF is the More Fragments bit (IPv4 0x2000 or IPv6 Fragment M bit).
	IPFlagMF
)

var ipFlagTable = []flagEntry[IPFlags]{
	{IPFlagDF, "DF"},
	{IPFlagMF, "MF"},
	{IPFlagEvil, "EVIL"},
}

// Has reports whether all flag bits in flag are set in f.
func (f IPFlags) Has(flag IPFlags) bool { return f&flag == flag }

// HasAny reports whether any flag bit in flag is set in f.
func (f IPFlags) HasAny(flag IPFlags) bool { return f&flag != 0 }

// String returns a canonical comma-separated list of set IP flags (e.g. "DF,MF"),
// or "" when no flags are set.
func (f IPFlags) String() string { return formatFlags(f, ipFlagTable) }

// ParseIPFlags parses a comma-separated IP flag expression (case-insensitive:
// "df", "mf", "evil", or "none") into an IPFlags bitmask.
func ParseIPFlags(s string) (IPFlags, error) {
	return parseFlags("ip", "df, mf, evil, none", s, ipFlagTable)
}

// IPHeader holds decoded L3 IPv4 or IPv6 header fields.
type IPHeader struct {
	Version    uint8   // 4 or 6
	TTL        uint8   // IPv4 TTL or IPv6 Hop Limit
	DSCP       uint8   // 6-bit Differentiated Services Code Point
	ECN        uint8   // 2-bit Explicit Congestion Notification
	Flags      IPFlags // IPv4 flags (DF/MF/Evil) or IPv6 Fragment MF
	FragOffset uint16  // Fragment offset in 8-byte units
	HeaderLen  uint16  // Total L3 header length in bytes (IPv4 IHL or IPv6 + extension headers)
	ID         uint32  // IPv4 16-bit Identification or IPv6 32-bit Fragment Identification
	FlowLabel  uint32  // IPv6 20-bit flow label (0 for IPv4)
}

// IsFragment reports whether the packet is an IPv4 or IPv6 fragment (either
// non-zero fragment offset or More Fragments flag set).
func (h *IPHeader) IsFragment() bool {
	return h != nil && (h.FragOffset > 0 || h.Flags&IPFlagMF != 0)
}

// TCPFlags represents the 8-bit TCP control flags field (byte 13 of the TCP header).
type TCPFlags uint8

const (
	TCPFlagFIN TCPFlags = 1 << iota // 0x01
	TCPFlagSYN                      // 0x02
	TCPFlagRST                      // 0x04
	TCPFlagPSH                      // 0x08
	TCPFlagACK                      // 0x10
	TCPFlagURG                      // 0x20
	TCPFlagECE                      // 0x40
	TCPFlagCWR                      // 0x80
)

var tcpFlagTable = []flagEntry[TCPFlags]{
	{TCPFlagSYN, "SYN"},
	{TCPFlagACK, "ACK"},
	{TCPFlagFIN, "FIN"},
	{TCPFlagRST, "RST"},
	{TCPFlagPSH, "PSH"},
	{TCPFlagURG, "URG"},
	{TCPFlagECE, "ECE"},
	{TCPFlagCWR, "CWR"},
}

// Has reports whether all flag bits in flag are set in f.
func (f TCPFlags) Has(flag TCPFlags) bool { return f&flag == flag }

// HasAny reports whether any flag bit in flag is set in f.
func (f TCPFlags) HasAny(flag TCPFlags) bool { return f&flag != 0 }

// String returns a canonical comma-separated list of set TCP flags (e.g.
// "SYN,ACK"), or "" when no flags are set.
func (f TCPFlags) String() string { return formatFlags(f, tcpFlagTable) }

// ParseTCPFlags parses a comma-separated TCP flag expression (case-insensitive:
// "fin", "syn", "rst", "psh", "ack", "urg", "ece", "cwr", or "none") into a
// TCPFlags bitmask.
func ParseTCPFlags(s string) (TCPFlags, error) {
	return parseFlags("tcp", "fin, syn, rst, psh, ack, urg, ece, cwr, none", s, tcpFlagTable)
}

// TCPHeader holds decoded L4 TCP header fields.
type TCPHeader struct {
	Seq        uint32
	Ack        uint32
	Window     uint16
	Checksum   uint16
	Urgent     uint16
	MSS        uint16   // Maximum Segment Size TCP option (0 if absent)
	DataOffset uint8    // TCP header length in bytes (20..60)
	Flags      TCPFlags // Control flags (FIN/SYN/RST/PSH/ACK/URG/ECE/CWR)
}

// ICMPHeader holds decoded L4 ICMPv4 or ICMPv6 header fields.
type ICMPHeader struct {
	Type     uint8
	Code     uint8
	Checksum uint16
	ID       uint16 // Echo Identifier (populated for Echo Request/Reply)
	Seq      uint16 // Echo Sequence Number (populated for Echo Request/Reply)
}
