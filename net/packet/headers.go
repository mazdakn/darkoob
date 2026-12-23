package packet

import (
	"fmt"
	"strings"
	"time"
)

// CaptureMeta holds raw wire capture metadata populated by L3 capture inputs
// (such as io/afpacket, io/tun, io/wireguard, and io/pcap_reader) and consumed
// by wire-level sinks (such as io/pcap, io/tun, and io/wireguard).
type CaptureMeta struct {
	Raw         []byte
	Timestamp   time.Time
	LinkType    uint32
	HasLinkType bool
	OrigLen     uint32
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

// Has reports whether all flag bits in flag are set in f.
func (f IPFlags) Has(flag IPFlags) bool {
	return f&flag == flag
}

// HasAny reports whether any flag bit in flag is set in f.
func (f IPFlags) HasAny(flag IPFlags) bool {
	return f&flag != 0
}

// String returns a canonical comma-separated list of set IP flags (e.g. "DF,MF"),
// or "" when no flags are set.
func (f IPFlags) String() string {
	if f == 0 {
		return ""
	}
	var parts []string
	if f&IPFlagDF != 0 {
		parts = append(parts, "DF")
	}
	if f&IPFlagMF != 0 {
		parts = append(parts, "MF")
	}
	if f&IPFlagEvil != 0 {
		parts = append(parts, "EVIL")
	}
	return strings.Join(parts, ",")
}

// ParseIPFlags parses a comma-separated IP flag expression (case-insensitive:
// "df", "mf", "evil", or "none") into an IPFlags bitmask.
func ParseIPFlags(s string) (IPFlags, error) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return 0, fmt.Errorf("ip flags must not be empty (supported: df, mf, evil, none)")
	}
	if strings.EqualFold(trimmed, "none") {
		return 0, nil
	}
	var out IPFlags
	for part := range strings.SplitSeq(trimmed, ",") {
		tok := strings.ToLower(strings.TrimSpace(part))
		switch tok {
		case "df":
			out |= IPFlagDF
		case "mf":
			out |= IPFlagMF
		case "evil":
			out |= IPFlagEvil
		case "none":
			return 0, fmt.Errorf("ip flags %q: \"none\" cannot be combined with other flags", s)
		default:
			return 0, fmt.Errorf("unknown ip flag %q (supported: df, mf, evil, none)", tok)
		}
	}
	return out, nil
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

// Has reports whether all flag bits in flag are set in f.
func (f TCPFlags) Has(flag TCPFlags) bool {
	return f&flag == flag
}

// HasAny reports whether any flag bit in flag is set in f.
func (f TCPFlags) HasAny(flag TCPFlags) bool {
	return f&flag != 0
}

// String returns a canonical comma-separated list of set TCP flags (e.g.
// "SYN,ACK"), or "" when no flags are set.
func (f TCPFlags) String() string {
	if f == 0 {
		return ""
	}
	var parts []string
	if f&TCPFlagSYN != 0 {
		parts = append(parts, "SYN")
	}
	if f&TCPFlagACK != 0 {
		parts = append(parts, "ACK")
	}
	if f&TCPFlagFIN != 0 {
		parts = append(parts, "FIN")
	}
	if f&TCPFlagRST != 0 {
		parts = append(parts, "RST")
	}
	if f&TCPFlagPSH != 0 {
		parts = append(parts, "PSH")
	}
	if f&TCPFlagURG != 0 {
		parts = append(parts, "URG")
	}
	if f&TCPFlagECE != 0 {
		parts = append(parts, "ECE")
	}
	if f&TCPFlagCWR != 0 {
		parts = append(parts, "CWR")
	}
	return strings.Join(parts, ",")
}

// ParseTCPFlags parses a comma-separated TCP flag expression (case-insensitive:
// "fin", "syn", "rst", "psh", "ack", "urg", "ece", "cwr", or "none") into a
// TCPFlags bitmask.
func ParseTCPFlags(s string) (TCPFlags, error) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return 0, fmt.Errorf("tcp flags must not be empty (supported: fin, syn, rst, psh, ack, urg, ece, cwr, none)")
	}
	if strings.EqualFold(trimmed, "none") {
		return 0, nil
	}
	var out TCPFlags
	for part := range strings.SplitSeq(trimmed, ",") {
		tok := strings.ToLower(strings.TrimSpace(part))
		switch tok {
		case "fin":
			out |= TCPFlagFIN
		case "syn":
			out |= TCPFlagSYN
		case "rst":
			out |= TCPFlagRST
		case "psh":
			out |= TCPFlagPSH
		case "ack":
			out |= TCPFlagACK
		case "urg":
			out |= TCPFlagURG
		case "ece":
			out |= TCPFlagECE
		case "cwr":
			out |= TCPFlagCWR
		case "none":
			return 0, fmt.Errorf("tcp flags %q: \"none\" cannot be combined with other flags", s)
		default:
			return 0, fmt.Errorf("unknown tcp flag %q (supported: fin, syn, rst, psh, ack, urg, ece, cwr, none)", tok)
		}
	}
	return out, nil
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
