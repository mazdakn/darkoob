// Package inspect provides a pure-Go L7 traffic inspection engine.Transformer
// for darkoob. It parses TLS ClientHello (SNI/ALPN), DNS (query name/type),
// HTTP/1.x (method/path/host), and SSH banners directly from pkt.Payload and
// records the extracted fields in pkt.Meta (and optionally pkt.Flow) so
// downstream modules/transform/filter rules and routed FanOuts can filter or
// dispatch by application-layer attributes.
package inspect

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

// Well-known metadata keys populated by Inspector on pkt.Meta (and pkt.Flow
// when Config.TagFlow is enabled).
const (
	MetaAppProto      = "app.proto"
	MetaTLSSNI        = "tls.sni"
	MetaTLSALPN       = "tls.alpn"
	MetaDNSQuery      = "dns.query"
	MetaDNSQType      = "dns.qtype"
	MetaDNSIsResponse = "dns.is_response"
	MetaHTTPMethod    = "http.method"
	MetaHTTPPath      = "http.path"
	MetaHTTPHost      = "http.host"
	MetaSSHBanner     = "ssh.banner"
)

type (
	protoMask uint8
	appProto  uint8
)

const (
	protoTLS appProto = iota
	protoDNS
	protoHTTP
	protoSSH
	protoUnknown
	protoCount
)

const (
	maskTLS  protoMask = 1 << protoTLS
	maskDNS  protoMask = 1 << protoDNS
	maskHTTP protoMask = 1 << protoHTTP
	maskSSH  protoMask = 1 << protoSSH
	maskAll            = maskTLS | maskDNS | maskHTTP | maskSSH
)

var protoNames = [protoCount]string{
	protoTLS:     "tls",
	protoDNS:     "dns",
	protoHTTP:    "http",
	protoSSH:     "ssh",
	protoUnknown: "unknown",
}

// Config configures an Inspector transformer. Leaving Protocols empty enables
// all supported protocol parsers (tls, dns, http, ssh).
type Config struct {
	Name      string
	Protocols []string
	TagFlow   bool
}

func parseProtocols(names []string) (protoMask, error) {
	if len(names) == 0 {
		return maskAll, nil
	}
	var m protoMask
	for _, raw := range names {
		idx := slices.Index(protoNames[:protoUnknown], strings.ToLower(strings.TrimSpace(raw)))
		if idx < 0 {
			return 0, fmt.Errorf("unknown inspect protocol %q (supported: tls, dns, http, ssh)", raw)
		}
		m |= 1 << appProto(idx)
	}
	return m, nil
}

// Inspector is a lock-free L7 protocol inspection engine.Transformer.
type Inspector struct {
	name    string
	mask    protoMask
	tagFlow bool
	counts  [protoCount]atomic.Uint64
}

var (
	_ engine.Transformer     = (*Inspector)(nil)
	_ engine.MetricsReporter = (*Inspector)(nil)
)

// New constructs an Inspector from cfg.
func New(cfg Config) (*Inspector, error) {
	m, err := parseProtocols(cfg.Protocols)
	if err != nil {
		return nil, err
	}
	if cfg.Name == "" {
		cfg.Name = "inspect"
	}
	return &Inspector{
		name:    cfg.Name,
		mask:    m,
		tagFlow: cfg.TagFlow,
	}, nil
}

// Name returns the transformer's module name.
func (in *Inspector) Name() string { return in.name }

// Metrics implements engine.MetricsReporter, exposing per-protocol inspection
// counts.
func (in *Inspector) Metrics() []engine.Metric {
	out := make([]engine.Metric, protoCount)
	for i, name := range protoNames {
		out[i] = engine.Metric{
			Name: "darkoob_inspect_packets_total",
			Help: "Total packets classified by the L7 traffic inspector.",
			Type: "counter",
			Labels: map[string]string{
				"inspect": in.name,
				"proto":   name,
			},
			Value: float64(in.counts[i].Load()),
		}
	}
	return out
}

// Process inspects pkt.Payload for enabled L7 protocols and attaches extracted
// metadata to pkt.Meta (and pkt.Flow when TagFlow is enabled). Packets are
// always forwarded (engine.Continue).
func (in *Inspector) Process(_ context.Context, pkt *packet.Packet) (*packet.Packet, engine.Action, error) {
	if pkt == nil {
		return nil, engine.Drop, fmt.Errorf("inspect %q: nil packet", in.name)
	}
	payload := pkt.Payload
	if len(payload) == 0 {
		in.counts[protoUnknown].Add(1)
		return pkt, engine.Continue, nil
	}

	allowTCP := pkt.Proto == 0 || pkt.Proto == proto.TCP
	allowDNS := pkt.Proto == 0 || pkt.Proto == proto.UDP || pkt.Proto == proto.TCP

	if allowTCP && in.mask&maskTLS != 0 {
		if sni, alpn, ok := ParseTLSClientHello(payload); ok {
			in.setTag(pkt, MetaAppProto, "tls")
			if sni != "" {
				in.setTag(pkt, MetaTLSSNI, sni)
			}
			if alpn != "" {
				in.setTag(pkt, MetaTLSALPN, alpn)
			}
			in.counts[protoTLS].Add(1)
			return pkt, engine.Continue, nil
		}
	}

	if allowTCP && in.mask&maskHTTP != 0 {
		if method, path, host, ok := ParseHTTPRequest(payload); ok {
			in.setTag(pkt, MetaAppProto, "http")
			in.setTag(pkt, MetaHTTPMethod, method)
			in.setTag(pkt, MetaHTTPPath, path)
			if host != "" {
				in.setTag(pkt, MetaHTTPHost, host)
			}
			in.counts[protoHTTP].Add(1)
			return pkt, engine.Continue, nil
		}
	}

	if allowTCP && in.mask&maskSSH != 0 {
		if banner, ok := ParseSSHBanner(payload); ok {
			in.setTag(pkt, MetaAppProto, "ssh")
			in.setTag(pkt, MetaSSHBanner, banner)
			in.counts[protoSSH].Add(1)
			return pkt, engine.Continue, nil
		}
	}

	if allowDNS && in.mask&maskDNS != 0 {
		dnsPayload := payload
		if pkt.Proto == proto.TCP && len(payload) > 2 {
			if int(binary.BigEndian.Uint16(payload[0:2])) == len(payload)-2 {
				dnsPayload = payload[2:]
			}
		}
		if query, qtype, isResp, ok := ParseDNS(dnsPayload); ok {
			in.setTag(pkt, MetaAppProto, "dns")
			in.setTag(pkt, MetaDNSQuery, query)
			in.setTag(pkt, MetaDNSQType, qtype)
			in.setTag(pkt, MetaDNSIsResponse, isResp)
			in.counts[protoDNS].Add(1)
			return pkt, engine.Continue, nil
		}
	}

	in.counts[protoUnknown].Add(1)
	return pkt, engine.Continue, nil
}

func (in *Inspector) setTag(pkt *packet.Packet, key string, val any) {
	pkt.SetMeta(key, val)
	if in.tagFlow && pkt.Flow != nil {
		pkt.Flow.SetMeta(key, val)
	}
}

func readUint8(b *[]byte) (uint8, bool) {
	if len(*b) < 1 {
		return 0, false
	}
	v := (*b)[0]
	*b = (*b)[1:]
	return v, true
}

func readUint16(b *[]byte) (uint16, bool) {
	if len(*b) < 2 {
		return 0, false
	}
	v := binary.BigEndian.Uint16((*b)[:2])
	*b = (*b)[2:]
	return v, true
}

func readVec8(b *[]byte) ([]byte, bool) {
	n, ok := readUint8(b)
	if !ok || len(*b) < int(n) {
		return nil, false
	}
	out := (*b)[:n]
	*b = (*b)[n:]
	return out, true
}

func readVec16(b *[]byte) ([]byte, bool) {
	n, ok := readUint16(b)
	if !ok || len(*b) < int(n) {
		return nil, false
	}
	out := (*b)[:n]
	*b = (*b)[n:]
	return out, true
}

// ParseTLSClientHello inspects a TLS record containing a ClientHello handshake
// message and extracts the lowercase SNI hostname and first ALPN protocol (if
// present).
func ParseTLSClientHello(b []byte) (sni, alpn string, ok bool) {
	// TLS record header: type(1)=0x16, version(2)=0x03 0x00..0x04, length(2).
	if len(b) < 5+4 || b[0] != 0x16 || b[1] != 0x03 || b[2] > 0x04 {
		return "", "", false
	}
	recLen := int(binary.BigEndian.Uint16(b[3:5]))
	hs := b[5:min(5+recLen, len(b))]

	// Handshake header: type(1)=0x01 (ClientHello), length(3).
	if len(hs) < 4 || hs[0] != 0x01 {
		return "", "", false
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	// Require a valid minimum ClientHello length and at least version+random+sidLen in capture.
	if hsLen < 38 || len(hs) < 4+35 {
		return "", "", false
	}
	truncated := len(hs) < 4+hsLen
	body := hs[4:min(len(hs), 4+hsLen)]

	// ClientVersion (2) + Random (32) = 34 bytes.
	if body[0] != 0x03 || body[1] > 0x04 {
		return "", "", false
	}
	body = body[34:]

	// SessionID (RFC 5246/8446 caps length at 32 bytes).
	sidLen, ok := readUint8(&body)
	if !ok || sidLen > 32 {
		return "", "", false
	}
	if len(body) < int(sidLen) {
		return "", "", truncated
	}
	body = body[sidLen:]

	// CipherSuites.
	if len(body) < 2 {
		return "", "", truncated
	}
	csLen, _ := readUint16(&body)
	if csLen == 0 || csLen%2 != 0 {
		return "", "", false
	}
	if len(body) < int(csLen) {
		return "", "", truncated
	}
	body = body[csLen:]

	// CompressionMethods.
	if len(body) < 1 {
		return "", "", truncated
	}
	compLen, _ := readUint8(&body)
	if compLen == 0 {
		return "", "", false
	}
	if len(body) < int(compLen) {
		return "", "", truncated
	}
	body = body[compLen:]

	// Optional extensions block.
	extTotal, ok := readUint16(&body)
	if !ok {
		return "", "", true
	}
	exts := body[:min(int(extTotal), len(body))]

	for len(exts) >= 4 {
		extType, _ := readUint16(&exts)
		extData, ok := readVec16(&exts)
		if !ok {
			break
		}
		switch extType {
		case 0x0000: // server_name (SNI)
			if sni == "" {
				sni = parseSNIExtension(extData)
			}
		case 0x0010: // application_layer_protocol_negotiation (ALPN)
			if alpn == "" {
				alpn = parseALPNExtension(extData)
			}
		}
	}
	return sni, alpn, true
}

func lowercaseASCII(b []byte) string {
	hasUpper := false
	for _, c := range b {
		if c >= 'A' && c <= 'Z' {
			hasUpper = true
			break
		}
	}
	if !hasUpper {
		return string(b)
	}
	var stack [256]byte
	var dst []byte
	if len(b) <= len(stack) {
		dst = stack[:len(b)]
	} else {
		dst = make([]byte, len(b))
	}
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		dst[i] = c
	}
	return string(dst)
}

func parseSNIExtension(ext []byte) string {
	listLen, ok := readUint16(&ext)
	if !ok {
		return ""
	}
	list := ext[:min(int(listLen), len(ext))]
	for len(list) >= 3 {
		nameType, _ := readUint8(&list)
		name, ok := readVec16(&list)
		if !ok {
			return ""
		}
		if nameType == 0 && len(name) > 0 {
			return lowercaseASCII(name)
		}
	}
	return ""
}

func parseALPNExtension(ext []byte) string {
	list, ok := readVec16(&ext)
	if !ok || len(list) < 2 {
		return ""
	}
	proto, ok := readVec8(&list)
	if !ok || len(proto) == 0 {
		return ""
	}
	return string(proto)
}

// ParseHTTPRequest inspects an HTTP/1.x request payload and returns the
// method, request target path, and lowercase Host header value (if present).
func ParseHTTPRequest(b []byte) (method, path, host string, ok bool) {
	sp := bytes.IndexByte(b[:min(len(b), 9)], ' ')
	if sp < 3 {
		return "", "", "", false
	}
	switch string(b[:sp]) {
	case "GET":
		method = "GET"
	case "POST":
		method = "POST"
	case "PUT":
		method = "PUT"
	case "DELETE":
		method = "DELETE"
	case "HEAD":
		method = "HEAD"
	case "OPTIONS":
		method = "OPTIONS"
	case "PATCH":
		method = "PATCH"
	case "CONNECT":
		method = "CONNECT"
	case "TRACE":
		method = "TRACE"
	default:
		return "", "", "", false
	}

	const maxReqLine = 8192
	nl := bytes.IndexByte(b[:min(len(b), maxReqLine+1)], '\n')
	if nl <= 0 {
		return "", "", "", false
	}
	reqLine := bytes.TrimSuffix(b[:nl], []byte{'\r'})
	headers := b[nl+1:]
	target, version, found := bytes.Cut(reqLine[sp+1:], []byte{' '})
	if !found || len(target) == 0 || len(version) != 8 || !bytes.HasPrefix(version, []byte("HTTP/1.")) || (version[7] != '0' && version[7] != '1') {
		return "", "", "", false
	}
	path = string(target)

	// Scan up to 128 headers (bounded to first 8 KiB) for Host, rejecting
	// conflicting duplicate Host headers (RFC 9112 §3.2) and rejecting requests
	// whose header block exceeds the scan cap before terminating (preventing
	// header-padding Host smuggling).
	const maxHeaderBytes = 8192
	truncatedByCap := len(headers) > maxHeaderBytes
	if truncatedByCap {
		headers = headers[:maxHeaderBytes]
	}
	seenHost := false
	endOfHeaders := false
	for count := 0; ; count++ {
		if len(headers) == 0 {
			endOfHeaders = !truncatedByCap
			break
		}
		var line []byte
		line, headers, _ = bytes.Cut(headers, []byte{'\n'})
		line = bytes.TrimSuffix(line, []byte{'\r'})
		if len(line) == 0 {
			endOfHeaders = true
			break
		}
		if count >= 128 {
			return "", "", "", false
		}
		if len(line) >= 5 && bytes.EqualFold(line[:5], []byte("host:")) {
			h := lowercaseASCII(bytes.TrimSpace(line[5:]))
			if seenHost && h != host {
				return "", "", "", false
			}
			host = h
			seenHost = true
		}
	}
	if !endOfHeaders {
		return "", "", "", false
	}
	return method, path, host, true
}

// ParseSSHBanner detects an SSH version identification banner (RFC 4253).
func ParseSSHBanner(b []byte) (string, bool) {
	if !bytes.HasPrefix(b, []byte("SSH-")) || len(b) < 7 {
		return "", false
	}
	limit := min(len(b), 255)
	line := b[:limit]
	if idx := bytes.IndexByte(line, '\n'); idx >= 0 {
		line = line[:idx]
	}
	line = bytes.TrimSuffix(line, []byte{'\r'})
	// Require "SSH-<major>.<minor>-"
	if len(line) < 7 || bytes.IndexByte(line[4:], '-') < 1 {
		return "", false
	}
	return string(line), true
}

// ParseDNS inspects an RFC 1035 DNS message and returns the first question's
// lowercase domain name, QTYPE string, and whether the QR bit indicates a
// response.
func ParseDNS(b []byte) (query, qtype string, isResponse, ok bool) {
	if len(b) < 12 {
		return "", "", false, false
	}
	flags := binary.BigEndian.Uint16(b[2:4])
	opcode := (flags >> 11) & 0x0f
	if opcode > 2 {
		return "", "", false, false
	}
	qdCount := binary.BigEndian.Uint16(b[4:6])
	if qdCount == 0 || qdCount > 16 {
		return "", "", false, false
	}

	name, nextOff, valid := decodeDNSName(b, 12)
	if !valid || name == "" || nextOff+4 > len(b) {
		return "", "", false, false
	}
	qt := binary.BigEndian.Uint16(b[nextOff : nextOff+2])
	qclass := binary.BigEndian.Uint16(b[nextOff+2 : nextOff+4])
	// Standard DNS classes: IN(1), CS(2), CH(3), HS(4), ANY(255).
	if qclass == 0 || (qclass > 4 && qclass != 255) {
		return "", "", false, false
	}

	return name, dnsTypeName(qt), (flags & 0x8000) != 0, true
}

func decodeDNSName(msg []byte, start int) (string, int, bool) {
	var b strings.Builder
	off := start
	nextAfter := 0
	jumped := false

	for steps := 0; steps < 64 && off < len(msg); steps++ {
		length := int(msg[off])
		if length == 0 {
			if !jumped {
				nextAfter = off + 1
			}
			return b.String(), nextAfter, b.Len() > 0
		}
		if length&0xc0 == 0xc0 {
			if off+1 >= len(msg) {
				return "", 0, false
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:off+2]) & 0x3fff)
			if ptr < 12 || ptr >= off {
				return "", 0, false
			}
			if !jumped {
				nextAfter = off + 2
				jumped = true
			}
			off = ptr
			continue
		}
		if length > 63 || off+1+length > len(msg) {
			return "", 0, false
		}
		if b.Len() > 0 {
			b.WriteByte('.')
		}
		if b.Len()+length > 253 {
			return "", 0, false
		}
		for _, c := range msg[off+1 : off+1+length] {
			if c < 0x20 || c > 0x7e {
				return "", 0, false
			}
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			b.WriteByte(c)
		}
		off += 1 + length
	}
	return "", 0, false
}

func dnsTypeName(qt uint16) string {
	switch qt {
	case 1:
		return "A"
	case 2:
		return "NS"
	case 5:
		return "CNAME"
	case 6:
		return "SOA"
	case 12:
		return "PTR"
	case 15:
		return "MX"
	case 16:
		return "TXT"
	case 28:
		return "AAAA"
	case 33:
		return "SRV"
	case 65:
		return "HTTPS"
	case 255:
		return "ANY"
	default:
		return strconv.Itoa(int(qt))
	}
}
