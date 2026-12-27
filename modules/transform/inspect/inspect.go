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

type protoMask uint8

const (
	maskTLS protoMask = 1 << iota
	maskDNS
	maskHTTP
	maskSSH
	maskAll = maskTLS | maskDNS | maskHTTP | maskSSH
)

// Config configures an Inspector transformer. Leaving Protocols empty enables
// all supported protocol parsers (tls, dns, http, ssh).
type Config struct {
	Name      string
	Protocols []string
	TagFlow   bool
}

// Validate checks c for unknown protocol names.
func (c Config) Validate() error {
	_, err := parseProtocols(c.Protocols)
	return err
}

func parseProtocols(names []string) (protoMask, error) {
	if len(names) == 0 {
		return maskAll, nil
	}
	var m protoMask
	for _, raw := range names {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "tls":
			m |= maskTLS
		case "dns":
			m |= maskDNS
		case "http":
			m |= maskHTTP
		case "ssh":
			m |= maskSSH
		default:
			return 0, fmt.Errorf("unknown inspect protocol %q (supported: tls, dns, http, ssh)", raw)
		}
	}
	return m, nil
}

// Inspector is a lock-free L7 protocol inspection engine.Transformer.
type Inspector struct {
	name    string
	mask    protoMask
	tagFlow bool

	tlsCount     atomic.Uint64
	dnsCount     atomic.Uint64
	httpCount    atomic.Uint64
	sshCount     atomic.Uint64
	unknownCount atomic.Uint64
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
	items := []struct {
		proto string
		val   uint64
	}{
		{"tls", in.tlsCount.Load()},
		{"dns", in.dnsCount.Load()},
		{"http", in.httpCount.Load()},
		{"ssh", in.sshCount.Load()},
		{"unknown", in.unknownCount.Load()},
	}
	out := make([]engine.Metric, 0, len(items))
	for _, it := range items {
		out = append(out, engine.Metric{
			Name: "darkoob_inspect_packets_total",
			Help: "Total packets classified by the L7 traffic inspector.",
			Type: "counter",
			Labels: map[string]string{
				"inspect": in.name,
				"proto":   it.proto,
			},
			Value: float64(it.val),
		})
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
		in.unknownCount.Add(1)
		return pkt, engine.Continue, nil
	}

	if in.mask&maskTLS != 0 {
		if sni, alpn, ok := ParseTLSClientHello(payload); ok {
			in.setTag(pkt, MetaAppProto, "tls")
			if sni != "" {
				in.setTag(pkt, MetaTLSSNI, sni)
			}
			if alpn != "" {
				in.setTag(pkt, MetaTLSALPN, alpn)
			}
			in.tlsCount.Add(1)
			return pkt, engine.Continue, nil
		}
	}

	if in.mask&maskHTTP != 0 {
		if method, path, host, ok := ParseHTTPRequest(payload); ok {
			in.setTag(pkt, MetaAppProto, "http")
			in.setTag(pkt, MetaHTTPMethod, method)
			in.setTag(pkt, MetaHTTPPath, path)
			if host != "" {
				in.setTag(pkt, MetaHTTPHost, host)
			}
			in.httpCount.Add(1)
			return pkt, engine.Continue, nil
		}
	}

	if in.mask&maskSSH != 0 {
		if banner, ok := ParseSSHBanner(payload); ok {
			in.setTag(pkt, MetaAppProto, "ssh")
			in.setTag(pkt, MetaSSHBanner, banner)
			in.sshCount.Add(1)
			return pkt, engine.Continue, nil
		}
	}

	if in.mask&maskDNS != 0 {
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
			in.dnsCount.Add(1)
			return pkt, engine.Continue, nil
		}
	}

	in.unknownCount.Add(1)
	return pkt, engine.Continue, nil
}

func (in *Inspector) setTag(pkt *packet.Packet, key string, val any) {
	pkt.SetMeta(key, val)
	if in.tagFlow && pkt.Flow != nil {
		pkt.Flow.SetMeta(key, val)
	}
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
	recEnd := min(5+recLen, len(b))
	hs := b[5:recEnd]

	// Handshake header: type(1)=0x01 (ClientHello), length(3).
	if len(hs) < 4 || hs[0] != 0x01 {
		return "", "", false
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if hsLen < 38 || 4+hsLen > len(hs) {
		// Allow truncated capture as long as we have at least version+random+sidLen.
		if len(hs) < 4+35 {
			return "", "", false
		}
	}
	body := hs[4:]
	if len(body) > hsLen {
		body = body[:hsLen]
	}

	// ClientVersion (2) + Random (32) = 34 bytes.
	if len(body) < 35 || body[0] != 0x03 {
		return "", "", false
	}
	off := 34

	// SessionID.
	sidLen := int(body[off])
	off++
	if off+sidLen+2 > len(body) {
		return "", "", true
	}
	off += sidLen

	// CipherSuites.
	csLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if csLen == 0 || csLen%2 != 0 || off+csLen+1 > len(body) {
		return "", "", false
	}
	off += csLen

	// CompressionMethods.
	compLen := int(body[off])
	off++
	if compLen == 0 || off+compLen > len(body) {
		return "", "", false
	}
	off += compLen

	// Optional extensions block.
	if off+2 > len(body) {
		return "", "", true
	}
	extTotal := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	extEnd := min(off+extTotal, len(body))

	for off+4 <= extEnd {
		extType := binary.BigEndian.Uint16(body[off : off+2])
		extLen := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
		off += 4
		if off+extLen > extEnd {
			break
		}
		extData := body[off : off+extLen]
		off += extLen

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

func parseSNIExtension(ext []byte) string {
	if len(ext) < 2 {
		return ""
	}
	listLen := int(binary.BigEndian.Uint16(ext[0:2]))
	end := min(2+listLen, len(ext))
	off := 2
	for off+3 <= end {
		nameType := ext[off]
		nameLen := int(binary.BigEndian.Uint16(ext[off+1 : off+3]))
		off += 3
		if off+nameLen > end {
			return ""
		}
		if nameType == 0 && nameLen > 0 {
			return strings.ToLower(string(ext[off : off+nameLen]))
		}
		off += nameLen
	}
	return ""
}

func parseALPNExtension(ext []byte) string {
	if len(ext) < 3 {
		return ""
	}
	listLen := int(binary.BigEndian.Uint16(ext[0:2]))
	if listLen < 2 || 2+listLen > len(ext) {
		return ""
	}
	pLen := int(ext[2])
	if pLen == 0 || 3+pLen > 2+listLen {
		return ""
	}
	return string(ext[3 : 3+pLen])
}

var httpMethods = [][]byte{
	[]byte("GET "),
	[]byte("POST "),
	[]byte("PUT "),
	[]byte("DELETE "),
	[]byte("HEAD "),
	[]byte("OPTIONS "),
	[]byte("PATCH "),
	[]byte("CONNECT "),
	[]byte("TRACE "),
}

// ParseHTTPRequest inspects an HTTP/1.x request payload and returns the
// method, request target path, and lowercase Host header value (if present).
func ParseHTTPRequest(b []byte) (method, path, host string, ok bool) {
	matchedMethod := false
	for _, prefix := range httpMethods {
		if bytes.HasPrefix(b, prefix) {
			method = string(prefix[:len(prefix)-1])
			matchedMethod = true
			break
		}
	}
	if !matchedMethod {
		return "", "", "", false
	}

	lineEnd := bytes.IndexByte(b, '\n')
	if lineEnd <= 0 || lineEnd > 8192 {
		return "", "", "", false
	}
	reqLine := bytes.TrimSuffix(b[:lineEnd], []byte{'\r'})
	rest := reqLine[len(method)+1:]
	sp := bytes.IndexByte(rest, ' ')
	if sp <= 0 {
		return "", "", "", false
	}
	target := rest[:sp]
	version := rest[sp+1:]
	if !bytes.HasPrefix(version, []byte("HTTP/1.")) {
		return "", "", "", false
	}
	path = string(target)

	// Scan up to 64 headers (bounded to first 8 KiB) for Host.
	headers := b[lineEnd+1:]
	if len(headers) > 8192 {
		headers = headers[:8192]
	}
	for range 64 {
		if len(headers) == 0 {
			break
		}
		idx := bytes.IndexByte(headers, '\n')
		var line []byte
		if idx < 0 {
			line = headers
			headers = nil
		} else {
			line = headers[:idx]
			headers = headers[idx+1:]
		}
		line = bytes.TrimSuffix(line, []byte{'\r'})
		if len(line) == 0 {
			break
		}
		if len(line) >= 5 && bytes.EqualFold(line[:5], []byte("host:")) {
			host = strings.ToLower(strings.TrimSpace(string(line[5:])))
			break
		}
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

	return strings.ToLower(name), dnsTypeName(qt), (flags & 0x8000) != 0, true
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
			if ptr >= len(msg) || ptr == off {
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
		label := msg[off+1 : off+1+length]
		for _, c := range label {
			if c < 0x20 || c > 0x7e {
				return "", 0, false
			}
		}
		if b.Len() > 0 {
			b.WriteByte('.')
		}
		if b.Len()+length > 253 {
			return "", 0, false
		}
		b.Write(label)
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
