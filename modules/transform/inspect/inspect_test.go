package inspect_test

import (
	"context"
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/modules/transform/inspect"
	"github.com/mazdakn/darkoob/net/flow"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

func buildClientHello(sni, alpn string) []byte {
	var exts []byte
	if sni != "" {
		nameBytes := []byte(sni)
		listLen := 1 + 2 + len(nameBytes)
		var ext []byte
		ext = binary.BigEndian.AppendUint16(ext, 0x0000)
		ext = binary.BigEndian.AppendUint16(ext, uint16(2+listLen))
		ext = binary.BigEndian.AppendUint16(ext, uint16(listLen))
		ext = append(ext, 0x00)
		ext = binary.BigEndian.AppendUint16(ext, uint16(len(nameBytes)))
		ext = append(ext, nameBytes...)
		exts = append(exts, ext...)
	}
	if alpn != "" {
		pBytes := []byte(alpn)
		listLen := 1 + len(pBytes)
		var ext []byte
		ext = binary.BigEndian.AppendUint16(ext, 0x0010)
		ext = binary.BigEndian.AppendUint16(ext, uint16(2+listLen))
		ext = binary.BigEndian.AppendUint16(ext, uint16(listLen))
		ext = append(ext, byte(len(pBytes)))
		ext = append(ext, pBytes...)
		exts = append(exts, ext...)
	}

	var body []byte
	body = append(body, 0x03, 0x03) // TLS 1.2
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)                   // session ID len = 0
	body = append(body, 0x00, 0x02, 0x13, 0x01) // 1 cipher suite
	body = append(body, 0x01, 0x00)             // 1 compression method
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	var hs []byte
	hs = append(hs, 0x01, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	hs = append(hs, body...)

	var rec []byte
	rec = append(rec, 0x16, 0x03, 0x01)
	rec = binary.BigEndian.AppendUint16(rec, uint16(len(hs)))
	rec = append(rec, hs...)
	return rec
}

func buildDNSQuery(domain string, qtype uint16, isResp bool) []byte {
	var msg []byte
	msg = binary.BigEndian.AppendUint16(msg, 0x1234) // ID
	var flags uint16 = 0x0100
	if isResp {
		flags |= 0x8000
	}
	msg = binary.BigEndian.AppendUint16(msg, flags)
	msg = binary.BigEndian.AppendUint16(msg, 1) // QDCOUNT=1
	msg = binary.BigEndian.AppendUint16(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, 0)
	for _, lbl := range strings.Split(domain, ".") {
		msg = append(msg, byte(len(lbl)))
		msg = append(msg, []byte(lbl)...)
	}
	msg = append(msg, 0x00)
	msg = binary.BigEndian.AppendUint16(msg, qtype)
	msg = binary.BigEndian.AppendUint16(msg, 1) // IN
	return msg
}

func TestConfigValidation(t *testing.T) {
	if _, err := inspect.New(inspect.Config{Protocols: []string{"ftp"}}); err == nil {
		t.Fatal("expected error for unknown protocol")
	}
	in, err := inspect.New(inspect.Config{})
	if err != nil {
		t.Fatalf("New default: %v", err)
	}
	if in.Name() != "inspect" {
		t.Fatalf("Name = %q; want inspect", in.Name())
	}
}

func TestInspectAllProtocolsAndFlowTagging(t *testing.T) {
	tbl, err := flow.NewTable(flow.TableConfig{})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	defer func() { _ = tbl.Close() }()

	in, err := inspect.New(inspect.Config{Name: "l7", TagFlow: true})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx := context.Background()

	// 1. TLS ClientHello tags both pkt.Meta and pkt.Flow.
	tup := flow.Tuple{
		Proto: proto.TCP,
		Src:   netip.MustParseAddrPort("10.0.0.1:40000"),
		Dst:   netip.MustParseAddrPort("10.0.0.2:443"),
	}
	f, dir, _, _ := tbl.Track(ctx, tup, 100, nil)
	tlsPkt := &packet.Packet{
		Proto:     proto.TCP,
		Payload:   buildClientHello("API.Example.COM", "h2"),
		Flow:      f,
		Direction: dir,
	}
	if _, act, err := in.Process(ctx, tlsPkt); err != nil || act != engine.Continue {
		t.Fatalf("TLS Process: (%v, %v)", act, err)
	}
	if v, _ := tlsPkt.GetMeta(inspect.MetaAppProto); v != "tls" {
		t.Fatalf("app.proto = %v; want tls", v)
	}
	if v, _ := tlsPkt.GetMeta(inspect.MetaTLSSNI); v != "api.example.com" {
		t.Fatalf("tls.sni = %v; want api.example.com", v)
	}
	if v, _ := tlsPkt.GetMeta(inspect.MetaTLSALPN); v != "h2" {
		t.Fatalf("tls.alpn = %v; want h2", v)
	}
	if v, _ := f.GetMeta(inspect.MetaTLSSNI); v != "api.example.com" {
		t.Fatalf("flow tls.sni = %v; want api.example.com", v)
	}

	// 2. HTTP/1.1 request.
	httpPkt := &packet.Packet{
		Proto:   proto.TCP,
		Payload: []byte("GET /v1/health HTTP/1.1\r\nHost: API.Local:8080\r\nUser-Agent: curl\r\n\r\n"),
	}
	if _, _, err := in.Process(ctx, httpPkt); err != nil {
		t.Fatalf("HTTP Process: %v", err)
	}
	if v, _ := httpPkt.GetMeta(inspect.MetaAppProto); v != "http" {
		t.Fatalf("app.proto = %v; want http", v)
	}
	if m, _ := httpPkt.GetMeta(inspect.MetaHTTPMethod); m != "GET" {
		t.Fatalf("http.method = %v; want GET", m)
	}
	if p, _ := httpPkt.GetMeta(inspect.MetaHTTPPath); p != "/v1/health" {
		t.Fatalf("http.path = %v; want /v1/health", p)
	}
	if h, _ := httpPkt.GetMeta(inspect.MetaHTTPHost); h != "api.local:8080" {
		t.Fatalf("http.host = %v; want api.local:8080", h)
	}

	// 3. DNS UDP query + TCP length-prefixed DNS response.
	dnsPkt := &packet.Packet{
		Proto:   proto.UDP,
		Payload: buildDNSQuery("Darkoob.Dev", 28, false),
	}
	if _, _, err := in.Process(ctx, dnsPkt); err != nil {
		t.Fatalf("DNS UDP Process: %v", err)
	}
	if q, _ := dnsPkt.GetMeta(inspect.MetaDNSQuery); q != "darkoob.dev" {
		t.Fatalf("dns.query = %v; want darkoob.dev", q)
	}
	if qt, _ := dnsPkt.GetMeta(inspect.MetaDNSQType); qt != "AAAA" {
		t.Fatalf("dns.qtype = %v; want AAAA", qt)
	}
	if resp, _ := dnsPkt.GetMeta(inspect.MetaDNSIsResponse); resp != false {
		t.Fatalf("dns.is_response = %v; want false", resp)
	}

	dnsRaw := buildDNSQuery("a.test", 1, true)
	tcpDNS := make([]byte, 2+len(dnsRaw))
	binary.BigEndian.PutUint16(tcpDNS[0:2], uint16(len(dnsRaw)))
	copy(tcpDNS[2:], dnsRaw)
	tcpDNSPkt := &packet.Packet{Proto: proto.TCP, Payload: tcpDNS}
	if _, _, err := in.Process(ctx, tcpDNSPkt); err != nil {
		t.Fatalf("DNS TCP Process: %v", err)
	}
	if q, _ := tcpDNSPkt.GetMeta(inspect.MetaDNSQuery); q != "a.test" {
		t.Fatalf("tcp dns.query = %v; want a.test", q)
	}
	if resp, _ := tcpDNSPkt.GetMeta(inspect.MetaDNSIsResponse); resp != true {
		t.Fatalf("tcp dns.is_response = %v; want true", resp)
	}

	// 4. SSH banner.
	sshPkt := &packet.Packet{
		Proto:   proto.TCP,
		Payload: []byte("SSH-2.0-OpenSSH_9.6\r\n"),
	}
	if _, _, err := in.Process(ctx, sshPkt); err != nil {
		t.Fatalf("SSH Process: %v", err)
	}
	if b, _ := sshPkt.GetMeta(inspect.MetaSSHBanner); b != "SSH-2.0-OpenSSH_9.6" {
		t.Fatalf("ssh.banner = %v; want SSH-2.0-OpenSSH_9.6", b)
	}

	// 5. Unknown/malformed payloads never panic or drop, and bogus TLS ClientHello
	// with hsLen < 38 is rejected even when total length >= 39.
	shortHS := make([]byte, 5+4+40)
	shortHS[0], shortHS[1], shortHS[2], shortHS[4] = 0x16, 0x03, 0x01, 44
	shortHS[5], shortHS[8] = 0x01, 37 // ClientHello with hsLen=37 (< 38)
	shortHS[9] = 0x03
	if _, _, ok := inspect.ParseTLSClientHello(shortHS); ok {
		t.Fatal("expected ParseTLSClientHello to reject hsLen < 38")
	}
	// Reject TLS ClientHello with sidLen > 32 or invalid ClientVersion minor > 4.
	badSID := buildClientHello("a.example", "")
	badSID[5+4+34] = 33
	if _, _, ok := inspect.ParseTLSClientHello(badSID[:5+4+35]); ok {
		t.Fatal("expected ParseTLSClientHello to reject sidLen > 32")
	}
	badVer := buildClientHello("a.example", "")
	badVer[5+4+1] = 0x09
	if _, _, ok := inspect.ParseTLSClientHello(badVer); ok {
		t.Fatal("expected ParseTLSClientHello to reject invalid ClientVersion minor")
	}
	// Accept valid TLS ClientHello truncated inside CipherSuites.
	fullCH := buildClientHello("a.example", "")
	if _, _, ok := inspect.ParseTLSClientHello(fullCH[:5+4+34+1+3]); !ok {
		t.Fatal("expected ParseTLSClientHello to accept snaplen-truncated CipherSuites")
	}
	// Reject malformed HTTP/1.x versions and DNS compression pointers into the 12-byte header.
	if _, _, _, ok := inspect.ParseHTTPRequest([]byte("GET / HTTP/1.999\r\n\r\n")); ok {
		t.Fatal("expected ParseHTTPRequest to reject HTTP/1.999")
	}
	badDNSPtr := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xc0, 0x02, 0x00, 0x01, 0x00, 0x01,
	}
	if _, _, _, ok := inspect.ParseDNS(badDNSPtr); ok {
		t.Fatal("expected ParseDNS to reject header compression pointer (< 12)")
	}
	for _, raw := range [][]byte{nil, {}, {0x16, 0x03, 0x01, 0x00, 0x02, 0x01}, shortHS, []byte("random"), {0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c}} {
		p := &packet.Packet{Payload: raw}
		if _, act, err := in.Process(ctx, p); err != nil || act != engine.Continue {
			t.Fatalf("malformed payload %x returned (%v, %v)", raw, act, err)
		}
	}

	if len(in.Metrics()) != 5 {
		t.Fatalf("expected 5 protocol metrics, got %d", len(in.Metrics()))
	}
}

func TestParseHTTPRequestRejectsConflictingDuplicateHost(t *testing.T) {
	smuggled := []byte("GET /admin HTTP/1.1\r\nHost: allowed.example\r\nHost: blocked.example\r\n\r\n")
	if _, _, _, ok := inspect.ParseHTTPRequest(smuggled); ok {
		t.Fatal("expected conflicting duplicate Host headers to be rejected")
	}

	identical := []byte("GET /ok HTTP/1.1\r\nHost: Same.Example\r\nHost: same.example\r\n\r\n")
	method, path, host, ok := inspect.ParseHTTPRequest(identical)
	if !ok || method != "GET" || path != "/ok" || host != "same.example" {
		t.Fatalf("identical duplicate Host = (%q, %q, %q, %v)", method, path, host, ok)
	}

	// Reject header-padding smuggling past the 128-header or 8 KiB cap.
	var manyHeaders strings.Builder
	manyHeaders.WriteString("GET /admin HTTP/1.1\r\n")
	for range 129 {
		manyHeaders.WriteString("X-Pad: a\r\n")
	}
	manyHeaders.WriteString("Host: blocked.example\r\n\r\n")
	if _, _, _, ok := inspect.ParseHTTPRequest([]byte(manyHeaders.String())); ok {
		t.Fatal("expected >128 headers to be rejected")
	}

	var largeHeaders strings.Builder
	largeHeaders.WriteString("GET /admin HTTP/1.1\r\n")
	largeHeaders.WriteString("X-Big: " + strings.Repeat("a", 8200) + "\r\n")
	largeHeaders.WriteString("Host: blocked.example\r\n\r\n")
	if _, _, _, ok := inspect.ParseHTTPRequest([]byte(largeHeaders.String())); ok {
		t.Fatal("expected >8 KiB header block to be rejected")
	}

	// A large body after terminated headers must still be accepted.
	largeBody := "GET /ok HTTP/1.1\r\nHost: ok.example\r\n\r\n" + strings.Repeat("b", 10_000)
	if _, _, h, ok := inspect.ParseHTTPRequest([]byte(largeBody)); !ok || h != "ok.example" {
		t.Fatalf("large body request = (%q, %v); want (ok.example, true)", h, ok)
	}
}

func TestInspectProtocolGatingAndDNSForwardPointer(t *testing.T) {
	in, err := inspect.New(inspect.Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx := context.Background()

	// TCP-only protocols (TLS, HTTP, SSH) must not classify UDP packets.
	for _, payload := range [][]byte{
		buildClientHello("udp.example", "h2"),
		[]byte("GET / HTTP/1.1\r\nHost: udp.example\r\n\r\n"),
		[]byte("SSH-2.0-OpenSSH_9.6\r\n"),
	} {
		pkt := &packet.Packet{Proto: proto.UDP, Payload: payload}
		if _, _, err := in.Process(ctx, pkt); err != nil {
			t.Fatalf("Process UDP: %v", err)
		}
		if v, ok := pkt.GetMeta(inspect.MetaAppProto); ok {
			t.Fatalf("expected UDP packet not to match TCP protocol, got app.proto=%v", v)
		}
	}

	// Non-TCP/UDP protocols (e.g. ICMP) must not classify DNS.
	icmpPkt := &packet.Packet{Proto: proto.ICMP, Payload: buildDNSQuery("icmp.example", 1, false)}
	if _, _, err := in.Process(ctx, icmpPkt); err != nil {
		t.Fatalf("Process ICMP: %v", err)
	}
	if v, ok := icmpPkt.GetMeta(inspect.MetaAppProto); ok {
		t.Fatalf("expected ICMP packet not to match DNS, got app.proto=%v", v)
	}

	// Forward DNS compression pointer (ptr > off) must be rejected.
	fwdPtrDNS := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xc0, 0x12, 0x00, 0x01, 0x00, 0x01,
		0x01, 'a', 0x00,
	}
	if _, _, _, ok := inspect.ParseDNS(fwdPtrDNS); ok {
		t.Fatal("expected ParseDNS to reject forward compression pointer")
	}
}

func TestInspectSecurityHardeningAndFlowTagImmunity(t *testing.T) {
	// 1. HTTP split/unterminated header block and bare \r must be rejected.
	if _, _, _, ok := inspect.ParseHTTPRequest([]byte("GET /admin HTTP/1.1\r\n")); ok {
		t.Fatal("expected unterminated HTTP headers to be rejected")
	}
	if _, _, _, ok := inspect.ParseHTTPRequest([]byte("GET /admin HTTP/1.1\r\nX-Pad: a\r\n")); ok {
		t.Fatal("expected partial HTTP headers without blank line to be rejected")
	}
	if _, _, _, ok := inspect.ParseHTTPRequest([]byte("GET / HTTP/1.1\r\nHost: ok.example\rEvil: 1\r\n\r\n")); ok {
		t.Fatal("expected bare CR in HTTP header to be rejected")
	}
	// Absolute-form URI extracts host and rejects conflicting Host header.
	if _, _, h, ok := inspect.ParseHTTPRequest([]byte("GET http://Blocked.Example/admin HTTP/1.1\r\n\r\n")); !ok || h != "blocked.example" {
		t.Fatalf("absolute-form URI = (%q, %v); want (blocked.example, true)", h, ok)
	}
	if _, _, _, ok := inspect.ParseHTTPRequest([]byte("GET http://blocked.example/admin HTTP/1.1\r\nHost: allowed.example\r\n\r\n")); ok {
		t.Fatal("expected conflicting absolute-URI authority and Host header to be rejected")
	}

	// 2. Fragmented TLS ClientHello across two 0x16 records (including 1-byte and
	// 2-byte first records) extracts SNI/ALPN.
	full := buildClientHello("Blocked.Example.", "h2")
	hs := full[5:]
	for _, split := range []int{1, 2, 20} {
		var frag []byte
		frag = append(frag, 0x16, 0x03, 0x01, byte(split>>8), byte(split))
		frag = append(frag, hs[:split]...)
		rem := len(hs) - split
		frag = append(frag, 0x16, 0x03, 0x01, byte(rem>>8), byte(rem))
		frag = append(frag, hs[split:]...)
		if sni, alpn, ok := inspect.ParseTLSClientHello(frag); !ok || sni != "blocked.example" || alpn != "h2" {
			t.Fatalf("fragmented ClientHello (split=%d) = (%q, %q, %v); want (blocked.example, h2, true)", split, sni, alpn, ok)
		}
	}

	// 3. Pipelined TCP DNS and root-zone "." query.
	q1 := buildDNSQuery("first.example", 1, false)
	q2 := buildDNSQuery("second.example", 1, false)
	var pipelined []byte
	pipelined = binary.BigEndian.AppendUint16(pipelined, uint16(len(q1)))
	pipelined = append(pipelined, q1...)
	pipelined = binary.BigEndian.AppendUint16(pipelined, uint16(len(q2)))
	pipelined = append(pipelined, q2...)

	in, err := inspect.New(inspect.Config{TagFlow: true})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	pDNS := &packet.Packet{Proto: proto.TCP, Payload: pipelined}
	if _, _, err := in.Process(context.Background(), pDNS); err != nil {
		t.Fatalf("Process pipelined DNS: %v", err)
	}
	if got, _ := pDNS.GetMeta(inspect.MetaDNSQuery); got != "first.example" {
		t.Fatalf("pipelined TCP DNS query = %v; want first.example", got)
	}

	rootDNS := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x02, 0x00, 0x01, // "." NS IN
	}
	if q, qt, _, ok := inspect.ParseDNS(rootDNS); !ok || q != "." || qt != "NS" {
		t.Fatalf("ParseDNS(root) = (%q, %q, %v); want (., NS, true)", q, qt, ok)
	}

	// 4. Subsequent packet with different protocol must not overwrite flow.meta["app.proto"].
	tbl, err := flow.NewTable(flow.TableConfig{})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	defer func() { _ = tbl.Close() }()
	f, dir, _, _ := tbl.Track(context.Background(), flow.Tuple{
		Proto: proto.TCP,
		Src:   netip.MustParseAddrPort("10.0.0.1:41000"),
		Dst:   netip.MustParseAddrPort("10.0.0.2:443"),
	}, 100, nil)
	_, _, _ = in.Process(context.Background(), &packet.Packet{
		Proto: proto.TCP, Payload: buildClientHello("keep.example", "h2"), Flow: f, Direction: dir,
	})
	_, _, _ = in.Process(context.Background(), &packet.Packet{
		Proto: proto.TCP, Payload: []byte("SSH-2.0-Fake\r\n"), Flow: f, Direction: dir,
	})
	if ap, _ := f.GetMeta(inspect.MetaAppProto); ap != "tls" {
		t.Fatalf("flow app.proto overwritten to %v; want tls", ap)
	}
	if _, exists := f.GetMeta(inspect.MetaSSHBanner); exists {
		t.Fatal("expected subsequent protocol banner not to pollute already-tagged flow")
	}
}

func BenchmarkInspectTLSClientHello(b *testing.B) {
	in, err := inspect.New(inspect.Config{Protocols: []string{"tls"}})
	if err != nil {
		b.Fatalf("New: %v", err)
	}
	payload := buildClientHello("api.example.com", "h2")
	ctx := context.Background()
	pkt := &packet.Packet{Proto: proto.TCP, Payload: payload, Meta: make(map[string]any, 4)}

	b.ReportAllocs()
	for b.Loop() {
		_, _, _ = in.Process(ctx, pkt)
	}
}
