package starlark_test

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/net/flow"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
	"github.com/mazdakn/darkoob/starlark"
)

func TestStarlarkTransformMutateDropAndMeta(t *testing.T) {
	tx, err := starlark.NewTransformer(starlark.Options{
		Name: "rewrite",
		Code: `
def transform(pkt):
    if "DROP" in pkt.payload:
        return DROP
    if pkt.src_ip != "10.0.0.1" or pkt.src_port != 1234:
        return False
    pkt.payload = hex_encode(bytes([byte_at(pkt.payload, 0)])) + ":" + pkt.payload
    pkt.dst_port = 9999
    pkt.egress_iface = "eth1"
    pkt.set_meta("tag", "checked")
    pkt.del_meta("drop_me")
    return CONTINUE
`,
	})
	if err != nil {
		t.Fatalf("NewTransformer: %v", err)
	}
	if tx.Name() != "rewrite" {
		t.Fatalf("Name() = %q; want rewrite", tx.Name())
	}

	pkt := &packet.Packet{
		Proto:   proto.UDP,
		Src:     netip.MustParseAddrPort("10.0.0.1:1234"),
		Dst:     netip.MustParseAddrPort("10.0.0.2:80"),
		Payload: []byte("hi"),
		Size:    30,
		Capture: &packet.CaptureMeta{
			Raw: []byte{0x45, 0x00},
		},
		Meta: map[string]any{
			"drop_me": "bye",
		},
	}

	out, act, err := tx.Process(context.Background(), pkt)
	if err != nil || act != engine.Continue || out != pkt {
		t.Fatalf("Process = (%v, %v, %v); want (pkt, Continue, nil)", out, act, err)
	}
	if string(out.Payload) != "68:hi" {
		t.Fatalf("Payload = %q; want 68:hi", out.Payload)
	}
	if out.Dst.Port() != 9999 || out.EgressIface != "eth1" {
		t.Fatalf("Dst=%v EgressIface=%q", out.Dst, out.EgressIface)
	}
	if len(out.Capture.Raw) != 0 {
		t.Fatal("expected Capture.Raw to be invalidated after wire mutation")
	}
	if v, ok := out.GetMeta("tag"); !ok || v != "checked" {
		t.Fatalf("meta[tag] = (%v, %v); want checked", v, ok)
	}
	if _, ok := out.GetMeta("drop_me"); ok {
		t.Fatal("expected drop_me meta to be deleted")
	}

	dropPkt := &packet.Packet{
		Src:     netip.MustParseAddrPort("10.0.0.1:1234"),
		Payload: []byte("please DROP"),
	}
	out, act, err = tx.Process(context.Background(), dropPkt)
	if err != nil || act != engine.Drop || out != nil {
		t.Fatalf("DROP Process = (%v, %v, %v); want (nil, Drop, nil)", out, act, err)
	}
}

func TestStarlarkTransformFlowAccess(t *testing.T) {
	tbl, err := flow.NewTable(flow.TableConfig{})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	defer func() { _ = tbl.Close() }()

	tup := flow.Tuple{
		Proto: proto.UDP,
		Src:   netip.MustParseAddrPort("10.0.0.1:4000"),
		Dst:   netip.MustParseAddrPort("10.0.0.2:8000"),
	}
	f, dir, allowed, err := tbl.Track(context.Background(), tup, 10, []byte("init"))
	if err != nil || !allowed {
		t.Fatalf("Track: %v %v", allowed, err)
	}
	f.SetMeta("tier", "vip")

	tx, err := starlark.NewTransformer(starlark.Options{
		Name: "flow-tx",
		Code: `
def transform(pkt):
    if not pkt.flow:
        return DROP
    tier = pkt.flow.get_meta("tier", "none")
    pkt.flow.set_meta("seen", tier + ":" + pkt.flow.direction + ":" + pkt.flow.state)
    pkt.payload = tier + ":" + pkt.payload
    return None
`,
	})
	if err != nil {
		t.Fatalf("NewTransformer: %v", err)
	}

	pkt := &packet.Packet{
		Proto:     proto.UDP,
		Src:       netip.MustParseAddrPort("10.0.0.1:4000"),
		Dst:       netip.MustParseAddrPort("10.0.0.2:8000"),
		Payload:   []byte("hello"),
		Flow:      f,
		Direction: dir,
	}
	out, act, err := tx.Process(context.Background(), pkt)
	if err != nil || act != engine.Continue {
		t.Fatalf("Process: (%v, %v, %v)", out, act, err)
	}
	if string(out.Payload) != "vip:hello" {
		t.Fatalf("Payload = %q; want vip:hello", out.Payload)
	}
	if v, ok := f.GetMeta("seen"); !ok || v != "vip:forward:new" {
		t.Fatalf("flow meta[seen] = (%v, %v); want vip:forward:new", v, ok)
	}
}

func TestStarlarkTransformFileConcurrentAndErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "custom.star")
	src := `
def run_pkt(pkt):
    pkt.payload = "ok:" + pkt.payload
    return CONTINUE
`
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}

	tx, err := starlark.NewTransformer(starlark.Options{
		File:     path,
		Entry:    "run_pkt",
		MaxSteps: 50_000,
	})
	if err != nil {
		t.Fatalf("NewTransformer: %v", err)
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 20 {
				p := &packet.Packet{Payload: []byte("x")}
				out, act, err := tx.Process(context.Background(), p)
				if err != nil || act != engine.Continue || string(out.Payload) != "ok:x" {
					t.Errorf("concurrent Process = (%v, %v, %v)", out, act, err)
					return
				}
			}
		})
	}
	wg.Wait()

	// Step budget exhaustion errors cleanly.
	slow, err := starlark.NewTransformer(starlark.Options{
		Code: `
def transform(pkt):
    total = 0
    for i in range(10000):
        total += i
    return CONTINUE
`,
		MaxSteps: 100,
	})
	if err != nil {
		t.Fatalf("NewTransformer slow: %v", err)
	}
	p := &packet.Packet{Payload: []byte("x")}
	if _, _, err := slow.Process(context.Background(), p); err == nil || !strings.Contains(err.Error(), "too many steps") {
		t.Fatalf("expected step limit error, got %v", err)
	}

	// Invalid return type errors cleanly.
	badRet, err := starlark.NewTransformer(starlark.Options{Code: `def transform(pkt): return 123`})
	if err != nil {
		t.Fatalf("NewTransformer badRet: %v", err)
	}
	if _, _, err := badRet.Process(context.Background(), p); err == nil || !strings.Contains(err.Error(), "invalid return type") {
		t.Fatalf("expected invalid return type error, got %v", err)
	}

	// Assigning a non-scalar/unconvertible value to a read-only attribute fails
	// with "is not writable" before attempting any value conversion.
	badAttr, err := starlark.NewTransformer(starlark.Options{Code: `
def transform(pkt):
    pkt.bogus = [1, 2, 3]
    return CONTINUE
`})
	if err != nil {
		t.Fatalf("NewTransformer badAttr: %v", err)
	}
	if _, _, err := badAttr.Process(context.Background(), p); err == nil || !strings.Contains(err.Error(), "is not writable") {
		t.Fatalf("expected not writable error, got %v", err)
	}
}

func TestStarlarkTransformDecodedHeaders(t *testing.T) {
	tx, err := starlark.NewTransformer(starlark.Options{
		Name: "hdrs",
		Code: `
def transform(pkt):
    if pkt.ip == None:
        pkt.set_meta("has_ip", False)
        return CONTINUE
    pkt.set_meta("ip_v", pkt.ip.version)
    pkt.set_meta("ip_ttl", pkt.ip.ttl)
    pkt.set_meta("ip_dscp", pkt.ip.dscp)
    pkt.set_meta("ip_ecn", pkt.ip.ecn)
    pkt.set_meta("ip_id", pkt.ip.id)
    pkt.set_meta("ip_flags_str", pkt.ip.flags_str)
    pkt.set_meta("ip_df", pkt.ip.has_flag("df"))
    pkt.set_meta("ip_frag", pkt.ip.is_fragment)
    if pkt.tcp != None:
        pkt.set_meta("tcp_seq", pkt.tcp.seq)
        pkt.set_meta("tcp_ack", pkt.tcp.ack)
        pkt.set_meta("tcp_mss", pkt.tcp.mss)
        pkt.set_meta("tcp_flags_str", pkt.tcp.flags_str)
        pkt.set_meta("tcp_syn_only", pkt.tcp.has_flag("syn") and not pkt.tcp.has_flag("ack"))
        pkt.set_meta("tcp_none", pkt.tcp.has_flag("none"))
    if pkt.icmp != None:
        pkt.set_meta("icmp_type", pkt.icmp.type)
        pkt.set_meta("icmp_code", pkt.icmp.code)
        pkt.set_meta("icmp_id", pkt.icmp.id)
        pkt.set_meta("icmp_seq", pkt.icmp.seq)
    return CONTINUE
`,
	})
	if err != nil {
		t.Fatalf("NewTransformer: %v", err)
	}

	// Absent headers expose None.
	plain := &packet.Packet{Proto: proto.UDP}
	if _, act, err := tx.Process(context.Background(), plain); err != nil || act != engine.Continue {
		t.Fatalf("Process plain: (%v, %v)", act, err)
	}
	if v, ok := plain.GetMeta("has_ip"); !ok || v != false {
		t.Fatalf("expected has_ip=false, got (%v, %v)", v, ok)
	}

	// IP + TCP headers.
	tcpPkt := &packet.Packet{
		Proto: proto.TCP,
		IP: &packet.IPHeader{
			Version: 4, TTL: 64, DSCP: 46, ECN: 1, ID: 99, Flags: packet.IPFlagDF, HeaderLen: 20,
		},
		TCP: &packet.TCPHeader{
			Seq: 1000, Ack: 2000, Window: 65535, MSS: 1460, DataOffset: 24, Flags: packet.TCPFlagSYN,
		},
	}
	if _, act, err := tx.Process(context.Background(), tcpPkt); err != nil || act != engine.Continue {
		t.Fatalf("Process tcpPkt: (%v, %v)", act, err)
	}
	for k, want := range map[string]any{
		"ip_v": 4, "ip_ttl": 64, "ip_dscp": 46, "ip_ecn": 1, "ip_id": 99,
		"ip_flags_str": "DF", "ip_df": true, "ip_frag": false,
		"tcp_seq": 1000, "tcp_ack": 2000, "tcp_mss": 1460,
		"tcp_flags_str": "SYN", "tcp_syn_only": true, "tcp_none": false,
	} {
		if got, ok := tcpPkt.GetMeta(k); !ok || got != want {
			t.Errorf("meta[%q] = (%v, %v); want %v", k, got, ok, want)
		}
	}

	// IP + ICMP headers.
	icmpPkt := &packet.Packet{
		Proto: proto.ICMP,
		IP:    &packet.IPHeader{Version: 4, TTL: 55, FragOffset: 2},
		ICMP:  &packet.ICMPHeader{Type: 8, Code: 0, ID: 42, Seq: 7},
	}
	if _, act, err := tx.Process(context.Background(), icmpPkt); err != nil || act != engine.Continue {
		t.Fatalf("Process icmpPkt: (%v, %v)", act, err)
	}
	for k, want := range map[string]any{
		"ip_frag": true, "icmp_type": 8, "icmp_code": 0, "icmp_id": 42, "icmp_seq": 7,
	} {
		if got, ok := icmpPkt.GetMeta(k); !ok || got != want {
			t.Errorf("meta[%q] = (%v, %v); want %v", k, got, ok, want)
		}
	}

	// Header attributes on pkt are read-only.
	roTx, err := starlark.NewTransformer(starlark.Options{
		Code: `def transform(pkt):
    pkt.ip = None
    return CONTINUE`,
	})
	if err != nil {
		t.Fatalf("NewTransformer roTx: %v", err)
	}
	if _, _, err := roTx.Process(context.Background(), tcpPkt); err == nil || !strings.Contains(err.Error(), "not writable") {
		t.Fatalf("expected not writable error, got %v", err)
	}
}

func TestStarlarkTransformFieldMutationsBuiltinsAndHeaders(t *testing.T) {
	tx, err := starlark.NewTransformer(starlark.Options{
		Name: "full-fields",
		Code: `
def transform(pkt):
    if not bool(pkt) or type(pkt) != "packet" or "packet(" not in str(pkt):
        fail("unexpected packet proxy metadata")
    if "src" not in dir(pkt) or "meta" not in dir(pkt):
        fail("missing packet attrs in dir")
    if pkt.meta["orig"] != "yes" or pkt.get_meta("missing", "def") != "def":
        fail("meta lookup mismatch")

    pkt.src = "10.1.2.3:4000"
    pkt.src_ip = "10.1.2.4"
    pkt.src_port = 4001
    pkt.dst = "10.9.8.7:5000"
    pkt.dst_ip = "10.9.8.8"
    pkt.dst_port = 5001
    pkt.proto = "tcp"
    pkt.proto = 17
    pkt.ingress_iface = "eth0"
    pkt.egress_iface = "eth2"
    pkt.name = "custom-pkt"
    pkt.payload = hex_decode("6869") + bytes([byte_at("!", -1)])
    pkt.size = 64

    if pkt.ingress_iface != "eth0" or pkt.egress_iface != "eth2" or pkt.name != "custom-pkt" or pkt.size != 64:
        fail("mutated scalar attrs did not persist")

    # Exercise remaining ip/tcp/icmp header view attrs and Starlark value methods.
    if pkt.ip != None:
        _ = (str(pkt.ip), bool(pkt.ip), dir(pkt.ip), pkt.ip.flags, pkt.ip.frag_offset, pkt.ip.header_len, pkt.ip.flow_label)
    if pkt.tcp != None:
        _ = (str(pkt.tcp), bool(pkt.tcp), dir(pkt.tcp), pkt.tcp.flags, pkt.tcp.window, pkt.tcp.checksum, pkt.tcp.urgent, pkt.tcp.data_offset)
        if not pkt.tcp.has_flag("none"):
            fail("expected tcp flags==0 to match none")
    if pkt.icmp != None:
        _ = (str(pkt.icmp), bool(pkt.icmp), dir(pkt.icmp), pkt.icmp.checksum)

    return CONTINUE
`,
	})
	if err != nil {
		t.Fatalf("NewTransformer: %v", err)
	}

	pkt := &packet.Packet{
		Proto:   proto.UDP,
		Meta:    map[string]any{"orig": "yes"},
		IP:      &packet.IPHeader{Version: 6, TTL: 64, HeaderLen: 40, FlowLabel: 7},
		TCP:     &packet.TCPHeader{Window: 1024, Checksum: 0x1234, Urgent: 1, DataOffset: 20},
		ICMP:    &packet.ICMPHeader{Type: 8, Code: 0, Checksum: 0x5678},
		Payload: []byte("old"),
	}

	if _, act, err := tx.Process(context.Background(), pkt); err != nil || act != engine.Continue {
		t.Fatalf("Process = (%v, %v); want (Continue, nil)", act, err)
	}
	if pkt.Src.String() != "10.1.2.4:4001" || pkt.Dst.String() != "10.9.8.8:5001" || pkt.Proto != proto.UDP {
		t.Fatalf("endpoints/proto = (%s -> %s, %v)", pkt.Src, pkt.Dst, pkt.Proto)
	}
	if string(pkt.Payload) != "hi!" || pkt.Size != 64 || pkt.Name != "custom-pkt" {
		t.Fatalf("payload=%q size=%d name=%q", pkt.Payload, pkt.Size, pkt.Name)
	}

	// Clearing endpoints and payload with "" / None works cleanly.
	clearTx, err := starlark.NewTransformer(starlark.Options{
		Code: `
def transform(pkt):
    pkt.src = ""
    pkt.dst_ip = ""
    pkt.payload = None
    return CONTINUE
`,
	})
	if err != nil {
		t.Fatalf("NewTransformer clearTx: %v", err)
	}
	if _, _, err := clearTx.Process(context.Background(), pkt); err != nil {
		t.Fatalf("clearTx Process: %v", err)
	}
	if pkt.Src.IsValid() || pkt.Dst.Addr().IsValid() || pkt.Payload != nil {
		t.Fatalf("expected cleared fields, got src=%v dst=%v payload=%v", pkt.Src, pkt.Dst, pkt.Payload)
	}

	// Nil packet returns an error.
	if _, act, err := tx.Process(context.Background(), nil); err == nil || act != engine.Drop {
		t.Fatalf("Process(nil) = (%v, %v); want (Drop, error)", act, err)
	}

	// Invalid mutations and builtin errors fail cleanly.
	errScripts := []struct {
		name string
		code string
	}{
		{"bad_src", `def transform(pkt): pkt.src = "not-an-addr"`},
		{"bad_src_type", `def transform(pkt): pkt.src = 123`},
		{"bad_src_ip", `def transform(pkt): pkt.src_ip = "not-an-ip"`},
		{"bad_src_ip_type", `def transform(pkt): pkt.src_ip = 123`},
		{"bad_dst_port", `def transform(pkt): pkt.dst_port = 70000`},
		{"bad_proto", `def transform(pkt): pkt.proto = "bogus"`},
		{"bad_payload_type", `def transform(pkt): pkt.payload = 123`},
		{"oversized_payload", `def transform(pkt): pkt.payload = "a" * (16 * 1024 * 1024 + 1)`},
		{"bad_size", `def transform(pkt): pkt.size = -1`},
		{"bad_name_type", `def transform(pkt): pkt.name = 123`},
		{"empty_meta_key", `def transform(pkt): pkt.set_meta("", 1)`},
		{"frozen_meta_dict", `def transform(pkt): pkt.meta["x"] = 1`},
		{"unhashable_pkt", `def transform(pkt): _ = {pkt: 1}`},
		{"unknown_pkt_attr", `def transform(pkt): _ = pkt.nope`},
		{"bad_hex_decode", `def transform(pkt): _ = hex_decode("zz")`},
		{"bad_byte_at_oob", `def transform(pkt): _ = byte_at("a", 5)`},
		{"bad_bytes_range", `def transform(pkt): _ = bytes([256])`},
		{"bad_bytes_type", `def transform(pkt): _ = bytes(["a"])`},
		{"bad_ip_flag", `def transform(pkt): _ = pkt.ip.has_flag("bogus")`},
		{"unknown_ip_attr", `def transform(pkt): _ = pkt.ip.nope`},
		{"unknown_tcp_attr", `def transform(pkt): _ = pkt.tcp.nope`},
		{"unknown_icmp_attr", `def transform(pkt): _ = pkt.icmp.nope`},
	}
	for _, tc := range errScripts {
		t.Run(tc.name, func(t *testing.T) {
			etx, err := starlark.NewTransformer(starlark.Options{Code: tc.code})
			if err != nil {
				t.Fatalf("compile %s: %v", tc.name, err)
			}
			p := &packet.Packet{
				IP:   &packet.IPHeader{Version: 4},
				TCP:  &packet.TCPHeader{},
				ICMP: &packet.ICMPHeader{},
				Meta: map[string]any{"k": "v"},
			}
			if _, _, err := etx.Process(context.Background(), p); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestPacketMetaCacheInvalidatesOnMutation(t *testing.T) {
	tx, err := starlark.NewTransformer(starlark.Options{
		Name: "meta-cache",
		Code: `
def transform(pkt):
    if pkt.meta.get("a") != 1:
        return DROP
    pkt.set_meta("b", 2)
    if pkt.meta.get("b") != 2:
        return DROP
    pkt.del_meta("a")
    if "a" in pkt.meta:
        return DROP
    return CONTINUE
`,
	})
	if err != nil {
		t.Fatalf("NewTransformer: %v", err)
	}
	for range 3 {
		pkt := &packet.Packet{Meta: map[string]any{"a": 1}}
		_, act, err := tx.Process(context.Background(), pkt)
		if err != nil || act != engine.Continue {
			t.Fatalf("Process = (%v, %v); want (Continue, nil)", act, err)
		}
		if v, ok := pkt.GetMeta("b"); !ok || v != 2 {
			t.Fatalf("pkt.GetMeta(b) = (%v, %v); want (2, true)", v, ok)
		}
		if _, ok := pkt.GetMeta("a"); ok {
			t.Fatal("expected key a to be deleted")
		}
	}
}

func BenchmarkStarlarkTransformProcess(b *testing.B) {
	tx, err := starlark.NewTransformer(starlark.Options{
		Name: "bench",
		Code: `
def transform(pkt):
    if pkt.dst_port == 9999:
        return DROP
    return CONTINUE
`,
	})
	if err != nil {
		b.Fatalf("NewTransformer: %v", err)
	}
	ctx := context.Background()
	pkt := &packet.Packet{
		Proto:   proto.UDP,
		Src:     netip.MustParseAddrPort("10.0.0.1:1234"),
		Dst:     netip.MustParseAddrPort("10.0.0.2:80"),
		Payload: []byte("hello"),
	}

	b.ReportAllocs()
	for b.Loop() {
		if _, _, err := tx.Process(ctx, pkt); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkStarlarkTransformProcessCancelableParallel(b *testing.B) {
	tx, err := starlark.NewTransformer(starlark.Options{
		Name: "bench-parallel",
		Code: `
def transform(pkt):
    if pkt.dst_port == 9999:
        return DROP
    return CONTINUE
`,
	})
	if err != nil {
		b.Fatalf("NewTransformer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		pkt := &packet.Packet{
			Proto:   proto.UDP,
			Src:     netip.MustParseAddrPort("10.0.0.1:1234"),
			Dst:     netip.MustParseAddrPort("10.0.0.2:80"),
			Payload: []byte("hello"),
		}
		for pb.Next() {
			if _, _, err := tx.Process(ctx, pkt); err != nil {
				b.Error(err)
				return
			}
		}
	})
}
