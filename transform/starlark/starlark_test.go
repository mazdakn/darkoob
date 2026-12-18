package starlark_test

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/mazdakn/darkoob/flow"
	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
	starlarktx "github.com/mazdakn/darkoob/transform/starlark"
)

func TestStarlarkTransformMutateDropAndMeta(t *testing.T) {
	tx, err := starlarktx.New(
		starlarktx.WithName("rewrite"),
		starlarktx.WithCode(`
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
`),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if tx.Name() != "rewrite" {
		t.Fatalf("Name() = %q; want rewrite", tx.Name())
	}

	// Surviving packet is mutated in place and capture.raw is invalidated.
	pkt, err := packet.New(
		packet.WithProto(proto.UDP),
		packet.WithSrcAddrPort("10.0.0.1:1234"),
		packet.WithDstAddrPort("10.0.0.2:80"),
		packet.WithPayload([]byte("hi")),
		packet.WithSize(30),
		packet.WithMeta(packet.MetaCaptureRaw, []byte{0x45, 0x00}),
		packet.WithMeta("drop_me", "bye"),
	)
	if err != nil {
		t.Fatalf("packet.New: %v", err)
	}

	out, act, err := tx.Process(context.Background(), pkt)
	if err != nil || act != module.Continue || out != pkt {
		t.Fatalf("Process = (%v, %v, %v); want (pkt, Continue, nil)", out, act, err)
	}
	if string(out.Payload) != "68:hi" {
		t.Fatalf("Payload = %q; want 68:hi", out.Payload)
	}
	if out.Dst.Port() != 9999 || out.EgressIface != "eth1" {
		t.Fatalf("Dst=%v EgressIface=%q", out.Dst, out.EgressIface)
	}
	if _, ok := out.GetMeta(packet.MetaCaptureRaw); ok {
		t.Fatal("expected capture.raw to be invalidated after wire mutation")
	}
	if v, ok := out.GetMeta("tag"); !ok || v != "checked" {
		t.Fatalf("meta[tag] = (%v, %v); want checked", v, ok)
	}
	if _, ok := out.GetMeta("drop_me"); ok {
		t.Fatal("expected drop_me meta to be deleted")
	}

	// Dropped packet returns Drop.
	dropPkt, _ := packet.New(
		packet.WithSrcAddrPort("10.0.0.1:1234"),
		packet.WithPayload([]byte("please DROP")),
	)
	out, act, err = tx.Process(context.Background(), dropPkt)
	if err != nil || act != module.Drop || out != nil {
		t.Fatalf("DROP Process = (%v, %v, %v); want (nil, Drop, nil)", out, act, err)
	}
}

func TestStarlarkTransformFlowAccess(t *testing.T) {
	tbl, err := flow.NewTable()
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

	tx, err := starlarktx.New(
		starlarktx.WithName("flow-tx"),
		starlarktx.WithCode(`
def transform(pkt):
    if not pkt.flow:
        return DROP
    tier = pkt.flow.get_meta("tier", "none")
    pkt.flow.set_meta("seen", tier + ":" + pkt.flow.direction + ":" + pkt.flow.state)
    pkt.payload = tier + ":" + pkt.payload
    return None
`),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	pkt, _ := packet.New(
		packet.WithProto(proto.UDP),
		packet.WithSrcAddrPort("10.0.0.1:4000"),
		packet.WithDstAddrPort("10.0.0.2:8000"),
		packet.WithPayload([]byte("hello")),
		packet.WithFlow(f, dir),
	)
	out, act, err := tx.Process(context.Background(), pkt)
	if err != nil || act != module.Continue {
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
    return ALLOW
`
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}

	tx, err := starlarktx.New(
		starlarktx.WithFile(path),
		starlarktx.WithEntry("run_pkt"),
		starlarktx.WithMaxSteps(50_000),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 20 {
				p, _ := packet.New(packet.WithPayload([]byte("x")))
				out, act, err := tx.Process(context.Background(), p)
				if err != nil || act != module.Continue || string(out.Payload) != "ok:x" {
					t.Errorf("concurrent Process = (%v, %v, %v)", out, act, err)
					return
				}
			}
		})
	}
	wg.Wait()

	// Step budget exhaustion errors cleanly.
	slow, err := starlarktx.New(
		starlarktx.WithCode(`
def transform(pkt):
    total = 0
    for i in range(10000):
        total += i
    return CONTINUE
`),
		starlarktx.WithMaxSteps(100),
	)
	if err != nil {
		t.Fatalf("New slow: %v", err)
	}
	p, _ := packet.New(packet.WithPayload([]byte("x")))
	if _, _, err := slow.Process(context.Background(), p); err == nil || !strings.Contains(err.Error(), "too many steps") {
		t.Fatalf("expected step limit error, got %v", err)
	}

	// Invalid return type errors cleanly.
	badRet, err := starlarktx.New(starlarktx.WithCode(`def transform(pkt): return 123`))
	if err != nil {
		t.Fatalf("New badRet: %v", err)
	}
	if _, _, err := badRet.Process(context.Background(), p); err == nil || !strings.Contains(err.Error(), "invalid return type") {
		t.Fatalf("expected invalid return type error, got %v", err)
	}
}
