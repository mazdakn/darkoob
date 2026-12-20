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
	tx, err := starlarktx.New(starlarktx.Config{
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
		t.Fatalf("New: %v", err)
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
		Meta: map[string]any{
			packet.MetaCaptureRaw: []byte{0x45, 0x00},
			"drop_me":             "bye",
		},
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

	dropPkt := &packet.Packet{
		Src:     netip.MustParseAddrPort("10.0.0.1:1234"),
		Payload: []byte("please DROP"),
	}
	out, act, err = tx.Process(context.Background(), dropPkt)
	if err != nil || act != module.Drop || out != nil {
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

	tx, err := starlarktx.New(starlarktx.Config{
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
		t.Fatalf("New: %v", err)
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
    return CONTINUE
`
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}

	tx, err := starlarktx.New(starlarktx.Config{
		File:     path,
		Entry:    "run_pkt",
		MaxSteps: 50_000,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 20 {
				p := &packet.Packet{Payload: []byte("x")}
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
	slow, err := starlarktx.New(starlarktx.Config{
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
		t.Fatalf("New slow: %v", err)
	}
	p := &packet.Packet{Payload: []byte("x")}
	if _, _, err := slow.Process(context.Background(), p); err == nil || !strings.Contains(err.Error(), "too many steps") {
		t.Fatalf("expected step limit error, got %v", err)
	}

	// Invalid return type errors cleanly.
	badRet, err := starlarktx.New(starlarktx.Config{Code: `def transform(pkt): return 123`})
	if err != nil {
		t.Fatalf("New badRet: %v", err)
	}
	if _, _, err := badRet.Process(context.Background(), p); err == nil || !strings.Contains(err.Error(), "invalid return type") {
		t.Fatalf("expected invalid return type error, got %v", err)
	}

	// Assigning a non-scalar/unconvertible value to a read-only attribute fails
	// with "is not writable" before attempting any value conversion.
	badAttr, err := starlarktx.New(starlarktx.Config{Code: `
def transform(pkt):
    pkt.bogus = [1, 2, 3]
    return CONTINUE
`})
	if err != nil {
		t.Fatalf("New badAttr: %v", err)
	}
	if _, _, err := badAttr.Process(context.Background(), p); err == nil || !strings.Contains(err.Error(), "is not writable") {
		t.Fatalf("expected not writable error, got %v", err)
	}
}

func BenchmarkStarlarkTransformProcess(b *testing.B) {
	tx, err := starlarktx.New(starlarktx.Config{
		Name: "bench",
		Code: `
def transform(pkt):
    if pkt.dst_port == 9999:
        return DROP
    return CONTINUE
`,
	})
	if err != nil {
		b.Fatalf("New: %v", err)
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
