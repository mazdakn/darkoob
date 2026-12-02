package starlark_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
	starlarktx "github.com/mazdakn/darkoob/transform/starlark"
)

func TestTransformerMutateAllFields(t *testing.T) {
	code := `
def process(pkt):
    if pkt.src != "10.0.0.1:1234" or pkt.src_ip != "10.0.0.1" or pkt.src_port != 1234:
        fail("unexpected src: " + pkt.src)
    if pkt.dst != "10.0.0.2:9000" or pkt.dst_ip != "10.0.0.2" or pkt.dst_port != 9000:
        fail("unexpected dst: " + pkt.dst)
    if pkt.proto != "udp":
        fail("unexpected proto: " + pkt.proto)

    pkt.src_ip = "192.168.1.10"
    pkt.src_port = 5555
    pkt.dst = "192.168.1.20:8080"
    pkt.proto = "tcp"
    pkt.ingress_iface = "eth0"
    pkt.egress_iface = "eth1"
    pkt.name = "rewritten"
    pkt.payload = "v2:" + pkt.payload
    pkt.set_meta("tag", "modified")
    pkt.set_meta("count", 42)
    pkt.set_meta("temp", True)
    pkt.del_meta("temp")

    if pkt.get_meta("tag") != "modified" or pkt.get_meta("missing", "fallback") != "fallback":
        fail("meta mismatch")

    return CONTINUE
`
	tx, err := starlarktx.New(
		starlarktx.WithName("mutator"),
		starlarktx.WithCode(code),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if tx.Name() != "mutator" {
		t.Fatalf("Name() = %q; want mutator", tx.Name())
	}

	pkt, err := packet.New(
		packet.WithSrcAddrPort("10.0.0.1:1234"),
		packet.WithDstAddrPort("10.0.0.2:9000"),
		packet.WithProto(proto.UDP),
		packet.WithPayload([]byte("hello")),
		packet.WithSize(5),
	)
	if err != nil {
		t.Fatalf("packet.New: %v", err)
	}

	out, act, err := tx.Process(context.Background(), pkt)
	if err != nil {
		t.Fatalf("Process: %v", err)
	}
	if act != module.Continue || out == nil {
		t.Fatalf("got (%v, %v); want (non-nil, Continue)", out, act)
	}
	if out.Src.String() != "192.168.1.10:5555" {
		t.Errorf("Src = %s; want 192.168.1.10:5555", out.Src)
	}
	if out.Dst.String() != "192.168.1.20:8080" {
		t.Errorf("Dst = %s; want 192.168.1.20:8080", out.Dst)
	}
	if out.Proto != proto.TCP {
		t.Errorf("Proto = %v; want tcp", out.Proto)
	}
	if string(out.Payload) != "v2:hello" || out.Size != 8 {
		t.Errorf("Payload=%q Size=%d; want v2:hello, 8", out.Payload, out.Size)
	}
	if out.IngressIface != "eth0" || out.EgressIface != "eth1" || out.Name != "rewritten" {
		t.Errorf("unexpected metadata fields: %+v", out)
	}
	if v, ok := out.GetMeta("tag"); !ok || v != "modified" {
		t.Errorf("meta tag = (%v, %v); want modified", v, ok)
	}
	if v, ok := out.GetMeta("count"); !ok || v != 42 {
		t.Errorf("meta count = (%v, %v); want 42", v, ok)
	}
	if _, ok := out.GetMeta("temp"); ok {
		t.Errorf("expected deleted meta key 'temp' to be absent")
	}
}

func TestTransformerBinaryHelpersAndSwap(t *testing.T) {
	code := `
def process(pkt):
    if byte_at(pkt.payload, 0) == 0xde and hex_encode(pkt.payload) == "deadbeef":
        pkt.payload = bytes([0xca, 0xfe]) + hex_decode("babe")
        pkt.swap_endpoints()
        return pkt
    return DROP
`
	tx, err := starlarktx.New(starlarktx.WithCode(code))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	pkt, _ := packet.New(
		packet.WithSrcAddrPort("127.0.0.1:1000"),
		packet.WithDstAddrPort("127.0.0.1:2000"),
		packet.WithPayload([]byte{0xde, 0xad, 0xbe, 0xef}),
	)

	out, act, err := tx.Process(context.Background(), pkt)
	if err != nil {
		t.Fatalf("Process: %v", err)
	}
	if act != module.Continue {
		t.Fatalf("action = %v; want Continue", act)
	}
	if !bytes.Equal(out.Payload, []byte{0xca, 0xfe, 0xba, 0xbe}) {
		t.Errorf("payload = %x; want cafebabe", out.Payload)
	}
	if out.Src.String() != "127.0.0.1:2000" || out.Dst.String() != "127.0.0.1:1000" {
		t.Errorf("endpoints not swapped: src=%s dst=%s", out.Src, out.Dst)
	}
}

func TestTransformerReturnValuesAndErrors(t *testing.T) {
	cases := []struct {
		name    string
		code    string
		wantAct module.Action
		wantErr bool
	}{
		{"drop constant", `def process(pkt): return DROP`, module.Drop, false},
		{"false drops", `def process(pkt): return False`, module.Drop, false},
		{"continue constant", `def process(pkt): return CONTINUE`, module.Continue, false},
		{"true continues", `def process(pkt): return True`, module.Continue, false},
		{"none continues", `def process(pkt): pkt.name = "x"`, module.Continue, false},
		{"invalid return", `def process(pkt): return 123`, module.Drop, true},
		{"invalid ip", `def process(pkt): pkt.dst_ip = "not-an-ip"`, module.Drop, true},
		{"invalid port", `def process(pkt): pkt.dst_port = 70000`, module.Drop, true},
		{"invalid proto", `def process(pkt): pkt.proto = "bogus"`, module.Drop, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := starlarktx.New(starlarktx.WithCode(tc.code))
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			pkt, _ := packet.New(packet.WithPayload([]byte("x")))
			_, act, err := tx.Process(context.Background(), pkt)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if act != tc.wantAct {
				t.Fatalf("action = %v; want %v", act, tc.wantAct)
			}
		})
	}
}

func TestTransformerFileEntryStepLimitAndConcurrency(t *testing.T) {
	dir := t.TempDir()
	scriptPath := filepath.Join(dir, "rewrite.star")
	script := `
PREFIX = "tx:"

def handle(pkt):
    pkt.payload = PREFIX + pkt.payload
    return CONTINUE
`
	if err := os.WriteFile(scriptPath, []byte(script), 0o600); err != nil {
		t.Fatalf("write script: %v", err)
	}

	tx, err := starlarktx.New(
		starlarktx.WithName("file-tx"),
		starlarktx.WithFile(scriptPath),
		starlarktx.WithEntry("handle"),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Concurrent stress test under -race.
	var wg sync.WaitGroup
	for g := range 16 {
		id := g
		wg.Go(func() {
			for i := range 50 {
				msg := fmt.Sprintf("g%d-%d", id, i)
				pkt, _ := packet.New(packet.WithPayload([]byte(msg)))
				out, act, err := tx.Process(context.Background(), pkt)
				if err != nil {
					t.Errorf("Process(%s): %v", msg, err)
					return
				}
				if act != module.Continue || string(out.Payload) != "tx:"+msg {
					t.Errorf("got (%v, %q); want (Continue, %q)", act, out.Payload, "tx:"+msg)
					return
				}
			}
		})
	}
	wg.Wait()

	// Step limit check.
	slow, err := starlarktx.New(
		starlarktx.WithCode(`
def process(pkt):
    x = 0
    for i in range(1000):
        x += i
    return CONTINUE
`),
		starlarktx.WithMaxSteps(50),
	)
	if err != nil {
		t.Fatalf("New slow: %v", err)
	}
	pkt, _ := packet.New(packet.WithPayload([]byte("hi")))
	if _, _, err := slow.Process(context.Background(), pkt); err == nil || !strings.Contains(err.Error(), "too many steps") {
		t.Fatalf("expected step limit error, got %v", err)
	}

	// Nil packet and canceled context checks.
	if _, _, err := tx.Process(context.Background(), nil); err == nil {
		t.Fatal("expected error for nil packet")
	}
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := tx.Process(canceledCtx, pkt); err == nil {
		t.Fatal("expected error for canceled context")
	}
}

func TestTransformerNewValidationErrors(t *testing.T) {
	if _, err := starlarktx.New(); err == nil {
		t.Fatal("expected error when neither code nor file is set")
	}
	if _, err := starlarktx.New(starlarktx.WithCode("x = 1"), starlarktx.WithFile("a.star")); err == nil {
		t.Fatal("expected error when both code and file are set")
	}
	if _, err := starlarktx.New(starlarktx.WithCode("x = 1")); err == nil || !strings.Contains(err.Error(), "not defined") {
		t.Fatalf("expected missing entry error, got %v", err)
	}
	if _, err := starlarktx.New(starlarktx.WithCode("process = 42")); err == nil || !strings.Contains(err.Error(), "expected callable") {
		t.Fatalf("expected non-callable entry error, got %v", err)
	}
}

func BenchmarkStarlarkProcess(b *testing.B) {
	tx, err := starlarktx.New(starlarktx.WithCode(`
def process(pkt):
    if pkt.payload.startswith("X"):
        return DROP
    pkt.payload = pkt.payload.upper()
    return CONTINUE
`))
	if err != nil {
		b.Fatalf("New: %v", err)
	}

	ctx := context.Background()
	payload := []byte("hello darkoob starlark benchmark payload")

	b.ResetTimer()
	for range b.N {
		pkt := &packet.Packet{Payload: payload, Size: uint32(len(payload))}
		if _, _, err := tx.Process(ctx, pkt); err != nil {
			b.Fatalf("Process: %v", err)
		}
	}
}
