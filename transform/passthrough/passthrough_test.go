package passthrough_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/flow"
	"github.com/mazdakn/darkoob/hook"
	starlarkhook "github.com/mazdakn/darkoob/hook/starlark"
	"github.com/mazdakn/darkoob/internal/netutil"
	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
	"github.com/mazdakn/darkoob/transform/passthrough"
)

type funcHook struct {
	name string
	fn   func(context.Context, *hook.Context) (hook.Action, error)
}

func (f *funcHook) Name() string { return f.name }
func (f *funcHook) Run(ctx context.Context, hctx *hook.Context) (hook.Action, error) {
	if f.fn == nil {
		return hook.Allow, nil
	}
	return f.fn(ctx, hctx)
}

func newTestHook(name string, fn func(context.Context, *hook.Context) (hook.Action, error)) hook.Hook {
	return &funcHook{name: name, fn: fn}
}

func TestPassthroughNoHooks(t *testing.T) {
	tx, err := passthrough.New(passthrough.WithName("wire"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = tx.Close() }()

	if tx.Name() != "wire" {
		t.Fatalf("Name() = %q; want wire", tx.Name())
	}

	pkt, _ := packet.New(
		packet.WithSrcAddrPort("10.0.0.1:1000"),
		packet.WithDstAddrPort("10.0.0.2:2000"),
		packet.WithProto(proto.UDP),
		packet.WithPayload([]byte("unchanged")),
		packet.WithSize(9),
	)
	out, act, err := tx.Process(context.Background(), pkt)
	if err != nil {
		t.Fatalf("Process: %v", err)
	}
	if act != module.Continue || out != pkt || string(out.Payload) != "unchanged" {
		t.Fatalf("got (%v, %v, %q); want unchanged Continue", out, act, out.Payload)
	}
}

func TestPassthroughChainedStarlarkHooks(t *testing.T) {
	starHook, err := starlarkhook.New(
		starlarkhook.WithName("star-pkt"),
		starlarkhook.WithCode(`
def hook(ctx):
    if ctx.event != "packet" or ctx.module != "bridge":
        return DENY
    if ctx.payload.startswith("DROP"):
        return DENY
    tag = ctx.get_meta("in_tag", "none")
    ctx.payload = tag + ":" + ctx.payload
    src, dst = ctx.src, ctx.dst
    ctx.src = dst
    ctx.dst = src
    ctx.set_meta("star", "ok")
    return ALLOW
`),
	)
	if err != nil {
		t.Fatalf("starlarkhook.New: %v", err)
	}

	secondHook, err := starlarkhook.New(
		starlarkhook.WithName("second-pkt"),
		starlarkhook.WithCode(`
def hook(ctx):
    if ctx.payload.startswith("!"):
        return DENY
    ctx.payload = ctx.payload + "!"
    ctx.dst_port = 9090
    ctx.set_meta("second", "ok")
    return ALLOW
`),
	)
	if err != nil {
		t.Fatalf("starlarkhook.New second: %v", err)
	}

	tx, err := passthrough.New(
		passthrough.WithName("bridge"),
		passthrough.WithHook(passthrough.EventPacket, starHook),
		passthrough.WithHook(passthrough.EventPacket, secondHook),
	)
	if err != nil {
		t.Fatalf("passthrough.New: %v", err)
	}
	defer func() { _ = tx.Close() }()

	// Allowed packet passes through both Starlark hooks.
	pkt, _ := packet.New(
		packet.WithSrcAddrPort("10.0.0.1:1111"),
		packet.WithDstAddrPort("10.0.0.2:2222"),
		packet.WithProto(proto.UDP),
		packet.WithPayload([]byte("hello")),
		packet.WithSize(5),
	)
	pkt.SetMeta("in_tag", "vip")

	out, act, err := tx.Process(context.Background(), pkt)
	if err != nil {
		t.Fatalf("Process allowed: %v", err)
	}
	if act != module.Continue {
		t.Fatalf("act = %v; want Continue", act)
	}
	if string(out.Payload) != "vip:hello!" || out.Size != 10 {
		t.Errorf("Payload=%q Size=%d; want vip:hello!, 10", out.Payload, out.Size)
	}
	if out.Src.String() != "10.0.0.2:2222" {
		t.Errorf("Src = %s; want 10.0.0.2:2222", out.Src)
	}
	if out.Dst.String() != "10.0.0.1:9090" {
		t.Errorf("Dst = %s; want 10.0.0.1:9090", out.Dst)
	}
	if v, _ := out.GetMeta("star"); v != "ok" {
		t.Errorf("meta[star] = %v; want ok", v)
	}
	if v, _ := out.GetMeta("second"); v != "ok" {
		t.Errorf("meta[second] = %v; want ok", v)
	}

	// Dropped by first hook.
	drop1, _ := packet.New(packet.WithPayload([]byte("DROP-me")))
	out, act, err = tx.Process(context.Background(), drop1)
	if err != nil || act != module.Drop || out != nil {
		t.Fatalf("first hook drop = (%v, %v, %v); want (nil, Drop, nil)", out, act, err)
	}

	// Dropped by second hook (in_tag starts with '!').
	drop2, _ := packet.New(
		packet.WithSrcAddrPort("10.0.0.1:1111"),
		packet.WithDstAddrPort("10.0.0.2:2222"),
		packet.WithPayload([]byte("hi")),
	)
	drop2.SetMeta("in_tag", "!ban")
	out, act, err = tx.Process(context.Background(), drop2)
	if err != nil || act != module.Drop || out != nil {
		t.Fatalf("second hook drop = (%v, %v, %v); want (nil, Drop, nil)", out, act, err)
	}
}

func TestPassthroughValidationAndConcurrency(t *testing.T) {
	if _, err := passthrough.New(passthrough.WithName("")); err == nil {
		t.Fatal("expected error for empty name")
	}
	if _, err := passthrough.New(passthrough.WithHook("unknown", newTestHook("h", nil))); err == nil {
		t.Fatal("expected error for unsupported event")
	}

	sh, err := starlarkhook.New(
		starlarkhook.WithCode(`
def hook(ctx):
    ctx.payload = "ok:" + ctx.payload
    return ALLOW
`),
	)
	if err != nil {
		t.Fatalf("starlarkhook.New: %v", err)
	}
	tx, err := passthrough.New(passthrough.WithHook(passthrough.EventPacket, sh))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = tx.Close() }()

	if _, _, err := tx.Process(context.Background(), nil); err == nil {
		t.Fatal("expected error for nil packet")
	}

	var wg sync.WaitGroup
	for g := range 8 {
		id := g
		wg.Go(func() {
			for i := range 30 {
				raw := fmt.Sprintf("m-%d-%d", id, i)
				pkt, _ := packet.New(packet.WithPayload([]byte(raw)))
				out, act, err := tx.Process(context.Background(), pkt)
				if err != nil || act != module.Continue || string(out.Payload) != "ok:"+raw {
					t.Errorf("got (%v, %v, %v)", out, act, err)
					return
				}
			}
		})
	}
	wg.Wait()
}

func TestPassthroughUnknownFieldAndEmptyEndpoints(t *testing.T) {
	// Unknown field write must fail loudly rather than being silently ignored.
	badHook, err := starlarkhook.New(
		starlarkhook.WithCode(`
def hook(ctx):
    ctx.paylaod = "typo"
    return ALLOW
`),
	)
	if err != nil {
		t.Fatalf("starlarkhook.New: %v", err)
	}
	txBad, err := passthrough.New(passthrough.WithHook(passthrough.EventPacket, badHook))
	if err != nil {
		t.Fatalf("passthrough.New: %v", err)
	}
	defer func() { _ = txBad.Close() }()

	pkt, _ := packet.New(packet.WithPayload([]byte("hi")))
	if _, act, err := txBad.Process(context.Background(), pkt); !errors.Is(err, hook.ErrCapabilityDenied) || act != module.Drop {
		t.Fatalf("unknown field = (%v, %v); want (Drop, ErrCapabilityDenied)", act, err)
	}

	// Clearing or swapping empty src/dst endpoints must succeed.
	swapHook, err := starlarkhook.New(
		starlarkhook.WithCode(`
def hook(ctx):
    src, dst = ctx.src, ctx.dst
    ctx.src = dst
    ctx.dst = src
    return ALLOW
`),
	)
	if err != nil {
		t.Fatalf("starlarkhook.New swap: %v", err)
	}
	txSwap, err := passthrough.New(passthrough.WithHook(passthrough.EventPacket, swapHook))
	if err != nil {
		t.Fatalf("passthrough.New swap: %v", err)
	}
	defer func() { _ = txSwap.Close() }()

	oneSided, _ := packet.New(packet.WithSrcAddrPort("10.0.0.1:1234"))
	out, act, err := txSwap.Process(context.Background(), oneSided)
	if err != nil || act != module.Continue {
		t.Fatalf("swap with empty dst = (%v, %v); want (Continue, nil)", act, err)
	}
	if out.Src.IsValid() {
		t.Errorf("out.Src = %v; want invalid (empty)", out.Src)
	}
	if out.Dst.String() != "10.0.0.1:1234" {
		t.Errorf("out.Dst = %v; want 10.0.0.1:1234", out.Dst)
	}
}

func TestPassthroughAllFieldMutationsAndValidationErrors(t *testing.T) {
	mutateAll, err := starlarkhook.New(
		starlarkhook.WithName("mutate-all"),
		starlarkhook.WithCode(`
def hook(ctx):
    ctx.src_ip = "192.0.2.1"
    ctx.src_port = 4000
    ctx.dst_ip = "198.51.100.2"
    ctx.dst_port = 5000
    ctx.proto = "tcp"
    ctx.ingress_iface = "eth0"
    ctx.egress_iface = "eth1"
    ctx.name = "rewritten"
    ctx.payload = "abcde"
    ctx.size = 64
    return ALLOW
`),
	)
	if err != nil {
		t.Fatalf("starlarkhook.New: %v", err)
	}
	tx, err := passthrough.New(passthrough.WithHook(passthrough.EventPacket, mutateAll))
	if err != nil {
		t.Fatalf("passthrough.New: %v", err)
	}
	defer func() { _ = tx.Close() }()

	pkt, _ := packet.New(packet.WithProto(proto.UDP))
	out, act, err := tx.Process(context.Background(), pkt)
	if err != nil || act != module.Continue {
		t.Fatalf("Process = (%v, %v); want (Continue, nil)", act, err)
	}
	if out.Src.String() != "192.0.2.1:4000" || out.Dst.String() != "198.51.100.2:5000" {
		t.Errorf("endpoints = (%s, %s)", out.Src, out.Dst)
	}
	if out.Proto != proto.TCP || out.IngressIface != "eth0" || out.EgressIface != "eth1" || out.Name != "rewritten" {
		t.Errorf("metadata = (proto=%v, in=%q, out=%q, name=%q)", out.Proto, out.IngressIface, out.EgressIface, out.Name)
	}
	if string(out.Payload) != "abcde" || out.Size != 64 {
		t.Errorf("payload=%q size=%d; want abcde, 64", out.Payload, out.Size)
	}

	// Numeric proto + clearing src_ip/dst_ip.
	numProto, _ := starlarkhook.New(starlarkhook.WithCode(`
def hook(ctx):
    ctx.proto = 17
    ctx.src_ip = ""
    ctx.dst_ip = ""
    return ALLOW
`))
	txNum, _ := passthrough.New(passthrough.WithHook(passthrough.EventPacket, numProto))
	defer func() { _ = txNum.Close() }()
	out, act, err = txNum.Process(context.Background(), out)
	if err != nil || act != module.Continue || out.Proto != proto.UDP || out.Src.Addr().IsValid() || out.Dst.Addr().IsValid() {
		t.Fatalf("numProto/clear IP = (%v, %v, proto=%v, src=%v, dst=%v)", act, err, out.Proto, out.Src, out.Dst)
	}

	// Invalid field values must return errors and Drop.
	badCases := []struct {
		name string
		code string
	}{
		{"bad src", `def hook(ctx): ctx.src = "not-an-addr"`},
		{"bad src_ip", `def hook(ctx): ctx.src_ip = "not-an-ip"`},
		{"bad src_port", `def hook(ctx): ctx.src_port = 70000`},
		{"bad dst", `def hook(ctx): ctx.dst = "bad"`},
		{"bad dst_ip", `def hook(ctx): ctx.dst_ip = "bad"`},
		{"bad dst_port", `def hook(ctx): ctx.dst_port = -1`},
		{"bad proto str", `def hook(ctx): ctx.proto = "nope"`},
		{"bad proto int", `def hook(ctx): ctx.proto = 999`},
		{"bad size", `def hook(ctx): ctx.size = -5`},
		{"bad payload type", `def hook(ctx): ctx.payload = 123`},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			h, err := starlarkhook.New(starlarkhook.WithCode(tc.code))
			if err != nil {
				t.Fatalf("starlarkhook.New: %v", err)
			}
			txBad, err := passthrough.New(passthrough.WithHook(passthrough.EventPacket, h))
			if err != nil {
				t.Fatalf("passthrough.New: %v", err)
			}
			defer func() { _ = txBad.Close() }()
			p, _ := packet.New(packet.WithPayload([]byte("x")))
			if _, act, err := txBad.Process(context.Background(), p); err == nil || act != module.Drop {
				t.Fatalf("%s = (%v, %v); want (Drop, error)", tc.name, act, err)
			}
		})
	}
}

func TestPassthroughInvalidatesStaleCaptureRawOnWireMutation(t *testing.T) {
	origRaw, err := netutil.SynthesizeRawUDP(
		netip.MustParseAddrPort("10.1.0.1:1111"),
		netip.MustParseAddrPort("10.1.0.2:2222"),
		[]byte("original"),
	)
	if err != nil {
		t.Fatalf("SynthesizeRawUDP: %v", err)
	}

	t.Run("mutating payload or port invalidates MetaCaptureRaw and ExtractRawIP resynthesizes", func(t *testing.T) {
		h, err := starlarkhook.New(starlarkhook.WithCode(`
def hook(ctx):
    ctx.payload = "rewritten"
    ctx.dst_port = 9999
    return ALLOW
`))
		if err != nil {
			t.Fatalf("starlarkhook.New: %v", err)
		}
		tx, err := passthrough.New(passthrough.WithHook(passthrough.EventPacket, h))
		if err != nil {
			t.Fatalf("passthrough.New: %v", err)
		}
		defer func() { _ = tx.Close() }()

		pkt, ok := netutil.DecodeRawIP(origRaw, uint32(len(origRaw)), "tun0", time.Now())
		if !ok {
			t.Fatal("DecodeRawIP failed")
		}
		out, act, err := tx.Process(context.Background(), pkt)
		if err != nil || act != module.Continue {
			t.Fatalf("Process = (%v, %v); want (Continue, nil)", act, err)
		}
		if _, hasRaw := out.GetMeta(packet.MetaCaptureRaw); hasRaw {
			t.Fatal("expected stale MetaCaptureRaw to be invalidated after wire mutation")
		}
		if _, hasOrig := out.GetMeta(packet.MetaCaptureOrigLen); hasOrig {
			t.Fatal("expected stale MetaCaptureOrigLen to be invalidated after wire mutation")
		}

		wire, err := netutil.ExtractRawIP(out)
		if err != nil {
			t.Fatalf("ExtractRawIP: %v", err)
		}
		decoded, ok := netutil.DecodeRawIP(wire, uint32(len(wire)), "tun0", time.Now())
		if !ok {
			t.Fatal("DecodeRawIP on resynthesized wire failed")
		}
		if string(decoded.Payload) != "rewritten" || decoded.Dst.Port() != 9999 {
			t.Fatalf("resynthesized packet = (payload=%q, dst=%s); want (rewritten, *:9999)", decoded.Payload, decoded.Dst)
		}
	})

	t.Run("non-wire mutation preserves MetaCaptureRaw verbatim", func(t *testing.T) {
		h, err := starlarkhook.New(starlarkhook.WithCode(`
def hook(ctx):
    ctx.name = "tagged"
    ctx.set_meta("audit", "ok")
    return ALLOW
`))
		if err != nil {
			t.Fatalf("starlarkhook.New: %v", err)
		}
		tx, err := passthrough.New(passthrough.WithHook(passthrough.EventPacket, h))
		if err != nil {
			t.Fatalf("passthrough.New: %v", err)
		}
		defer func() { _ = tx.Close() }()

		pkt, ok := netutil.DecodeRawIP(origRaw, uint32(len(origRaw)), "tun0", time.Now())
		if !ok {
			t.Fatal("DecodeRawIP failed")
		}
		out, act, err := tx.Process(context.Background(), pkt)
		if err != nil || act != module.Continue {
			t.Fatalf("Process = (%v, %v); want (Continue, nil)", act, err)
		}
		rawVal, hasRaw := out.GetMeta(packet.MetaCaptureRaw)
		if !hasRaw || !bytes.Equal(rawVal.([]byte), origRaw) {
			t.Fatal("expected MetaCaptureRaw to be preserved on non-wire mutation")
		}
	})

	t.Run("explicit capture.raw update by hook is preserved", func(t *testing.T) {
		customRaw, _ := netutil.SynthesizeRawUDP(
			netip.MustParseAddrPort("10.9.0.1:1234"),
			netip.MustParseAddrPort("10.9.0.2:5678"),
			[]byte("custom-raw"),
		)
		h := newTestHook("custom-raw", func(_ context.Context, hctx *hook.Context) (hook.Action, error) {
			if err := hctx.SetField("payload", []byte("custom-raw")); err != nil {
				return hook.Deny, err
			}
			if err := hctx.SetMeta(packet.MetaCaptureRaw, customRaw); err != nil {
				return hook.Deny, err
			}
			return hook.Allow, nil
		})
		tx, err := passthrough.New(passthrough.WithHook(passthrough.EventPacket, h))
		if err != nil {
			t.Fatalf("passthrough.New: %v", err)
		}
		defer func() { _ = tx.Close() }()

		pkt, _ := netutil.DecodeRawIP(origRaw, uint32(len(origRaw)), "tun0", time.Now())
		out, act, err := tx.Process(context.Background(), pkt)
		if err != nil || act != module.Continue {
			t.Fatalf("Process = (%v, %v); want (Continue, nil)", act, err)
		}
		rawVal, hasRaw := out.GetMeta(packet.MetaCaptureRaw)
		if !hasRaw || !bytes.Equal(rawVal.([]byte), customRaw) {
			t.Fatal("expected hook-supplied MetaCaptureRaw to be preserved")
		}
	})
}

func TestPassthroughFlowMetaDeltaPreservesConcurrentUpdates(t *testing.T) {
	tbl, err := flow.NewTable()
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}
	defer func() { _ = tbl.Close() }()

	tup := flow.Tuple{
		Proto: proto.UDP,
		Src:   netip.MustParseAddrPort("10.0.0.1:1000"),
		Dst:   netip.MustParseAddrPort("10.0.0.2:2000"),
	}
	f, dir, allowed, err := tbl.Track(context.Background(), tup, 10, nil)
	if err != nil || !allowed {
		t.Fatalf("Track: %v %v", allowed, err)
	}
	f.SetMeta("keep", "orig")
	f.SetMeta("remove_me", "bye")

	entered := make(chan struct{})
	proceed := make(chan struct{})
	h := newTestHook("flow-delta", func(_ context.Context, hctx *hook.Context) (hook.Action, error) {
		close(entered)
		<-proceed
		if err := hctx.SetFlowMeta("hook_key", "from-hook"); err != nil {
			return hook.Deny, err
		}
		if err := hctx.DelFlowMeta("remove_me"); err != nil {
			return hook.Deny, err
		}
		return hook.Allow, nil
	})
	tx, err := passthrough.New(passthrough.WithHook(passthrough.EventPacket, h))
	if err != nil {
		t.Fatalf("passthrough.New: %v", err)
	}
	defer func() { _ = tx.Close() }()

	pkt, _ := packet.New(packet.WithFlow(f, dir), packet.WithPayload([]byte("hi")))
	errCh := make(chan error, 1)
	go func() {
		_, _, err := tx.Process(context.Background(), pkt)
		errCh <- err
	}()

	<-entered
	f.SetMeta("other_branch", "concurrent-val")
	close(proceed)
	if err := <-errCh; err != nil {
		t.Fatalf("Process: %v", err)
	}

	if v, ok := f.GetMeta("hook_key"); !ok || v != "from-hook" {
		t.Fatalf("hook_key = (%v, %v); want (from-hook, true)", v, ok)
	}
	if v, ok := f.GetMeta("other_branch"); !ok || v != "concurrent-val" {
		t.Fatalf("other_branch = (%v, %v); want (concurrent-val, true)", v, ok)
	}
	if v, ok := f.GetMeta("keep"); !ok || v != "orig" {
		t.Fatalf("keep = (%v, %v); want (orig, true)", v, ok)
	}
	if _, ok := f.GetMeta("remove_me"); ok {
		t.Fatal("expected remove_me to be deleted")
	}
}

func TestPassthroughProtoTypeAliasSyncAndOrigLenInvalidation(t *testing.T) {
	h1 := newTestHook("mut-src-proto", func(_ context.Context, hctx *hook.Context) (hook.Action, error) {
		if err := hctx.SetField("proto", proto.TCP); err != nil {
			return hook.Deny, err
		}
		if err := hctx.SetField("src", "10.9.8.7:4321"); err != nil {
			return hook.Deny, err
		}
		if err := hctx.SetField("payload", []byte("new-payload")); err != nil {
			return hook.Deny, err
		}
		// Delete capture.raw while keeping capture.orig_len; orig_len must be invalidated.
		if err := hctx.DelMeta(packet.MetaCaptureRaw); err != nil {
			return hook.Deny, err
		}
		return hook.Allow, nil
	})
	var seenIP string
	var seenPort, seenSize int
	h2 := newTestHook("read-aliases", func(_ context.Context, hctx *hook.Context) (hook.Action, error) {
		if v, ok := hctx.Field("src_ip"); ok {
			seenIP = v.(string)
		}
		if v, ok := hctx.Field("src_port"); ok {
			seenPort = v.(int)
		}
		if v, ok := hctx.Field("size"); ok {
			seenSize = v.(int)
		}
		return hook.Allow, nil
	})

	tx, err := passthrough.New(
		passthrough.WithHook(passthrough.EventPacket, h1),
		passthrough.WithHook(passthrough.EventPacket, h2),
	)
	if err != nil {
		t.Fatalf("passthrough.New: %v", err)
	}
	defer func() { _ = tx.Close() }()

	pkt, _ := packet.New(
		packet.WithProto(proto.UDP),
		packet.WithSrcAddrPort("1.2.3.4:1111"),
		packet.WithPayload([]byte("hi")),
		packet.WithMeta(packet.MetaCaptureRaw, []byte("raw")),
		packet.WithMeta(packet.MetaCaptureOrigLen, uint32(99)),
	)
	out, act, err := tx.Process(context.Background(), pkt)
	if err != nil || act != module.Continue {
		t.Fatalf("Process = (%v, %v); want (Continue, nil)", act, err)
	}
	if out.Proto != proto.TCP {
		t.Fatalf("Proto = %v; want TCP", out.Proto)
	}
	if seenIP != "10.9.8.7" || seenPort != 4321 || seenSize != len("new-payload") {
		t.Fatalf("hook2 observed stale aliases: ip=%q port=%d size=%d", seenIP, seenPort, seenSize)
	}
	if _, ok := out.GetMeta(packet.MetaCaptureOrigLen); ok {
		t.Fatal("expected MetaCaptureOrigLen to be cleared on wire mutation when MetaCaptureRaw absent")
	}
}
