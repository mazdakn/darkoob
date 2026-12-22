package starutil_test

import (
	"net/netip"
	"strings"
	"testing"

	"go.starlark.net/starlark"

	"github.com/mazdakn/darkoob/internal/starutil"
	"github.com/mazdakn/darkoob/net/proto"
)

func TestFileOptionsAndToGo(t *testing.T) {
	opts := starutil.FileOptions()
	if !opts.Set || !opts.TopLevelControl || !opts.GlobalReassign || opts.While || opts.Recursion {
		t.Fatalf("unexpected FileOptions: %+v", opts)
	}

	d := starlark.NewDict(2)
	_ = d.SetKey(starlark.String("flag"), starlark.True)
	_ = d.SetKey(starlark.String("nums"), starlark.NewList([]starlark.Value{
		starlark.MakeInt(1),
		starlark.Float(2.5),
		starlark.Tuple{starlark.String("s"), starlark.None},
	}))

	got, err := starutil.ToGo(d)
	if err != nil {
		t.Fatalf("ToGo: %v", err)
	}
	m := got.(map[string]any)
	if m["flag"] != true {
		t.Fatalf("flag = %v; want true", m["flag"])
	}
	nums := m["nums"].([]any)
	if nums[0] != 1 || nums[1] != 2.5 {
		t.Fatalf("nums = %v", nums)
	}
	tup := nums[2].([]any)
	if tup[0] != "s" || tup[1] != nil {
		t.Fatalf("tuple = %v", tup)
	}

	// Unsupported type errors.
	sentinel := starlark.NewBuiltin("custom", nil)
	if _, err := starutil.ToGo(sentinel); err == nil {
		t.Fatal("expected error for unsupported starlark type")
	}

	// Non-string dict key errors.
	badDict := starlark.NewDict(1)
	_ = badDict.SetKey(starlark.MakeInt(1), starlark.String("v"))
	if _, err := starutil.ToGo(badDict); err == nil {
		t.Fatal("expected error for non-string dict key")
	}

	// Nil value errors cleanly instead of panicking.
	if _, err := starutil.ToGo(nil); err == nil {
		t.Fatal("expected error for nil starlark value")
	}
}

func TestToGoRejectsCyclesDepthAndDAGExplosion(t *testing.T) {
	// Self-referential list.
	cycList := starlark.NewList(nil)
	_ = cycList.Append(cycList)
	if _, err := starutil.ToGo(cycList); err == nil || !strings.Contains(err.Error(), "cyclic") {
		t.Fatalf("expected cyclic list error, got %v", err)
	}

	// Self-referential dict.
	cycDict := starlark.NewDict(1)
	_ = cycDict.SetKey(starlark.String("self"), cycDict)
	if _, err := starutil.ToGo(cycDict); err == nil || !strings.Contains(err.Error(), "cyclic") {
		t.Fatalf("expected cyclic dict error, got %v", err)
	}

	// Non-cyclic shared reference (DAG) is still allowed when small.
	shared := starlark.NewList([]starlark.Value{starlark.MakeInt(42)})
	dag := starlark.NewList([]starlark.Value{shared, shared})
	got, err := starutil.ToGo(dag)
	if err != nil {
		t.Fatalf("small shared DAG should succeed: %v", err)
	}
	if len(got.([]any)) != 2 {
		t.Fatalf("unexpected DAG len: %v", got)
	}

	// Exponential DAG expansion (2^20 > 100_000 nodes) hits node budget.
	var exp starlark.Value = starlark.MakeInt(1)
	for range 20 {
		exp = starlark.NewList([]starlark.Value{exp, exp})
	}
	if _, err := starutil.ToGo(exp); err == nil || !strings.Contains(err.Error(), "maximum conversion size") {
		t.Fatalf("expected node budget error, got %v", err)
	}

	// Excessive nesting depth hits depth limit.
	var deep starlark.Value = starlark.MakeInt(1)
	for range 70 {
		deep = starlark.NewList([]starlark.Value{deep})
	}
	if _, err := starutil.ToGo(deep); err == nil || !strings.Contains(err.Error(), "maximum nesting depth") {
		t.Fatalf("expected nesting depth error, got %v", err)
	}
}

func TestUnpackInts(t *testing.T) {
	if got, err := starutil.UnpackInt("x", starlark.MakeInt(42)); err != nil || got != 42 {
		t.Fatalf("UnpackInt(42) = (%d, %v)", got, err)
	}
	if _, err := starutil.UnpackInt("x", starlark.String("42")); err == nil {
		t.Fatal("expected error for non-int")
	}
	bigVal := starlark.MakeUint64(1 << 63) // overflows int64
	if _, err := starutil.UnpackInt64("x", bigVal); err == nil {
		t.Fatal("expected overflow error for 1<<63")
	}
	if got, err := starutil.UnpackUint16("port", starlark.MakeInt(65535)); err != nil || got != 65535 {
		t.Fatalf("UnpackUint16(65535) = (%d, %v)", got, err)
	}
	for _, bad := range []starlark.Value{starlark.MakeInt(-1), starlark.MakeInt(65536), starlark.Float(80)} {
		if _, err := starutil.UnpackUint16("port", bad); err == nil {
			t.Errorf("expected error for UnpackUint16(%v)", bad)
		}
	}
	if got, err := starutil.UnpackUint32("size", starlark.MakeInt64(1<<32-1)); err != nil || got != 1<<32-1 {
		t.Fatalf("UnpackUint32(max) = (%d, %v)", got, err)
	}
	for _, bad := range []starlark.Value{starlark.MakeInt(-1), starlark.MakeInt64(1 << 32)} {
		if _, err := starutil.UnpackUint32("size", bad); err == nil {
			t.Errorf("expected error for UnpackUint32(%v)", bad)
		}
	}
	if got, err := starutil.UnpackBounded[uint16]("p", starlark.MakeInt(80), 1, 65535); err != nil || got != 80 {
		t.Fatalf("UnpackBounded(80) = (%d, %v)", got, err)
	}
	if _, err := starutil.UnpackBounded[uint16]("p", starlark.MakeInt(0), 1, 65535); err == nil {
		t.Fatal("expected lower-bound error for UnpackBounded(0)")
	}
}

func TestUnpackProtoAndCompileScriptValidation(t *testing.T) {
	if got, err := starutil.UnpackProto("proto", starlark.String("tcp")); err != nil || got != proto.TCP {
		t.Fatalf("UnpackProto(tcp) = (%v, %v)", got, err)
	}
	if got, err := starutil.UnpackProto("proto", starlark.MakeInt(17)); err != nil || got != proto.UDP {
		t.Fatalf("UnpackProto(17) = (%v, %v)", got, err)
	}
	for _, bad := range []starlark.Value{starlark.String("bogus"), starlark.MakeInt(-1), starlark.MakeInt(256), starlark.Bool(true)} {
		if _, err := starutil.UnpackProto("proto", bad); err == nil {
			t.Errorf("expected error for UnpackProto(%v)", bad)
		}
	}

	if _, err := starutil.CompileScript(starutil.ScriptConfig{Entry: "fn", HasCode: true, Code: ""}); err == nil || !strings.Contains(err.Error(), "code must not be empty") {
		t.Fatalf("expected empty code error, got %v", err)
	}
	if _, err := starutil.CompileScript(starutil.ScriptConfig{Entry: "fn", Code: "def fn(x): pass", File: "a.star"}); err == nil || !strings.Contains(err.Error(), "either code or file") {
		t.Fatalf("expected code+file conflict error, got %v", err)
	}
	if _, err := starutil.CompileScript(starutil.ScriptConfig{Entry: "fn"}); err == nil || !strings.Contains(err.Error(), "either code or file") {
		t.Fatalf("expected missing code/file error, got %v", err)
	}
}

func TestTupleAttrAndDecision(t *testing.T) {
	src := netip.MustParseAddrPort("10.0.0.1:1234")
	dst := netip.MustParseAddrPort("10.0.0.2:80")

	for name, want := range map[string]starlark.Value{
		"proto":    starlark.String("udp"),
		"src":      starlark.String("10.0.0.1:1234"),
		"src_ip":   starlark.String("10.0.0.1"),
		"src_port": starlark.MakeInt(1234),
		"dst":      starlark.String("10.0.0.2:80"),
		"dst_ip":   starlark.String("10.0.0.2"),
		"dst_port": starlark.MakeInt(80),
	} {
		got, ok := starutil.TupleAttr(name, proto.UDP, src, dst)
		if !ok || got != want {
			t.Errorf("TupleAttr(%q) = (%v, %v); want (%v, true)", name, got, ok, want)
		}
	}
	if _, ok := starutil.TupleAttr("unknown", proto.UDP, src, dst); ok {
		t.Fatal("expected unknown attr to return false")
	}
	if got, ok := starutil.TupleAttr("src", proto.UDP, netip.AddrPort{}, dst); !ok || got != starlark.String("") {
		t.Errorf("invalid src TupleAttr = (%v, %v); want empty string", got, ok)
	}

	allow := starutil.Decision{Label: "Allow", Allow: true}
	deny := starutil.Decision{Label: "Deny", Allow: false}
	if ok, err := starutil.EvalDecision("test", allow, "ALLOW, DENY"); err != nil || !ok {
		t.Fatalf("EvalDecision(allow) = (%v, %v)", ok, err)
	}
	if ok, err := starutil.EvalDecision("test", deny, "ALLOW, DENY"); err != nil || ok {
		t.Fatalf("EvalDecision(deny) = (%v, %v)", ok, err)
	}
	if ok, err := starutil.EvalDecision("test", starlark.None, "ALLOW, DENY"); err != nil || !ok {
		t.Fatalf("EvalDecision(None) = (%v, %v)", ok, err)
	}
	if ok, err := starutil.EvalDecision("test", starlark.False, "ALLOW, DENY"); err != nil || ok {
		t.Fatalf("EvalDecision(False) = (%v, %v)", ok, err)
	}
	if _, err := starutil.EvalDecision("test", starlark.MakeInt(1), "ALLOW, DENY"); err == nil {
		t.Fatal("expected error for invalid decision return type")
	}
}
