package starlark_test

import (
	"strings"
	"testing"

	"go.starlark.net/starlark"

	"github.com/mazdakn/darkoob/net/proto"
	dkstar "github.com/mazdakn/darkoob/starlark"
)

func TestFileOptionsAndToGo(t *testing.T) {
	opts := dkstar.FileOptions()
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

	got, err := dkstar.ToGo(d)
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
	if _, err := dkstar.ToGo(sentinel); err == nil {
		t.Fatal("expected error for unsupported starlark type")
	}

	// Non-string dict key errors.
	badDict := starlark.NewDict(1)
	_ = badDict.SetKey(starlark.MakeInt(1), starlark.String("v"))
	if _, err := dkstar.ToGo(badDict); err == nil {
		t.Fatal("expected error for non-string dict key")
	}

	// Nil value errors cleanly instead of panicking.
	if _, err := dkstar.ToGo(nil); err == nil {
		t.Fatal("expected error for nil starlark value")
	}
}

func TestToGoRejectsCyclesDepthAndDAGExplosion(t *testing.T) {
	// Self-referential list.
	cycList := starlark.NewList(nil)
	_ = cycList.Append(cycList)
	if _, err := dkstar.ToGo(cycList); err == nil || !strings.Contains(err.Error(), "cyclic") {
		t.Fatalf("expected cyclic list error, got %v", err)
	}

	// Self-referential dict.
	cycDict := starlark.NewDict(1)
	_ = cycDict.SetKey(starlark.String("self"), cycDict)
	if _, err := dkstar.ToGo(cycDict); err == nil || !strings.Contains(err.Error(), "cyclic") {
		t.Fatalf("expected cyclic dict error, got %v", err)
	}

	// Non-cyclic shared reference (DAG) is still allowed when small.
	shared := starlark.NewList([]starlark.Value{starlark.MakeInt(42)})
	dag := starlark.NewList([]starlark.Value{shared, shared})
	got, err := dkstar.ToGo(dag)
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
	if _, err := dkstar.ToGo(exp); err == nil || !strings.Contains(err.Error(), "maximum conversion size") {
		t.Fatalf("expected node budget error, got %v", err)
	}

	// Excessive nesting depth hits depth limit.
	var deep starlark.Value = starlark.MakeInt(1)
	for range 70 {
		deep = starlark.NewList([]starlark.Value{deep})
	}
	if _, err := dkstar.ToGo(deep); err == nil || !strings.Contains(err.Error(), "maximum nesting depth") {
		t.Fatalf("expected nesting depth error, got %v", err)
	}
}

func TestUnpackInts(t *testing.T) {
	if got, err := dkstar.UnpackInt64("x", starlark.MakeInt(42)); err != nil || got != 42 {
		t.Fatalf("UnpackInt64(42) = (%d, %v)", got, err)
	}
	if _, err := dkstar.UnpackInt64("x", starlark.String("42")); err == nil {
		t.Fatal("expected error for non-int")
	}
	bigVal := starlark.MakeUint64(1 << 63) // overflows int64
	if _, err := dkstar.UnpackInt64("x", bigVal); err == nil {
		t.Fatal("expected overflow error for 1<<63")
	}
	if got, err := dkstar.UnpackUint16("port", starlark.MakeInt(65535)); err != nil || got != 65535 {
		t.Fatalf("UnpackUint16(65535) = (%d, %v)", got, err)
	}
	for _, bad := range []starlark.Value{starlark.MakeInt(-1), starlark.MakeInt(65536), starlark.Float(80)} {
		if _, err := dkstar.UnpackUint16("port", bad); err == nil {
			t.Errorf("expected error for UnpackUint16(%v)", bad)
		}
	}
	if got, err := dkstar.UnpackUint32("size", starlark.MakeInt64(1<<32-1)); err != nil || got != 1<<32-1 {
		t.Fatalf("UnpackUint32(max) = (%d, %v)", got, err)
	}
	for _, bad := range []starlark.Value{starlark.MakeInt(-1), starlark.MakeInt64(1 << 32)} {
		if _, err := dkstar.UnpackUint32("size", bad); err == nil {
			t.Errorf("expected error for UnpackUint32(%v)", bad)
		}
	}
	if got, err := dkstar.UnpackBounded[uint16]("p", starlark.MakeInt(80), 1, 65535); err != nil || got != 80 {
		t.Fatalf("UnpackBounded(80) = (%d, %v)", got, err)
	}
	if _, err := dkstar.UnpackBounded[uint16]("p", starlark.MakeInt(0), 1, 65535); err == nil {
		t.Fatal("expected lower-bound error for UnpackBounded(0)")
	}
}

func TestUnpackProtoAndCompileScriptValidation(t *testing.T) {
	if got, err := dkstar.UnpackProto("proto", starlark.String("tcp")); err != nil || got != proto.TCP {
		t.Fatalf("UnpackProto(tcp) = (%v, %v)", got, err)
	}
	if got, err := dkstar.UnpackProto("proto", starlark.MakeInt(17)); err != nil || got != proto.UDP {
		t.Fatalf("UnpackProto(17) = (%v, %v)", got, err)
	}
	for _, bad := range []starlark.Value{starlark.String("bogus"), starlark.MakeInt(-1), starlark.MakeInt(256), starlark.Bool(true)} {
		if _, err := dkstar.UnpackProto("proto", bad); err == nil {
			t.Errorf("expected error for UnpackProto(%v)", bad)
		}
	}

	if _, err := dkstar.CompileScript(dkstar.ScriptConfig{Entry: "fn", Code: "def fn(x): pass", File: "a.star"}); err == nil || !strings.Contains(err.Error(), "either code or file") {
		t.Fatalf("expected code+file conflict error, got %v", err)
	}
	if _, err := dkstar.CompileScript(dkstar.ScriptConfig{Entry: "fn"}); err == nil || !strings.Contains(err.Error(), "either code or file") {
		t.Fatalf("expected missing code/file error, got %v", err)
	}
}

func TestFromGo(t *testing.T) {
	cases := []struct {
		name string
		in   any
		want string
	}{
		{"nil", nil, "None"},
		{"bool", true, "True"},
		{"int", -7, "-7"},
		{"int8", int8(-8), "-8"},
		{"int16", int16(-16), "-16"},
		{"int32", int32(-32), "-32"},
		{"int64", int64(-64), "-64"},
		{"uint", uint(7), "7"},
		{"uint8", uint8(8), "8"},
		{"uint16", uint16(16), "16"},
		{"uint32", uint32(32), "32"},
		{"uint64", uint64(64), "64"},
		{"float32", float32(1.5), "1.5"},
		{"float64", float64(2.25), "2.25"},
		{"string", "hello", `"hello"`},
		{"bytes", []byte("ab"), `"ab"`},
		{"any_slice", []any{1, "x", nil}, `[1, "x", None]`},
		{"string_slice", []string{"a", "b"}, `["a", "b"]`},
		{"map", map[string]any{"b": 2, "a": []string{"x"}}, `{"a": ["x"], "b": 2}`},
		{"fallback", proto.TCP, `"tcp"`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := dkstar.FromGo(tc.in)
			if got.String() != tc.want {
				t.Fatalf("FromGo(%T(%v)) = %s; want %s", tc.in, tc.in, got.String(), tc.want)
			}
		})
	}
}

func TestToGoScalarFastPathAndPreallocationGuard(t *testing.T) {
	// Scalar ToGo must not allocate a cycle-tracking map.
	if allocs := testing.AllocsPerRun(50, func() {
		_, _ = dkstar.ToGo(starlark.True)
		_, _ = dkstar.ToGo(starlark.None)
		_, _ = dkstar.ToGo(starlark.MakeInt(42))
	}); allocs != 0 {
		t.Fatalf("scalar ToGo allocs = %v; want 0", allocs)
	}

	// Oversized list must fail before preallocating the output []any slice.
	big := starlark.NewList(make([]starlark.Value, 100_005))
	if _, err := dkstar.ToGo(big); err == nil || !strings.Contains(err.Error(), "maximum conversion size") {
		t.Fatalf("ToGo(oversized list) err = %v; want maximum conversion size error", err)
	}

	// Cyclic Go containers must terminate safely and consistently as None in FromGo.
	cycMap := map[string]any{"k": 1}
	cycMap["self"] = cycMap
	if v := dkstar.FromGo(cycMap); v.String() != `{"k": 1, "self": None}` {
		t.Fatalf("FromGo(cyclic map) = %s; want {\"k\": 1, \"self\": None}", v.String())
	}
	cycSlice := make([]any, 2)
	cycSlice[0] = "ok"
	cycSlice[1] = cycSlice
	if v := dkstar.FromGo(cycSlice); v.String() != `["ok", None]` {
		t.Fatalf("FromGo(cyclic slice) = %s; want [\"ok\", None]", v.String())
	}
}
