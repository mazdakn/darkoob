package starutil_test

import (
	"strings"
	"testing"

	"go.starlark.net/starlark"

	"github.com/mazdakn/darkoob/internal/starutil"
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

	got, err := starutil.ToGo(d, nil)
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

	// Custom converter hook.
	sentinel := starlark.NewBuiltin("custom", nil)
	gotCustom, err := starutil.ToGo(sentinel, func(v starlark.Value) (any, bool) {
		if b, ok := v.(*starlark.Builtin); ok {
			return "builtin:" + b.Name(), true
		}
		return nil, false
	})
	if err != nil || gotCustom != "builtin:custom" {
		t.Fatalf("custom ToGo = (%v, %v); want (builtin:custom, nil)", gotCustom, err)
	}

	// Unsupported type without custom hook errors.
	if _, err := starutil.ToGo(sentinel, nil); err == nil {
		t.Fatal("expected error for unsupported starlark type")
	}

	// Non-string dict key errors.
	badDict := starlark.NewDict(1)
	_ = badDict.SetKey(starlark.MakeInt(1), starlark.String("v"))
	if _, err := starutil.ToGo(badDict, nil); err == nil {
		t.Fatal("expected error for non-string dict key")
	}

	// Nil value errors cleanly instead of panicking.
	if _, err := starutil.ToGo(nil, nil); err == nil {
		t.Fatal("expected error for nil starlark value")
	}
}

func TestToGoRejectsCyclesDepthAndDAGExplosion(t *testing.T) {
	// Self-referential list.
	cycList := starlark.NewList(nil)
	_ = cycList.Append(cycList)
	if _, err := starutil.ToGo(cycList, nil); err == nil || !strings.Contains(err.Error(), "cyclic") {
		t.Fatalf("expected cyclic list error, got %v", err)
	}

	// Self-referential dict.
	cycDict := starlark.NewDict(1)
	_ = cycDict.SetKey(starlark.String("self"), cycDict)
	if _, err := starutil.ToGo(cycDict, nil); err == nil || !strings.Contains(err.Error(), "cyclic") {
		t.Fatalf("expected cyclic dict error, got %v", err)
	}

	// Non-cyclic shared reference (DAG) is still allowed when small.
	shared := starlark.NewList([]starlark.Value{starlark.MakeInt(42)})
	dag := starlark.NewList([]starlark.Value{shared, shared})
	got, err := starutil.ToGo(dag, nil)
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
	if _, err := starutil.ToGo(exp, nil); err == nil || !strings.Contains(err.Error(), "maximum conversion size") {
		t.Fatalf("expected node budget error, got %v", err)
	}

	// Excessive nesting depth hits depth limit.
	var deep starlark.Value = starlark.MakeInt(1)
	for range 70 {
		deep = starlark.NewList([]starlark.Value{deep})
	}
	if _, err := starutil.ToGo(deep, nil); err == nil || !strings.Contains(err.Error(), "maximum nesting depth") {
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
}
