package starutil_test

import (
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
}
