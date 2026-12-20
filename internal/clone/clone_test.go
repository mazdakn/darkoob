package clone_test

import (
	"testing"

	"github.com/mazdakn/darkoob/internal/clone"
)

func TestMapAndValueDeepCopy(t *testing.T) {
	if clone.Map(nil) != nil || clone.Map(map[string]any{}) != nil {
		t.Fatal("expected nil for empty map")
	}

	orig := map[string]any{
		"bytes":  []byte("abc"),
		"strs":   []string{"a", "b"},
		"list":   []any{[]byte("x"), map[string]any{"k": "v"}},
		"nested": map[string]any{"inner": "orig"},
		"nilAny": []any(nil),
		"num":    42,
	}

	cp := clone.Map(orig)
	cp["bytes"].([]byte)[0] = 'Z'
	cp["strs"].([]string)[0] = "Z"
	cp["list"].([]any)[0].([]byte)[0] = 'Y'
	cp["list"].([]any)[1].(map[string]any)["k"] = "mutated"
	cp["nested"].(map[string]any)["inner"] = "mutated"

	if got := string(orig["bytes"].([]byte)); got != "abc" {
		t.Errorf("orig bytes mutated: %q", got)
	}
	if got := orig["strs"].([]string)[0]; got != "a" {
		t.Errorf("orig strs mutated: %q", got)
	}
	if got := string(orig["list"].([]any)[0].([]byte)); got != "x" {
		t.Errorf("orig list bytes mutated: %q", got)
	}
	if got := orig["list"].([]any)[1].(map[string]any)["k"]; got != "v" {
		t.Errorf("orig list map mutated: %v", got)
	}
	if got := orig["nested"].(map[string]any)["inner"]; got != "orig" {
		t.Errorf("orig nested map mutated: %v", got)
	}
	if cp["nilAny"].([]any) != nil {
		t.Error("expected nil []any to stay nil")
	}
	if got := cp["num"]; got != 42 {
		t.Errorf("num = %v; want 42", got)
	}
}
