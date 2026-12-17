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
	if got := cp["num"]; got != 42 {
		t.Errorf("num = %v; want 42", got)
	}
}

func TestCloneGenericContainersAndCycles(t *testing.T) {
	// Typed slices and maps are deep-copied instead of aliased.
	type item struct{ id int }
	ptrs := []*item{{id: 1}, {id: 2}}
	intMap := map[string][]int{"nums": {1, 2, 3}}

	orig := map[string]any{
		"ptrs":   ptrs,
		"intMap": intMap,
		"nilAny": []any(nil),
	}
	cp := clone.Map(orig)

	cp["ptrs"].([]*item)[0] = &item{id: 99}
	cp["intMap"].(map[string][]int)["nums"][0] = 999
	if orig["ptrs"].([]*item)[0].id != 1 {
		t.Fatal("typed slice was aliased across clone")
	}
	if orig["intMap"].(map[string][]int)["nums"][0] != 1 {
		t.Fatal("typed map/nested slice was aliased across clone")
	}
	if cp["nilAny"].([]any) != nil {
		t.Fatal("expected nil []any to stay nil")
	}

	// Cyclic map and cyclic slice must not stack overflow.
	cycMap := map[string]any{}
	cycMap["self"] = cycMap
	cpMap := clone.Map(cycMap)
	if cpMap["self"] == nil {
		t.Fatal("expected cyclic map clone to preserve self reference")
	}

	cycSlice := make([]any, 1)
	cycSlice[0] = cycSlice
	cpSlice := clone.Value(cycSlice).([]any)
	if len(cpSlice) != 1 || cpSlice[0] == nil {
		t.Fatal("expected cyclic slice clone to preserve self reference")
	}
}
