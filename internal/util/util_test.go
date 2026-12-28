package util_test

import (
	"log/slog"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/internal/util"
)

func TestCloneMapAndValueDeepCopy(t *testing.T) {
	if util.CloneMap(nil) != nil || util.CloneMap(map[string]any{}) != nil {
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

	cp := util.CloneMap(orig)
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

	// Cyclic map and slice must terminate without stack overflow.
	cycMap := map[string]any{"ok": "yes"}
	cycMap["self"] = cycMap
	cpCyc := util.CloneMap(cycMap)
	if cpCyc["ok"] != "yes" || cpCyc["self"] != nil {
		t.Fatalf("cyclic map clone = %#v; want ok=yes self=nil", cpCyc)
	}

	cycSlice := make([]any, 2)
	cycSlice[0] = "ok"
	cycSlice[1] = cycSlice
	cpSlice := util.CloneValue(cycSlice).([]any)
	if cpSlice[0] != "ok" || cpSlice[1] != nil {
		t.Fatalf("cyclic slice clone = %#v; want [ok <nil>]", cpSlice)
	}
}

func TestParseLogLevel(t *testing.T) {
	cases := []struct {
		in   string
		want slog.Level
	}{
		{"", slog.LevelInfo},
		{"info", slog.LevelInfo},
		{"DEBUG", slog.LevelDebug},
		{"warn", slog.LevelWarn},
		{"error", slog.LevelError},
	}
	for _, tc := range cases {
		got, err := util.ParseLogLevel(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("ParseLogLevel(%q) = (%v, %v); want (%v, nil)", tc.in, got, err, tc.want)
		}
	}
	if _, err := util.ParseLogLevel("verbose"); err == nil {
		t.Fatal("expected error for invalid log level")
	}
}

func TestLogThrottle(t *testing.T) {
	th := util.LogThrottle{Interval: 25 * time.Millisecond}
	if ok, sup := th.Allow(); !ok || sup != 0 {
		t.Fatalf("first Allow = (%v, %d); want (true, 0)", ok, sup)
	}
	for range 5 {
		if ok, sup := th.Allow(); ok || sup != 0 {
			t.Fatalf("throttled Allow = (%v, %d); want (false, 0)", ok, sup)
		}
	}
	time.Sleep(30 * time.Millisecond)
	if ok, sup := th.Allow(); !ok || sup != 5 {
		t.Fatalf("post-interval Allow = (%v, %d); want (true, 5)", ok, sup)
	}
}
