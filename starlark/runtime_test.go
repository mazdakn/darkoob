package starlark

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.starlark.net/starlark"

	"github.com/mazdakn/darkoob/net/proto"
)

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
		got, ok := tupleAttr(name, proto.UDP, src, dst)
		if !ok || got != want {
			t.Errorf("tupleAttr(%q) = (%v, %v); want (%v, true)", name, got, ok, want)
		}
	}
	if _, ok := tupleAttr("unknown", proto.UDP, src, dst); ok {
		t.Fatal("expected unknown attr to return false")
	}
	if got, ok := tupleAttr("src", proto.UDP, netip.AddrPort{}, dst); !ok || got != starlark.String("") {
		t.Errorf("invalid src tupleAttr = (%v, %v); want empty string", got, ok)
	}
	if got, ok := tupleAttr("src_ip", proto.UDP, netip.AddrPort{}, dst); !ok || got != starlark.String("") {
		t.Errorf("invalid src_ip tupleAttr = (%v, %v); want empty string", got, ok)
	}

	allow := decision{label: "Allow", allow: true}
	deny := decision{label: "Deny", allow: false}
	allow.Freeze()
	if allow.String() != "Allow" || allow.Type() != "decision" || !bool(allow.Truth()) || bool(deny.Truth()) {
		t.Fatalf("unexpected decision metadata: allow=%v deny=%v", allow, deny)
	}
	ha, errA := allow.Hash()
	hd, errD := deny.Hash()
	if errA != nil || errD != nil || ha == hd {
		t.Fatalf("unexpected decision hashes: (%d,%v) (%d,%v)", ha, errA, hd, errD)
	}
	if ok, err := evalDecision("test", allow, "ALLOW, DENY"); err != nil || !ok {
		t.Fatalf("evalDecision(allow) = (%v, %v)", ok, err)
	}
	if ok, err := evalDecision("test", deny, "ALLOW, DENY"); err != nil || ok {
		t.Fatalf("evalDecision(deny) = (%v, %v)", ok, err)
	}
	if ok, err := evalDecision("test", starlark.None, "ALLOW, DENY"); err != nil || !ok {
		t.Fatalf("evalDecision(None) = (%v, %v)", ok, err)
	}
	if ok, err := evalDecision("test", starlark.False, "ALLOW, DENY"); err != nil || ok {
		t.Fatalf("evalDecision(False) = (%v, %v)", ok, err)
	}
	if _, err := evalDecision("test", starlark.MakeInt(1), "ALLOW, DENY"); err == nil {
		t.Fatal("expected error for invalid decision return type")
	}
}

func TestReadScriptAndCompileScriptEdgeCases(t *testing.T) {
	dir := t.TempDir()
	if _, err := ReadScriptFile(dir, 1024); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("expected non-regular file error for dir, got %v", err)
	}
	bigPath := filepath.Join(dir, "big.star")
	if err := os.WriteFile(bigPath, []byte("1234567890"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := ReadScriptFile(bigPath, 5); err == nil || !strings.Contains(err.Error(), "exceeds maximum script size") {
		t.Fatalf("expected max script size error, got %v", err)
	}

	if _, err := CompileScript(ScriptConfig{Entry: "", Code: "x = 1"}); err == nil {
		t.Fatal("expected error for empty entry")
	}
	if _, err := CompileScript(ScriptConfig{Entry: "fn", Code: "x = 1", MaxSteps: MaxAllowedSteps + 1}); err == nil {
		t.Fatal("expected error for max_steps above MaxAllowedSteps")
	}
	if _, err := CompileScript(ScriptConfig{Entry: "missing", Code: "x = 1"}); err == nil {
		t.Fatal("expected error for missing entry function")
	}
	if _, err := CompileScript(ScriptConfig{Entry: "x", Code: "x = 1"}); err == nil {
		t.Fatal("expected error for non-callable entry")
	}

	script, err := CompileScript(ScriptConfig{Name: "ctx-test", Entry: "fn", Code: "def fn(x): return x"})
	if err != nil {
		t.Fatalf("CompileScript: %v", err)
	}
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := script.Call(canceledCtx, starlark.None); err == nil {
		t.Fatal("expected error calling script with canceled context")
	}
}
