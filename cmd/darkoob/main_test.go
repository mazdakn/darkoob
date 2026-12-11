package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/config"
	"github.com/mazdakn/darkoob/io/udpserver"
)

func TestVersionCmd(t *testing.T) {
	var out bytes.Buffer
	cmd := newRootCmd()
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"version"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("version execute: %v", err)
	}
	if !strings.HasPrefix(out.String(), "darkoob ") {
		t.Errorf("unexpected version output: %q", out.String())
	}

	if got := formatVersion("dev", "", false); got != "dev" {
		t.Errorf("formatVersion empty rev = %q; want dev", got)
	}
	if got := formatVersion("dev", "9cb828d1234567890", false); got != "dev (9cb828d)" {
		t.Errorf("formatVersion clean = %q; want dev (9cb828d)", got)
	}
	if got := formatVersion("v1.0.0", "9cb828d1234567890", true); got != "v1.0.0 (9cb828d-dirty)" {
		t.Errorf("formatVersion dirty = %q; want v1.0.0 (9cb828d-dirty)", got)
	}
}

func TestRunCmdRequiresConfig(t *testing.T) {
	var errOut bytes.Buffer
	cmd := newRootCmd()
	cmd.SetErr(&errOut)
	cmd.SetArgs([]string{"run"})

	if err := cmd.Execute(); err == nil {
		t.Fatal("expected error when --config is omitted")
	}
}

func TestProxyCmdRequiresRemote(t *testing.T) {
	var errOut bytes.Buffer
	cmd := newRootCmd()
	cmd.SetErr(&errOut)
	cmd.SetArgs([]string{"proxy"})

	if err := cmd.Execute(); err == nil {
		t.Fatal("expected error when --remote is omitted")
	}
}

func TestProxyCmdStartsAndStopsCleanly(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	cmd := newRootCmd()
	cmd.SetArgs([]string{
		"proxy",
		"--listen", "127.0.0.1:0",
		"--remote", "127.0.0.1:9999",
		"--drop-src", "192.0.2.0/24",
		"--drop-payload", "BLOCK",
		"--log-level", "error",
	})

	if err := cmd.ExecuteContext(ctx); err != nil {
		t.Fatalf("proxy execute: %v", err)
	}
}

func TestEchoCmdStartsAndStopsCleanly(t *testing.T) {
	spec := buildEchoSpec(echoConfig{listenAddr: "127.0.0.1:0", prefix: "re:"})
	if err := spec.Validate(); err != nil {
		t.Fatalf("buildEchoSpec Validate: %v", err)
	}
	if spec.IO["udp-in"].Type != "udp_server" || spec.Transforms["echo"].Type != "echo" {
		t.Fatalf("unexpected echo spec: %+v", spec)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	cmd := newRootCmd()
	cmd.SetArgs([]string{
		"echo",
		"--listen", "127.0.0.1:0",
		"--prefix", "re:",
		"--log-level", "error",
	})

	if err := cmd.ExecuteContext(ctx); err != nil {
		t.Fatalf("echo execute: %v", err)
	}
}

func TestRunAndInspectWithStarlarkConfig(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "pipeline.star")
	script := `
srv = io.udp_server("edge", listen = var("listen", "127.0.0.1:0"))
tx  = transform.echo("echo_tx", prefix = var("prefix", "re:"))
chain("echo", input = srv, transforms = [tx], output = srv.reply)
`
	if err := os.WriteFile(cfgPath, []byte(script), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	// Inspect JSON.
	var jsonOut bytes.Buffer
	inspectJSON := newRootCmd()
	inspectJSON.SetOut(&jsonOut)
	inspectJSON.SetArgs([]string{"inspect", "--config", cfgPath, "--var", "prefix=ok:"})
	if err := inspectJSON.Execute(); err != nil {
		t.Fatalf("inspect json: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(jsonOut.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid json output: %v\n%s", err, jsonOut.String())
	}
	if _, ok := parsed["chains"]; !ok {
		t.Fatalf("expected chains key in inspect json: %s", jsonOut.String())
	}

	// Inspect DOT.
	var dotOut bytes.Buffer
	inspectDOT := newRootCmd()
	inspectDOT.SetOut(&dotOut)
	inspectDOT.SetArgs([]string{"inspect", "--config", cfgPath, "--format", "dot"})
	if err := inspectDOT.Execute(); err != nil {
		t.Fatalf("inspect dot: %v", err)
	}
	if !strings.Contains(dotOut.String(), "digraph darkoob") {
		t.Fatalf("unexpected dot output: %s", dotOut.String())
	}

	// Run from Starlark config.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	runCmd := newRootCmd()
	runCmd.SetArgs([]string{
		"run",
		"--config", cfgPath,
		"--var", "listen=127.0.0.1:0",
		"--log-level", "error",
	})
	if err := runCmd.ExecuteContext(ctx); err != nil {
		t.Fatalf("run with config: %v", err)
	}
}

func TestWGGenkey(t *testing.T) {
	var out bytes.Buffer
	cmd := newRootCmd()
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"wg", "genkey"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("wg genkey: %v", err)
	}
	got := out.String()
	if !strings.Contains(got, "private_key=") || !strings.Contains(got, "public_key=") {
		t.Fatalf("unexpected wg genkey output: %q", got)
	}
}

func TestProxyCmdDropPayloadPreservesCommas(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	cmd := newRootCmd()
	cmd.SetArgs([]string{
		"proxy",
		"--listen", "127.0.0.1:0",
		"--remote", "127.0.0.1:9999",
		"--drop-payload", `foo{1,3}`,
		"--drop-payload", `a,b`,
		"--log-level", "error",
	})

	if err := cmd.ExecuteContext(ctx); err != nil {
		t.Fatalf("proxy with comma regexes failed: %v", err)
	}
}

func TestRunSpecClosesResourcesWhenEngineStartFails(t *testing.T) {
	spec := buildEchoSpec(echoConfig{listenAddr: "127.0.0.1:0"})
	var srv *udpserver.Server

	err := runSpec(context.Background(), spec, newLogger("error"), func(res *config.BuildResult) {
		srv = res.IO["udp-in"].(*udpserver.Server)
		// Start engine before Run so res.Engine.Run fails immediately in Start.
		_ = res.Engine.Start(context.Background())
		_ = res.Engine.Stop(context.Background())
		// Re-start so Run hits "engine is already running".
		_ = res.Engine.Start(context.Background())
	})
	if err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("expected already running error, got %v", err)
	}
	if srv == nil {
		t.Fatal("expected server to be captured")
	}

	// Verify deferred res.Close() closed the UDP socket.
	if err := srv.ReplyOutput().Write(context.Background(), nil); err == nil {
		t.Fatal("expected error writing nil packet")
	}
	c, dialErr := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(srv.Addr().Port())})
	if dialErr != nil && !errors.Is(dialErr, net.ErrClosed) {
		// On Linux, once the previous socket is closed the port can be rebound.
		t.Fatalf("expected closed socket port %d to be reusable, got: %v", srv.Addr().Port(), dialErr)
	}
	if c != nil {
		_ = c.Close()
	}
}
