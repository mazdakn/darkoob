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
	spec := buildEchoSpec(echoConfig{listenAddr: "127.0.0.1:0", logLevel: "error"})
	var srv *udpserver.Server

	err := runSpec(context.Background(), spec, func(res *config.BuildResult) {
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

func TestProxySpecJSONRoundTripAndLogLevelInIR(t *testing.T) {
	spec, err := buildProxySpec(proxyConfig{
		listenAddr:     "127.0.0.1:0",
		remoteAddr:     "127.0.0.1:9999",
		bidirectional:  true,
		sessionTimeout: 45 * time.Second,
		defaultAction:  "accept",
		logLevel:       "warn",
	})
	if err != nil {
		t.Fatalf("buildProxySpec: %v", err)
	}
	if spec.Engine.LogLevel != "warn" {
		t.Fatalf("Engine.LogLevel = %q; want warn", spec.Engine.LogLevel)
	}
	if got, ok := spec.IO["udp-out"].Config["session_timeout"].(string); !ok || got != "45s" {
		t.Fatalf("session_timeout = %#v; want \"45s\"", spec.IO["udp-out"].Config["session_timeout"])
	}

	raw, err := json.Marshal(spec)
	if err != nil {
		t.Fatalf("Marshal proxy spec: %v", err)
	}
	var roundTripped config.Spec
	if err := json.Unmarshal(raw, &roundTripped); err != nil {
		t.Fatalf("Unmarshal proxy spec: %v", err)
	}
	res, err := config.Build(&roundTripped)
	if err != nil {
		t.Fatalf("Build round-tripped proxy spec: %v", err)
	}
	_ = res.Close()
}

func TestCLIAndStarlarkLogLevelInIR(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "pipeline.star")
	script := `
engine(log_level = "warn")
srv = io.udp_server("edge", listen = "127.0.0.1:0")
chain("c", input = srv)
`
	if err := os.WriteFile(cfgPath, []byte(script), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	// Without --log-level flag, Starlark engine.log_level is preserved in IR.
	var out bytes.Buffer
	cmd := newRootCmd()
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"inspect", "--config", cfgPath})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("inspect: %v", err)
	}
	var spec config.Spec
	if err := json.Unmarshal(out.Bytes(), &spec); err != nil {
		t.Fatalf("unmarshal inspect json: %v", err)
	}
	if spec.Engine.LogLevel != "warn" {
		t.Fatalf("spec.Engine.LogLevel = %q; want warn", spec.Engine.LogLevel)
	}

	// Explicit --log-level overrides Starlark engine.log_level in IR.
	out.Reset()
	cmd2 := newRootCmd()
	cmd2.SetOut(&out)
	cmd2.SetArgs([]string{"inspect", "--config", cfgPath, "--log-level", "debug"})
	if err := cmd2.Execute(); err != nil {
		t.Fatalf("inspect with --log-level: %v", err)
	}
	var spec2 config.Spec
	if err := json.Unmarshal(out.Bytes(), &spec2); err != nil {
		t.Fatalf("unmarshal inspect json: %v", err)
	}
	if spec2.Engine.LogLevel != "debug" {
		t.Fatalf("spec2.Engine.LogLevel = %q; want debug", spec2.Engine.LogLevel)
	}

	// Invalid --log-level returns an error.
	cmd3 := newRootCmd()
	cmd3.SetErr(&bytes.Buffer{})
	cmd3.SetArgs([]string{"inspect", "--config", cfgPath, "--log-level", "bogus"})
	if err := cmd3.Execute(); err == nil {
		t.Fatal("expected error for invalid --log-level")
	}
}

func TestCatCmdStartsStopsAndWritesPayloads(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "cat.out")
	spec := buildCatSpec(catConfig{
		listenAddr: "127.0.0.1:0",
		output:     outPath,
		appendMode: true,
		delimiter:  "\n",
		sync:       true,
		maxPackets: 2,
		logLevel:   "warn",
	})
	if err := spec.Validate(); err != nil {
		t.Fatalf("buildCatSpec Validate: %v", err)
	}
	if spec.IO["udp-in"].Type != "udp_server" || spec.IO["file-out"].Type != "file" {
		t.Fatalf("unexpected cat spec: %+v", spec)
	}

	raw, err := json.Marshal(spec)
	if err != nil {
		t.Fatalf("Marshal cat spec: %v", err)
	}
	var roundTripped config.Spec
	if err := json.Unmarshal(raw, &roundTripped); err != nil {
		t.Fatalf("Unmarshal cat spec: %v", err)
	}
	built, err := config.Build(&roundTripped)
	if err != nil {
		t.Fatalf("Build round-tripped cat spec: %v", err)
	}
	_ = built.Close()

	// Default stdout cat starts and stops cleanly.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	cmd := newRootCmd()
	cmd.SetArgs([]string{
		"cat",
		"--listen", "127.0.0.1:0",
		"--log-level", "error",
	})
	if err := cmd.ExecuteContext(ctx); err != nil {
		t.Fatalf("cat execute (default stdout): %v", err)
	}

	// File-backed cat CLI flags start and stop cleanly.
	cliOut := filepath.Join(t.TempDir(), "cli.out")
	ctx2, cancel2 := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel2()
	cmd2 := newRootCmd()
	cmd2.SetArgs([]string{
		"cat",
		"--listen", "127.0.0.1:0",
		"--output", cliOut,
		"--append",
		"--delimiter", "\n",
		"--sync",
		"--max-packets", "2",
		"--log-level", "error",
	})
	if err := cmd2.ExecuteContext(ctx2); err != nil {
		t.Fatalf("cat execute (file output): %v", err)
	}
	if _, err := os.Stat(cliOut); err != nil {
		t.Fatalf("expected cat CLI output file to exist: %v", err)
	}

	// End-to-end: run buildCatSpec with an ephemeral UDP port and verify written payloads.
	e2eOut := filepath.Join(t.TempDir(), "received.txt")
	e2eSpec := buildCatSpec(catConfig{
		listenAddr: "127.0.0.1:0",
		output:     e2eOut,
		delimiter:  "\n",
		sync:       true,
		maxPackets: 2,
		logLevel:   "error",
	})
	runCtx, runCancel := context.WithCancel(context.Background())
	addrCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- runSpec(runCtx, e2eSpec, func(res *config.BuildResult) {
			addrCh <- res.IO["udp-in"].(*udpserver.Server).Addr().String()
		})
	}()

	listenAddr := <-addrCh
	conn, err := net.Dial("udp", listenAddr)
	if err != nil {
		runCancel()
		t.Fatalf("Dial UDP: %v", err)
	}
	defer func() { _ = conn.Close() }()

	for _, msg := range []string{"hello", "world", "ignored-third"} {
		if _, err := conn.Write([]byte(msg)); err != nil {
			runCancel()
			t.Fatalf("write %q: %v", msg, err)
		}
	}

	want := "hello\nworld\n"
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		data, _ := os.ReadFile(e2eOut)
		if string(data) == want {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	runCancel()
	if err := <-errCh; err != nil {
		t.Fatalf("cat runSpec error: %v", err)
	}

	got, err := os.ReadFile(e2eOut)
	if err != nil {
		t.Fatalf("ReadFile %q: %v", e2eOut, err)
	}
	if string(got) != want {
		t.Fatalf("cat output = %q; want %q", string(got), want)
	}

	// Negative --max-packets must fail.
	badCmd := newRootCmd()
	badCmd.SetErr(&bytes.Buffer{})
	badCmd.SetArgs([]string{
		"cat",
		"--listen", "127.0.0.1:0",
		"--max-packets", "-1",
		"--log-level", "error",
	})
	if err := badCmd.Execute(); err == nil {
		t.Fatal("expected error for negative --max-packets")
	}
}

func TestCLIArgValidationConsistency(t *testing.T) {
	// Positional config path works on inspect (matching run).
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "p.star")
	if err := os.WriteFile(cfgPath, []byte(`
srv = io.udp_server("edge", listen = "127.0.0.1:0")
chain("c", input = srv)
`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	var out bytes.Buffer
	ins := newRootCmd()
	ins.SetOut(&out)
	ins.SetArgs([]string{"inspect", cfgPath})
	if err := ins.Execute(); err != nil {
		t.Fatalf("inspect positional path failed: %v", err)
	}

	// Unexpected positional args and conflicting flags are rejected.
	badInvocations := [][]string{
		{"inspect", "-c", cfgPath, cfgPath},
		{"inspect", cfgPath, "extra"},
		{"echo", "extra"},
		{"cat", "extra"},
		{"version", "extra"},
		{"proxy", "-r", "127.0.0.1:9999", "extra"},
		{"wg", "status", "wg0", "--socket", "/tmp/wg0.sock"},
	}
	for _, argv := range badInvocations {
		c := newRootCmd()
		c.SetErr(&bytes.Buffer{})
		c.SetOut(&bytes.Buffer{})
		c.SetArgs(argv)
		if err := c.Execute(); err == nil {
			t.Errorf("expected error for args %v", argv)
		}
	}
}
