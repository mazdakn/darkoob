package main

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

func TestRunWithStarlarkConfig(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "pipeline.star")
	script := `
engine(log_level = "warn")
srv = io.udp_server("edge", listen = var("listen", "127.0.0.1:0"))
tx  = transform.echo("echo_tx", prefix = var("prefix", "re:"))
chain("echo", input = srv, transforms = [tx], output = srv.reply)
`
	if err := os.WriteFile(cfgPath, []byte(script), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	// Run with --config and --var.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	runCmd := newRootCmd()
	runCmd.SetArgs([]string{
		"run",
		"--config", cfgPath,
		"--var", "listen=127.0.0.1:0",
		"--var", "prefix=ok:",
		"--log-level", "error",
	})
	if err := runCmd.ExecuteContext(ctx); err != nil {
		t.Fatalf("run with config: %v", err)
	}

	// Positional path works too.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel2()
	posCmd := newRootCmd()
	posCmd.SetArgs([]string{"run", cfgPath})
	if err := posCmd.ExecuteContext(ctx2); err != nil {
		t.Fatalf("run positional config: %v", err)
	}

	// Invalid --log-level returns an error.
	badCmd := newRootCmd()
	badCmd.SetErr(&bytes.Buffer{})
	badCmd.SetArgs([]string{"run", cfgPath, "--log-level", "bogus"})
	if err := badCmd.Execute(); err == nil {
		t.Fatal("expected error for invalid --log-level")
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

func TestCatCmdStartsStopsAndWritesPayloads(t *testing.T) {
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

	// End-to-end: run cat with an ephemeral UDP port and verify written payloads.
	e2eOut := filepath.Join(t.TempDir(), "received.txt")
	runCtx, runCancel := context.WithCancel(context.Background())
	addrCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- runCatWith(runCtx, catConfig{
			listenAddr: "127.0.0.1:0",
			output:     e2eOut,
			delimiter:  "\n",
			sync:       true,
			maxPackets: 2,
			logLevel:   "error",
		}, func(addr string) {
			addrCh <- addr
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
		t.Fatalf("cat run error: %v", err)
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
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "p.star")
	if err := os.WriteFile(cfgPath, []byte(`
srv = io.udp_server("edge", listen = "127.0.0.1:0")
chain("c", input = srv)
`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	badInvocations := [][]string{
		{"run", "-c", cfgPath, cfgPath},
		{"run", cfgPath, "extra"},
		{"validate"},
		{"validate", "-c", cfgPath, cfgPath},
		{"validate", cfgPath, "extra"},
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

func TestValidateCmd(t *testing.T) {
	dir := t.TempDir()
	okPath := filepath.Join(dir, "ok.star")
	badPath := filepath.Join(dir, "bad.star")
	neverCreated := filepath.Join(dir, "should-not-exist.pcap")

	if err := os.WriteFile(okPath, []byte(`
srv = io.udp_server("edge", listen = var("listen", "127.0.0.1:0"))
out = io.pcap("dump", path = var("out"))
chain("c", input = srv, output = out)
`), 0o600); err != nil {
		t.Fatalf("write ok.star: %v", err)
	}
	if err := os.WriteFile(badPath, []byte(`
srv = io.udp_server("edge", listen = "127.0.0.1:0")
chain("c", input = srv, output = srv)
`), 0o600); err != nil {
		t.Fatalf("write bad.star: %v", err)
	}

	var out bytes.Buffer
	cmd := newRootCmd()
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"validate", okPath, "--var", "out=" + neverCreated})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("validate ok.star: %v", err)
	}
	if !strings.Contains(out.String(), okPath+": ok") {
		t.Fatalf("unexpected validate output: %q", out.String())
	}
	if _, err := os.Stat(neverCreated); !os.IsNotExist(err) {
		t.Fatalf("validate must not create %q", neverCreated)
	}

	badCmd := newRootCmd()
	badCmd.SetErr(&bytes.Buffer{})
	badCmd.SetArgs([]string{"validate", "-c", badPath})
	if err := badCmd.Execute(); err == nil {
		t.Fatal("expected validate to fail on invalid pipeline")
	}
}

func TestCatBindFailurePreservesExistingOutputFile(t *testing.T) {
	existing := filepath.Join(t.TempDir(), "keep.txt")
	if err := os.WriteFile(existing, []byte("preserve-me"), 0o600); err != nil {
		t.Fatalf("write existing: %v", err)
	}

	cmd := newRootCmd()
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{
		"cat",
		"--listen", "invalid-listen-addr",
		"--output", existing,
		"--log-level", "error",
	})
	if err := cmd.Execute(); err == nil {
		t.Fatal("expected cat with invalid --listen to fail")
	}
	got, err := os.ReadFile(existing)
	if err != nil {
		t.Fatalf("read existing: %v", err)
	}
	if string(got) != "preserve-me" {
		t.Fatalf("existing file was modified on bind failure: got %q", got)
	}
}
