package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/modules/io/udp"
	"github.com/mazdakn/darkoob/starlark/config"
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

func TestWGStatusRedactsKeysByDefault(t *testing.T) {
	const (
		privHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		pskHex  = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
		pubHex  = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	)
	rawUAPI := "private_key=" + privHex + "\nlisten_port=51820\npublic_key=" + pubHex + "\npreshared_key=" + pskHex + "\nerrno=0\n\n"

	redacted := redactUAPIStatus(rawUAPI)
	if strings.Contains(redacted, privHex) || strings.Contains(redacted, pskHex) {
		t.Fatalf("redactUAPIStatus leaked secret keys: %q", redacted)
	}
	if !strings.Contains(redacted, "private_key=[REDACTED]\n") ||
		!strings.Contains(redacted, "preshared_key=[REDACTED]\n") ||
		!strings.Contains(redacted, "public_key="+pubHex+"\n") ||
		!strings.Contains(redacted, "listen_port=51820\n") {
		t.Fatalf("unexpected redacted output: %q", redacted)
	}

	sockPath := filepath.Join(t.TempDir(), "wg0.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Skipf("unix socket listen unavailable: %v", err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				buf := make([]byte, 64)
				_, _ = conn.Read(buf)
				_, _ = io.WriteString(conn, rawUAPI)
			}(c)
		}
	}()

	// Default invocation must redact private_key and preshared_key.
	var defaultOut bytes.Buffer
	cmd := newRootCmd()
	cmd.SetOut(&defaultOut)
	cmd.SetArgs([]string{"wg", "status", "--socket", sockPath})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("wg status default: %v", err)
	}
	if strings.Contains(defaultOut.String(), privHex) || strings.Contains(defaultOut.String(), pskHex) {
		t.Fatalf("wg status leaked keys by default: %q", defaultOut.String())
	}
	if !strings.Contains(defaultOut.String(), "private_key=[REDACTED]") || !strings.Contains(defaultOut.String(), "preshared_key=[REDACTED]") {
		t.Fatalf("expected redacted placeholders, got: %q", defaultOut.String())
	}

	// Explicit --show-keys prints raw secret keys.
	var rawOut bytes.Buffer
	cmdRaw := newRootCmd()
	cmdRaw.SetOut(&rawOut)
	cmdRaw.SetArgs([]string{"wg", "status", "--socket", sockPath, "--show-keys"})
	if err := cmdRaw.Execute(); err != nil {
		t.Fatalf("wg status --show-keys: %v", err)
	}
	if !strings.Contains(rawOut.String(), "private_key="+privHex) || !strings.Contains(rawOut.String(), "preshared_key="+pskHex) {
		t.Fatalf("expected raw keys with --show-keys, got: %q", rawOut.String())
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
		{"version", "extra"},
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

func TestGraphCmd(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "pipeline.star")
	if err := os.WriteFile(cfgPath, []byte(`
srv = io.udp_server("edge", listen = "127.0.0.1:0")
tx  = transform.echo("ec", prefix = "re:")
chain("main", input = srv, transforms = [tx], output = srv.reply)
`), 0o600); err != nil {
		t.Fatalf("write pipeline.star: %v", err)
	}

	var out bytes.Buffer
	cmd := newRootCmd()
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"graph", cfgPath})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("graph mermaid: %v", err)
	}
	if !strings.Contains(out.String(), "flowchart LR") || !strings.Contains(out.String(), "chain: main [ec]") {
		t.Fatalf("unexpected mermaid output:\n%s", out.String())
	}

	out.Reset()
	dotCmd := newRootCmd()
	dotCmd.SetOut(&out)
	dotCmd.SetArgs([]string{"graph", "-c", cfgPath, "--format", "dot"})
	if err := dotCmd.Execute(); err != nil {
		t.Fatalf("graph dot: %v", err)
	}
	if !strings.Contains(out.String(), "digraph darkoob") {
		t.Fatalf("unexpected dot output:\n%s", out.String())
	}

	badCmd := newRootCmd()
	badCmd.SetErr(&bytes.Buffer{})
	badCmd.SetArgs([]string{"graph", cfgPath, "--format", "invalid"})
	if err := badCmd.Execute(); err == nil {
		t.Fatal("expected error for invalid graph format")
	}
}

func TestRunConfigReloadAndMetrics(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "reload.star")

	writeEchoCfg := func(prefix string) {
		t.Helper()
		src := fmt.Sprintf(`
srv = io.udp_server("edge", listen = "127.0.0.1:0")
tx  = transform.echo("ec", prefix = %q)
chain("main", input = srv, transforms = [tx], output = srv.reply)
`, prefix)
		if err := os.WriteFile(cfgPath, []byte(src), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
	}

	writeEchoCfg("v1:")

	type startInfo struct {
		udpAddr     string
		metricsAddr string
	}
	started := make(chan startInfo, 4)
	reloadCh := make(chan os.Signal, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- runConfigFileWithReload(ctx, cfgPath, config.LoadConfig{
			MetricsAddr: "127.0.0.1:0",
			LogLevel:    "error",
		}, nil, reloadCh, func(res *config.Result, metricsAddr string) {
			srv := res.IO["edge"].(*udp.Server)
			started <- startInfo{udpAddr: srv.Addr().String(), metricsAddr: metricsAddr}
		})
	}()

	var s1 startInfo
	select {
	case s1 = <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for initial pipeline start")
	}

	probeEcho := func(addr, msg string) string {
		t.Helper()
		c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatalf("ListenUDP: %v", err)
		}
		defer func() { _ = c.Close() }()
		dst, _ := net.ResolveUDPAddr("udp", addr)
		_, _ = c.WriteToUDP([]byte(msg), dst)
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 128)
		n, _, err := c.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("read echo from %s: %v", addr, err)
		}
		return string(buf[:n])
	}

	if got := probeEcho(s1.udpAddr, "hi"); got != "v1:hi" {
		t.Fatalf("v1 reply = %q; want v1:hi", got)
	}

	// Verify /metrics is live on the bound admin port.
	resp, err := http.Get("http://" + s1.metricsAddr + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	metricsBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(metricsBody), `darkoob_chain_packets_in_total{chain="main"} 1`) {
		t.Fatalf("unexpected /metrics response (%d):\n%s", resp.StatusCode, metricsBody)
	}

	// Invalid config on reload must be rejected while keeping v1 running.
	if err := os.WriteFile(cfgPath, []byte(`this is not valid starlark ((`), 0o600); err != nil {
		t.Fatalf("write invalid config: %v", err)
	}
	reloadCh <- os.Interrupt
	time.Sleep(40 * time.Millisecond)
	if got := probeEcho(s1.udpAddr, "still-v1"); got != "v1:still-v1" {
		t.Fatalf("post-failed-reload reply = %q; want v1:still-v1", got)
	}

	// Valid updated config triggers a clean reload to v2.
	writeEchoCfg("v2:")
	reloadCh <- os.Interrupt

	var s2 startInfo
	select {
	case s2 = <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for reloaded pipeline start")
	}
	if got := probeEcho(s2.udpAddr, "hi"); got != "v2:hi" {
		t.Fatalf("v2 reply = %q; want v2:hi", got)
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("runConfigFileWithReload returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for shutdown")
	}
}

func TestRunConfigReloadRollbackOnRuntimeStartupError(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "rollback.star")

	writeCfg := func(listenAddr, metricsAddr, prefix string) {
		t.Helper()
		src := fmt.Sprintf(`
engine(metrics_addr = %q)
srv = io.udp_server("edge", listen = %q)
tx  = transform.echo("ec", prefix = %q)
chain("main", input = srv, transforms = [tx], output = srv.reply)
`, metricsAddr, listenAddr, prefix)
		if err := os.WriteFile(cfgPath, []byte(src), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
	}

	// Occupy a UDP port and a TCP port so syntactically valid configs targeting
	// them fail during runtime bind after teardown, triggering rollback.
	busyUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP busy: %v", err)
	}
	defer func() { _ = busyUDP.Close() }()

	busyTCP, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenTCP busy: %v", err)
	}
	defer func() { _ = busyTCP.Close() }()

	writeCfg("127.0.0.1:0", "127.0.0.1:0", "v1:")

	started := make(chan string, 4)
	reloadCh := make(chan os.Signal, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- runConfigFileWithReload(ctx, cfgPath, config.LoadConfig{
			LogLevel: "error",
		}, nil, reloadCh, func(res *config.Result, _ string) {
			started <- res.IO["edge"].(*udp.Server).Addr().String()
		})
	}()

	probeEcho := func(addr, msg string) string {
		t.Helper()
		c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatalf("ListenUDP: %v", err)
		}
		defer func() { _ = c.Close() }()
		dst, _ := net.ResolveUDPAddr("udp", addr)
		_, _ = c.WriteToUDP([]byte(msg), dst)
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 128)
		n, _, err := c.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("read echo from %s: %v", addr, err)
		}
		return string(buf[:n])
	}

	select {
	case addr := <-started:
		if got := probeEcho(addr, "ok"); got != "v1:ok" {
			t.Fatalf("initial reply = %q; want v1:ok", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for initial start")
	}

	// 1. New config passes static Validate but fails UDP bind -> must roll back to v1.
	writeCfg(busyUDP.LocalAddr().String(), "127.0.0.1:0", "bad-udp:")
	reloadCh <- os.Interrupt

	select {
	case addr := <-started:
		if got := probeEcho(addr, "after-udp-fail"); got != "v1:after-udp-fail" {
			t.Fatalf("post-UDP-rollback reply = %q; want v1:after-udp-fail", got)
		}
	case err := <-errCh:
		t.Fatalf("pipeline exited instead of rolling back on UDP bind failure: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for rollback after UDP bind failure")
	}

	// 2. New config passes static Validate and UDP bind, but fails admin bind -> must roll back to v1.
	writeCfg("127.0.0.1:0", busyTCP.Addr().String(), "bad-admin:")
	reloadCh <- os.Interrupt

	select {
	case addr := <-started:
		if got := probeEcho(addr, "after-admin-fail"); got != "v1:after-admin-fail" {
			t.Fatalf("post-admin-rollback reply = %q; want v1:after-admin-fail", got)
		}
	case err := <-errCh:
		t.Fatalf("pipeline exited instead of rolling back on admin bind failure: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for rollback after admin bind failure")
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("runConfigFileWithReload returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for shutdown")
	}
}

func TestVarFileLoadingAndPrecedence(t *testing.T) {
	dir := t.TempDir()
	vf1 := filepath.Join(dir, "base.vars")
	vf2 := filepath.Join(dir, "override.vars")
	badVF := filepath.Join(dir, "bad.vars")
	cfgPath := filepath.Join(dir, "pipeline.star")

	if err := os.WriteFile(vf1, []byte("# comment\n\nprivate_key=AQEB==\r\nlisten=127.0.0.1:0\nprefix=from-file1:\n"), 0o600); err != nil {
		t.Fatalf("write vf1: %v", err)
	}
	if err := os.WriteFile(vf2, []byte("prefix=from-file2:\n"), 0o600); err != nil {
		t.Fatalf("write vf2: %v", err)
	}
	if err := os.WriteFile(badVF, []byte("not-a-pair\n"), 0o600); err != nil {
		t.Fatalf("write badVF: %v", err)
	}
	if err := os.WriteFile(cfgPath, []byte(`
srv = io.udp_server("edge", listen = var("listen"))
tx  = transform.echo("ec", prefix = var("prefix"))
if var("private_key") != "AQEB==":
    fail("unexpected private_key")
chain("main", input = srv, transforms = [tx], output = srv.reply)
`), 0o600); err != nil {
		t.Fatalf("write cfgPath: %v", err)
	}

	got, err := loadVars([]string{vf1, vf2}, []string{"prefix=from-cli:"})
	if err != nil {
		t.Fatalf("loadVars: %v", err)
	}
	if got["private_key"] != "AQEB==" || got["listen"] != "127.0.0.1:0" || got["prefix"] != "from-cli:" {
		t.Fatalf("unexpected merged vars: %+v", got)
	}

	// CLI validate works with --var-file.
	var out bytes.Buffer
	cmd := newRootCmd()
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"validate", cfgPath, "--var-file", vf1, "--var-file", vf2})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("validate with --var-file: %v", err)
	}

	// Malformed line and non-regular file (directory) both error cleanly.
	if _, err := loadVars([]string{badVF}, nil); err == nil {
		t.Fatal("expected error for malformed --var-file line")
	}
	if _, err := loadVars([]string{dir}, nil); err == nil {
		t.Fatal("expected error for directory --var-file")
	}
}

func TestRunConfigReloadReReadsVarFiles(t *testing.T) {
	dir := t.TempDir()
	vf := filepath.Join(dir, "secrets.vars")
	cfgPath := filepath.Join(dir, "pipeline.star")

	if err := os.WriteFile(vf, []byte("prefix=v1:\n"), 0o600); err != nil {
		t.Fatalf("write var file: %v", err)
	}
	if err := os.WriteFile(cfgPath, []byte(`
srv = io.udp_server("edge", listen = "127.0.0.1:0")
tx  = transform.echo("ec", prefix = var("prefix"))
chain("main", input = srv, transforms = [tx], output = srv.reply)
`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	initVars, err := loadVars([]string{vf}, nil)
	if err != nil {
		t.Fatalf("loadVars: %v", err)
	}
	started := make(chan string, 4)
	reloadCh := make(chan os.Signal, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- runConfigFileWithReload(
			ctx,
			cfgPath,
			config.LoadConfig{Vars: initVars, LogLevel: "error"},
			func() (map[string]string, error) { return loadVars([]string{vf}, nil) },
			reloadCh,
			func(res *config.Result, _ string) {
				started <- res.IO["edge"].(*udp.Server).Addr().String()
			},
		)
	}()

	probe := func(addr, msg string) string {
		t.Helper()
		c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatalf("ListenUDP: %v", err)
		}
		defer func() { _ = c.Close() }()
		dst, _ := net.ResolveUDPAddr("udp", addr)
		_, _ = c.WriteToUDP([]byte(msg), dst)
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 128)
		n, _, err := c.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("read echo: %v", err)
		}
		return string(buf[:n])
	}

	addr1 := <-started
	if got := probe(addr1, "hi"); got != "v1:hi" {
		t.Fatalf("v1 reply = %q; want v1:hi", got)
	}

	if err := os.WriteFile(vf, []byte("prefix=rotated:\n"), 0o600); err != nil {
		t.Fatalf("rotate var file: %v", err)
	}
	reloadCh <- os.Interrupt

	addr2 := <-started
	if got := probe(addr2, "hi"); got != "rotated:hi" {
		t.Fatalf("rotated reply = %q; want rotated:hi", got)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("runConfigFileWithReload: %v", err)
	}
}
