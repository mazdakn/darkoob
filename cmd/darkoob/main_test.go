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

	"github.com/mazdakn/darkoob/io/udp"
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
	for _, extra := range [][]string{nil, {"--udp"}} {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		args := []string{
			"echo",
			"--listen", "127.0.0.1:0",
			"--prefix", "re:",
			"--log-level", "error",
		}
		args = append(args, extra...)
		cmd := newRootCmd()
		cmd.SetArgs(args)
		err := cmd.ExecuteContext(ctx)
		cancel()
		if err != nil {
			t.Fatalf("echo execute (%v): %v", extra, err)
		}
	}

	// End-to-end TCP (default) echo.
	tcpCtx, tcpCancel := context.WithCancel(context.Background())
	tcpAddrCh := make(chan string, 1)
	tcpErrCh := make(chan error, 1)
	go func() {
		tcpErrCh <- runEchoWith(tcpCtx, echoConfig{
			listenAddr: "127.0.0.1:0",
			prefix:     "re:",
			logLevel:   "error",
		}, func(addr string) {
			tcpAddrCh <- addr
		})
	}()

	tcpAddr := <-tcpAddrCh
	tcpConn, err := net.DialTimeout("tcp", tcpAddr, 2*time.Second)
	if err != nil {
		tcpCancel()
		t.Fatalf("Dial TCP: %v", err)
	}
	if _, err := tcpConn.Write([]byte("ping")); err != nil {
		_ = tcpConn.Close()
		tcpCancel()
		t.Fatalf("TCP write: %v", err)
	}
	_ = tcpConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 32)
	n, err := io.ReadAtLeast(tcpConn, buf, len("re:ping"))
	_ = tcpConn.Close()
	tcpCancel()
	if err != nil {
		t.Fatalf("TCP read echo: %v", err)
	}
	if string(buf[:n]) != "re:ping" {
		t.Fatalf("TCP echo = %q; want re:ping", buf[:n])
	}
	if err := <-tcpErrCh; err != nil {
		t.Fatalf("TCP echo run error: %v", err)
	}

	// End-to-end UDP (--udp) echo.
	udpCtx, udpCancel := context.WithCancel(context.Background())
	udpAddrCh := make(chan string, 1)
	udpErrCh := make(chan error, 1)
	go func() {
		udpErrCh <- runEchoWith(udpCtx, echoConfig{
			listenAddr: "127.0.0.1:0",
			useUDP:     true,
			prefix:     "u:",
			logLevel:   "error",
		}, func(addr string) {
			udpAddrCh <- addr
		})
	}()

	udpAddr := <-udpAddrCh
	udpConn, err := net.Dial("udp", udpAddr)
	if err != nil {
		udpCancel()
		t.Fatalf("Dial UDP: %v", err)
	}
	if _, err := udpConn.Write([]byte("pong")); err != nil {
		_ = udpConn.Close()
		udpCancel()
		t.Fatalf("UDP write: %v", err)
	}
	_ = udpConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err = udpConn.Read(buf)
	_ = udpConn.Close()
	udpCancel()
	if err != nil {
		t.Fatalf("UDP read echo: %v", err)
	}
	if string(buf[:n]) != "u:pong" {
		t.Fatalf("UDP echo = %q; want u:pong", buf[:n])
	}
	if err := <-udpErrCh; err != nil {
		t.Fatalf("UDP echo run error: %v", err)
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

	// End-to-end: run cat with default TCP listener and verify written payload.
	tcpOut := filepath.Join(t.TempDir(), "received-tcp.txt")
	tcpCtx, tcpCancel := context.WithCancel(context.Background())
	tcpAddrCh := make(chan string, 1)
	tcpErrCh := make(chan error, 1)
	go func() {
		tcpErrCh <- runCatWith(tcpCtx, catConfig{
			listenAddr: "127.0.0.1:0",
			output:     tcpOut,
			delimiter:  "\n",
			sync:       true,
			maxPackets: 1,
			logLevel:   "error",
		}, func(addr string) {
			tcpAddrCh <- addr
		})
	}()

	tcpListenAddr := <-tcpAddrCh
	tcpConn, err := net.DialTimeout("tcp", tcpListenAddr, 2*time.Second)
	if err != nil {
		tcpCancel()
		t.Fatalf("Dial TCP: %v", err)
	}
	if _, err := tcpConn.Write([]byte("hello-tcp")); err != nil {
		_ = tcpConn.Close()
		tcpCancel()
		t.Fatalf("TCP write: %v", err)
	}
	_ = tcpConn.Close()

	wantTCP := "hello-tcp\n"
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		data, _ := os.ReadFile(tcpOut)
		if string(data) == wantTCP {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	tcpCancel()
	if err := <-tcpErrCh; err != nil {
		t.Fatalf("cat TCP run error: %v", err)
	}
	gotTCP, err := os.ReadFile(tcpOut)
	if err != nil {
		t.Fatalf("ReadFile %q: %v", tcpOut, err)
	}
	if string(gotTCP) != wantTCP {
		t.Fatalf("cat TCP output = %q; want %q", string(gotTCP), wantTCP)
	}

	// End-to-end: run cat with --udp on an ephemeral UDP port and verify written payloads.
	e2eOut := filepath.Join(t.TempDir(), "received.txt")
	runCtx, runCancel := context.WithCancel(context.Background())
	addrCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- runCatWith(runCtx, catConfig{
			listenAddr: "127.0.0.1:0",
			useUDP:     true,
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
	deadline = time.Now().Add(2 * time.Second)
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
		errCh <- runConfigFileWithReload(ctx, runConfig{
			configPath:  cfgPath,
			metricsAddr: "127.0.0.1:0",
			logLevel:    "error",
			logLevelSet: true,
		}, reloadCh, func(res *config.Result, metricsAddr string) {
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
