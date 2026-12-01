package main

import (
	"bytes"
	"context"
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
}

func TestRunCmdRequiresRemote(t *testing.T) {
	var errOut bytes.Buffer
	cmd := newRootCmd()
	cmd.SetErr(&errOut)
	cmd.SetArgs([]string{"run"})

	if err := cmd.Execute(); err == nil {
		t.Fatal("expected error when --remote is omitted")
	}
}

func TestRunCmdStartsAndStopsCleanly(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	cmd := newRootCmd()
	cmd.SetArgs([]string{
		"run",
		"--listen", "127.0.0.1:0",
		"--remote", "127.0.0.1:9999",
		"--drop-src", "192.0.2.0/24",
		"--drop-payload", "BLOCK",
		"--log-level", "error",
	})

	if err := cmd.ExecuteContext(ctx); err != nil {
		t.Fatalf("run execute: %v", err)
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
