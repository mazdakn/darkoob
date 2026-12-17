package file_test

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/config"
	darkoobstarlark "github.com/mazdakn/darkoob/config/starlark"
	"github.com/mazdakn/darkoob/io/udpserver"
)

func TestEndToEndStarlarkUDPToFileSink(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "payloads.bin")

	script := `
srv = io.udp_server("edge", listen = "127.0.0.1:0")
flt = transform.filter(
    "ingress",
    default_action = "accept",
    rules = [
        rule(name = "drop-noise", payload = "NOISE", action = "drop"),
    ],
)
sink = io.file("sink", path = var("out"), delimiter = "\n", sync = True)

chain("cat", input = srv, transforms = [flt], output = sink)
`
	spec, err := darkoobstarlark.Load("cat.star", script, darkoobstarlark.WithVars(map[string]string{
		"out": outPath,
	}))
	if err != nil {
		t.Fatalf("starlark.Load: %v", err)
	}
	res, err := config.Build(spec)
	if err != nil {
		t.Fatalf("config.Build: %v", err)
	}
	defer func() { _ = res.Close() }()

	if err := res.Engine.Start(context.Background()); err != nil {
		t.Fatalf("Engine.Start: %v", err)
	}

	srv := res.IO["edge"].(*udpserver.Server)
	sender, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP sender: %v", err)
	}
	defer func() { _ = sender.Close() }()

	for _, msg := range []string{"alpha", "NOISE-skip", "beta"} {
		if _, err := sender.WriteToUDPAddrPort([]byte(msg), srv.Addr()); err != nil {
			t.Fatalf("sender write %q: %v", msg, err)
		}
	}

	want := "alpha\nbeta\n"
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		data, _ := os.ReadFile(outPath)
		if string(data) == want {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := res.Engine.Stop(stopCtx); err != nil {
		t.Fatalf("Engine.Stop: %v", err)
	}

	got, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(got) != want {
		t.Fatalf("file sink contents = %q; want %q", string(got), want)
	}
}
