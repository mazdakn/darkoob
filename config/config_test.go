package config_test

import (
	"context"
	"encoding/json"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/config"
	"github.com/mazdakn/darkoob/hook"
	"github.com/mazdakn/darkoob/io/file"
	"github.com/mazdakn/darkoob/io/pcap"
	"github.com/mazdakn/darkoob/io/udpserver"
	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
)

func TestEndpointRefParseAndJSON(t *testing.T) {
	ref, err := config.ParseEndpointRef("edge.reply")
	if err != nil {
		t.Fatalf("ParseEndpointRef: %v", err)
	}
	if ref.Module != "edge" || ref.Port != "reply" || ref.String() != "edge.reply" {
		t.Fatalf("unexpected ref: %+v", ref)
	}

	data, err := json.Marshal(ref)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if string(data) != `"edge.reply"` {
		t.Fatalf("json = %s; want %q", data, "edge.reply")
	}

	var decoded config.EndpointRef
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if decoded != ref {
		t.Fatalf("decoded = %+v; want %+v", decoded, ref)
	}

	for _, bad := range []string{"", ".reply", "edge.", "a.b.c"} {
		if _, err := config.ParseEndpointRef(bad); err == nil {
			t.Errorf("expected error for invalid endpoint ref %q", bad)
		}
	}
}

func TestModuleRefJSONRoundTrip(t *testing.T) {
	named := config.ModuleRef{Ref: "ingress"}
	b, err := json.Marshal(named)
	if err != nil {
		t.Fatalf("marshal named: %v", err)
	}
	var gotNamed config.ModuleRef
	if err := json.Unmarshal(b, &gotNamed); err != nil {
		t.Fatalf("unmarshal named: %v", err)
	}
	if gotNamed.Ref != "ingress" || gotNamed.Inline != nil {
		t.Fatalf("gotNamed = %+v", gotNamed)
	}

	inline := config.ModuleRef{
		Inline: &config.ModuleSpec{
			Type:   "echo",
			Config: map[string]any{"prefix": "hi:"},
		},
	}
	b, err = json.Marshal(inline)
	if err != nil {
		t.Fatalf("marshal inline: %v", err)
	}
	var gotInline config.ModuleRef
	if err := json.Unmarshal(b, &gotInline); err != nil {
		t.Fatalf("unmarshal inline: %v", err)
	}
	if gotInline.Inline == nil || gotInline.Inline.Type != "echo" || gotInline.Inline.Config["prefix"] != "hi:" {
		t.Fatalf("gotInline = %+v", gotInline)
	}
}

func TestSpecValidateErrors(t *testing.T) {
	boolFalse := false
	outRef := func(s string) *config.EndpointRef {
		r, err := config.ParseEndpointRef(s)
		if err != nil {
			t.Fatalf("ParseEndpointRef(%q): %v", s, err)
		}
		return &r
	}

	t.Run("nil spec", func(t *testing.T) {
		var s *config.Spec
		if err := s.Validate(); err == nil {
			t.Fatal("expected error")
		}
	})

	t.Run("no bound inputs", func(t *testing.T) {
		s := config.NewSpec()
		s.IO["in"] = config.ModuleSpec{Type: "udp_server"}
		s.Chains["c"] = config.ChainSpec{}
		if err := s.Validate(); err == nil {
			t.Fatal("expected error for no bound inputs")
		}
	})

	t.Run("duplicate endpoint name across io and chain", func(t *testing.T) {
		s := config.NewSpec()
		s.IO["dup"] = config.ModuleSpec{Type: "udp_server"}
		s.Chains["dup"] = config.ChainSpec{From: []config.EndpointRef{{Module: "dup"}}}
		if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "duplicate endpoint name") {
			t.Fatalf("expected duplicate endpoint error, got %v", err)
		}
	})

	t.Run("unknown transform", func(t *testing.T) {
		s := config.NewSpec()
		s.IO["in"] = config.ModuleSpec{Type: "udp_server"}
		s.Chains["c"] = config.ChainSpec{
			From:       []config.EndpointRef{{Module: "in"}},
			Transforms: []config.ModuleRef{{Ref: "missing"}},
		}
		if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "unknown transform") {
			t.Fatalf("expected unknown transform error, got %v", err)
		}
	})

	t.Run("port on chain target rejected", func(t *testing.T) {
		s := config.NewSpec()
		s.IO["in"] = config.ModuleSpec{Type: "udp_server"}
		s.Chains["sub"] = config.ChainSpec{}
		s.Chains["main"] = config.ChainSpec{
			From: []config.EndpointRef{{Module: "in"}},
			To:   outRef("sub.reply"),
		}
		if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "does not support ports") {
			t.Fatalf("expected port error, got %v", err)
		}
	})

	t.Run("referencing disabled chain rejected", func(t *testing.T) {
		s := config.NewSpec()
		s.IO["in"] = config.ModuleSpec{Type: "udp_server"}
		s.Chains["sub"] = config.ChainSpec{Enabled: &boolFalse}
		s.Chains["main"] = config.ChainSpec{
			From: []config.EndpointRef{{Module: "in"}},
			To:   outRef("sub"),
		}
		if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "disabled chain") {
			t.Fatalf("expected disabled chain error, got %v", err)
		}
	})

	t.Run("synchronous chain cycle detected", func(t *testing.T) {
		s := config.NewSpec()
		s.IO["in"] = config.ModuleSpec{Type: "udp_server"}
		s.Chains["a"] = config.ChainSpec{
			From: []config.EndpointRef{{Module: "in"}},
			To:   outRef("b"),
		}
		s.Chains["b"] = config.ChainSpec{
			To: outRef("a"),
		}
		if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "cycle detected") {
			t.Fatalf("expected cycle error, got %v", err)
		}
	})

	t.Run("fanout cycle detected", func(t *testing.T) {
		s := config.NewSpec()
		s.IO["in"] = config.ModuleSpec{Type: "udp_server"}
		s.FanOuts["fo"] = config.FanOutSpec{
			Branches: []config.EndpointRef{{Module: "a"}},
		}
		s.Chains["a"] = config.ChainSpec{
			From: []config.EndpointRef{{Module: "in"}},
			To:   outRef("fo"),
		}
		if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "cycle detected") {
			t.Fatalf("expected cycle error, got %v", err)
		}
	})

	t.Run("invalid fanout mode and backpressure", func(t *testing.T) {
		s := config.NewSpec()
		s.IO["in"] = config.ModuleSpec{Type: "udp_server"}
		s.IO["out"] = config.ModuleSpec{Type: "udp_client"}
		s.FanOuts["fo"] = config.FanOutSpec{
			Mode:     "bogus",
			Branches: []config.EndpointRef{{Module: "out"}},
		}
		s.Chains["c"] = config.ChainSpec{
			From: []config.EndpointRef{{Module: "in"}},
			To:   outRef("fo"),
		}
		if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "unknown mode") {
			t.Fatalf("expected unknown mode error, got %v", err)
		}

		s.FanOuts["fo"] = config.FanOutSpec{
			Mode:         "broadcast",
			Backpressure: "explode",
			Branches:     []config.EndpointRef{{Module: "out"}},
		}
		if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "unknown backpressure") {
			t.Fatalf("expected unknown backpressure error, got %v", err)
		}
	})
}

func TestBuildSelectiveInstantiationAndCleanup(t *testing.T) {
	// Unused I/O module with an invalid listen address must NOT be instantiated.
	spec := config.NewSpec()
	spec.IO["active"] = config.ModuleSpec{
		Type:   "udp_server",
		Config: map[string]any{"listen": "127.0.0.1:0"},
	}
	spec.IO["unused"] = config.ModuleSpec{
		Type:   "udp_server",
		Config: map[string]any{"listen": "not-a-valid-addr"},
	}
	replyOut := config.EndpointRef{Module: "active", Port: "reply"}
	spec.Chains["echo"] = config.ChainSpec{
		From: []config.EndpointRef{{Module: "active"}},
		Transforms: []config.ModuleRef{
			{Inline: &config.ModuleSpec{Type: "echo"}},
		},
		To: &replyOut,
	}

	res, err := config.Build(spec)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	defer func() { _ = res.Close() }()

	if _, ok := res.IO["unused"]; ok {
		t.Fatal("unused io module should not have been instantiated")
	}
	if _, ok := res.IO["active"]; !ok {
		t.Fatal("active io module should have been instantiated")
	}

	// Verify cleanup on partial build failure: first custom closer opens, second fails.
	var closed atomic.Bool
	reg := config.DefaultRegistry()
	if err := reg.RegisterIO("track_closer", func(_ config.BuildContext, _ string, _ map[string]any) (any, error) {
		return &fakeCloserInput{onClose: func() { closed.Store(true) }}, nil
	}); err != nil {
		t.Fatalf("RegisterIO: %v", err)
	}

	failSpec := config.NewSpec()
	failSpec.IO["a_ok"] = config.ModuleSpec{Type: "track_closer"}
	failSpec.IO["b_bad"] = config.ModuleSpec{
		Type:   "udp_client",
		Config: map[string]any{"unknown_key": true},
	}
	badRef := config.EndpointRef{Module: "b_bad"}
	failSpec.Chains["c"] = config.ChainSpec{
		From: []config.EndpointRef{{Module: "a_ok"}},
		To:   &badRef,
	}

	if _, err := config.Build(failSpec, config.WithRegistry(reg)); err == nil {
		t.Fatal("expected Build error on unknown config key")
	}
	if !closed.Load() {
		t.Fatal("expected already-instantiated io.Closer to be closed on build failure")
	}
}

func TestBuildRoutedFanOutAndFanInEndToEnd(t *testing.T) {
	sinkA, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP sinkA: %v", err)
	}
	defer func() { _ = sinkA.Close() }()

	sinkB, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP sinkB: %v", err)
	}
	defer func() { _ = sinkB.Close() }()

	spec := config.NewSpec()
	spec.IO["in1"] = config.ModuleSpec{Type: "udp_server", Config: map[string]any{"listen": "127.0.0.1:0"}}
	spec.IO["in2"] = config.ModuleSpec{Type: "udp_server", Config: map[string]any{"listen": "127.0.0.1:0"}}
	spec.IO["outA"] = config.ModuleSpec{Type: "udp_client", Config: map[string]any{"remote": sinkA.LocalAddr().String()}}
	spec.IO["outB"] = config.ModuleSpec{Type: "udp_client", Config: map[string]any{"remote": sinkB.LocalAddr().String()}}

	defRef := config.EndpointRef{Module: "outB"}
	spec.FanOuts["router"] = config.FanOutSpec{
		Mode: config.FanOutModeRoute,
		Routes: []config.RouteSpec{
			{
				Name:  "alpha",
				Match: map[string]any{"proto": "udp", "payload": "^ALPHA:"},
				To:    config.EndpointRef{Module: "outA"},
			},
		},
		Default: &defRef,
	}

	routerRef := config.EndpointRef{Module: "router"}
	spec.Chains["merged"] = config.ChainSpec{
		From: []config.EndpointRef{
			{Module: "in1"},
			{Module: "in2"},
		},
		FanInBufferSize: 32,
		To:              &routerRef,
	}

	if dot := spec.FormatDOT(); !strings.Contains(dot, "digraph darkoob") || !strings.Contains(dot, "fan-in") {
		t.Fatalf("unexpected DOT output:\n%s", dot)
	}

	res, err := config.Build(spec)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	if err := res.Engine.Start(context.Background()); err != nil {
		_ = res.Close()
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := res.Engine.Stop(stopCtx); err != nil {
			t.Errorf("Stop: %v", err)
		}
	}()

	srv1 := res.IO["in1"].(*udpserver.Server)
	srv2 := res.IO["in2"].(*udpserver.Server)

	sender, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP sender: %v", err)
	}
	defer func() { _ = sender.Close() }()

	if _, err := sender.WriteToUDPAddrPort([]byte("ALPHA:from-1"), srv1.Addr()); err != nil {
		t.Fatalf("write srv1: %v", err)
	}
	if _, err := sender.WriteToUDPAddrPort([]byte("BETA:from-2"), srv2.Addr()); err != nil {
		t.Fatalf("write srv2: %v", err)
	}

	buf := make([]byte, 64)
	_ = sinkA.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := sinkA.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("sinkA read: %v", err)
	}
	if string(buf[:n]) != "ALPHA:from-1" {
		t.Errorf("sinkA = %q; want ALPHA:from-1", buf[:n])
	}

	_ = sinkB.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err = sinkB.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("sinkB read: %v", err)
	}
	if string(buf[:n]) != "BETA:from-2" {
		t.Errorf("sinkB = %q; want BETA:from-2", buf[:n])
	}
}

func TestBuildReplyPortRequiresBidirectional(t *testing.T) {
	spec := config.NewSpec()
	spec.IO["srv"] = config.ModuleSpec{Type: "udp_server", Config: map[string]any{"listen": "127.0.0.1:0"}}
	spec.IO["cli"] = config.ModuleSpec{Type: "udp_client", Config: map[string]any{"remote": "127.0.0.1:9999", "bidirectional": false}}
	cliRef := config.EndpointRef{Module: "cli"}
	srvReply := config.EndpointRef{Module: "srv", Port: "reply"}
	spec.Chains["fwd"] = config.ChainSpec{From: []config.EndpointRef{{Module: "srv"}}, To: &cliRef}
	spec.Chains["rev"] = config.ChainSpec{From: []config.EndpointRef{{Module: "cli", Port: "reply"}}, To: &srvReply}

	_, err := config.Build(spec)
	if err == nil || !strings.Contains(err.Error(), "bidirectional") {
		t.Fatalf("expected bidirectional error, got %v", err)
	}
}

type fakeCloserInput struct {
	onClose func()
}

func (f *fakeCloserInput) Name() string { return "fake" }
func (f *fakeCloserInput) Run(ctx context.Context, _ module.EmitFunc) error {
	<-ctx.Done()
	return nil
}
func (f *fakeCloserInput) Close() error {
	if f.onClose != nil {
		f.onClose()
	}
	return nil
}
func (f *fakeCloserInput) Write(_ context.Context, _ *packet.Packet) error { return nil }

type noopHook struct{}

func (noopHook) Name() string { return "u" }
func (noopHook) Run(_ context.Context, _ *hook.Context) (hook.Action, error) {
	return hook.Allow, nil
}

func TestHooksValidationReachabilityAndCustomModule(t *testing.T) {
	// Unknown hook reference fails validation.
	spec := config.NewSpec()
	spec.IO["srv"] = config.ModuleSpec{
		Type:   "udp_server",
		Config: map[string]any{"listen": "127.0.0.1:0"},
		Hooks:  map[string][]config.ModuleRef{"client_accept": {{Ref: "missing"}}},
	}
	spec.Chains["c"] = config.ChainSpec{From: []config.EndpointRef{{Module: "srv"}}}
	if err := spec.Validate(); err == nil || !strings.Contains(err.Error(), "unknown hook") {
		t.Fatalf("expected unknown hook error, got %v", err)
	}

	// Unsupported hook event on udp_server fails build.
	spec.Hooks["h"] = config.ModuleSpec{
		Type:   "starlark",
		Config: map[string]any{"code": "def hook(ctx): return ALLOW"},
	}
	spec.IO["srv"] = config.ModuleSpec{
		Type:   "udp_server",
		Config: map[string]any{"listen": "127.0.0.1:0"},
		Hooks:  map[string][]config.ModuleRef{"bad_event": {{Ref: "h"}}},
	}
	if _, err := config.Build(spec); err == nil || !strings.Contains(err.Error(), "unsupported hook event") {
		t.Fatalf("expected unsupported hook event error, got %v", err)
	}

	// Hooks on a module without hook support fail build cleanly.
	spec2 := config.NewSpec()
	spec2.Hooks["h"] = config.ModuleSpec{
		Type:   "starlark",
		Config: map[string]any{"code": "def hook(ctx): return ALLOW"},
	}
	spec2.IO["srv"] = config.ModuleSpec{
		Type:   "udp_server",
		Config: map[string]any{"listen": "127.0.0.1:0"},
	}
	spec2.Transforms["ec"] = config.ModuleSpec{
		Type:  "echo",
		Hooks: map[string][]config.ModuleRef{"any": {{Ref: "h"}}},
	}
	spec2.Chains["c"] = config.ChainSpec{
		From:       []config.EndpointRef{{Module: "srv"}},
		Transforms: []config.ModuleRef{{Ref: "ec"}},
	}
	if _, err := config.Build(spec2); err == nil || !strings.Contains(err.Error(), "does not support hooks") {
		t.Fatalf("expected does not support hooks error, got %v", err)
	}

	// Custom module receives resolved hooks via BuildContext.Hooks and unused
	// hooks are skipped by Reachable().
	reg := config.DefaultRegistry()
	var unusedBuilt atomic.Bool
	if err := reg.RegisterHook("unused_test", func(_ config.BuildContext, _ string, _ map[string]any) (hook.Hook, error) {
		unusedBuilt.Store(true)
		return noopHook{}, nil
	}); err != nil {
		t.Fatalf("RegisterHook: %v", err)
	}
	var gotCustomHooks int
	if err := reg.RegisterIO("custom_in", func(ctx config.BuildContext, _ string, _ map[string]any) (any, error) {
		gotCustomHooks = len(ctx.Hooks["on_custom"])
		return &fakeCloserInput{}, nil
	}); err != nil {
		t.Fatalf("RegisterIO: %v", err)
	}

	spec3 := config.NewSpec()
	spec3.Hooks["used"] = config.ModuleSpec{
		Type:   "starlark",
		Config: map[string]any{"code": "def hook(ctx): return ALLOW"},
	}
	spec3.Hooks["unused"] = config.ModuleSpec{Type: "unused_test"}
	spec3.IO["in"] = config.ModuleSpec{
		Type: "custom_in",
		Hooks: map[string][]config.ModuleRef{
			"on_custom": {
				{Ref: "used"},
				{Inline: &config.ModuleSpec{Type: "starlark", Config: map[string]any{"code": "def hook(ctx): return ALLOW"}}},
			},
		},
	}
	spec3.Chains["c"] = config.ChainSpec{From: []config.EndpointRef{{Module: "in"}}}
	res, err := config.Build(spec3, config.WithRegistry(reg))
	if err != nil {
		t.Fatalf("Build custom: %v", err)
	}
	_ = res.Close()
	if gotCustomHooks != 2 {
		t.Fatalf("gotCustomHooks = %d; want 2", gotCustomHooks)
	}
	if unusedBuilt.Load() {
		t.Fatal("unreachable hook should not have been instantiated")
	}
}

func TestBuildPCAPAndAFPacketValidation(t *testing.T) {
	t.Run("pcap built and wired as output", func(t *testing.T) {
		outPath := filepath.Join(t.TempDir(), "tap.pcap")
		spec := config.NewSpec()
		spec.IO["srv"] = config.ModuleSpec{
			Type:   "udp_server",
			Config: map[string]any{"listen": "127.0.0.1:0"},
		}
		spec.IO["dump"] = config.ModuleSpec{
			Type: "pcap",
			Config: map[string]any{
				"path":        outPath,
				"snaplen":     1500,
				"link_type":   "raw",
				"sync":        true,
				"max_packets": 10,
			},
		}
		spec.Chains["tap"] = config.ChainSpec{
			From: []config.EndpointRef{{Module: "srv"}},
			To:   &config.EndpointRef{Module: "dump"},
		}

		res, err := config.Build(spec)
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		pw, ok := res.IO["dump"].(*pcap.Writer)
		if !ok {
			t.Fatalf("expected *pcap.Writer, got %T", res.IO["dump"])
		}
		if pw.SnapLen() != 1500 || pw.LinkType() != pcap.LinkTypeRaw {
			t.Fatalf("unexpected pcap config: snap=%d lt=%d", pw.SnapLen(), pw.LinkType())
		}
		if err := res.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		info, err := os.Stat(outPath)
		if err != nil || info.Size() != 24 {
			t.Fatalf("expected 24-byte pcap header file, got info=%v err=%v", info, err)
		}
	})

	t.Run("pcap config errors", func(t *testing.T) {
		cases := []struct {
			name string
			cfg  map[string]any
		}{
			{"missing path", map[string]any{}},
			{"unknown key", map[string]any{"path": filepath.Join(t.TempDir(), "x.pcap"), "bogus": true}},
			{"bad link_type", map[string]any{"path": filepath.Join(t.TempDir(), "x.pcap"), "link_type": "invalid"}},
			{"bad snaplen", map[string]any{"path": filepath.Join(t.TempDir(), "x.pcap"), "snaplen": 0}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				spec := config.NewSpec()
				spec.IO["srv"] = config.ModuleSpec{Type: "udp_server", Config: map[string]any{"listen": "127.0.0.1:0"}}
				spec.IO["dump"] = config.ModuleSpec{Type: "pcap", Config: tc.cfg}
				spec.Chains["c"] = config.ChainSpec{
					From: []config.EndpointRef{{Module: "srv"}},
					To:   &config.EndpointRef{Module: "dump"},
				}
				if _, err := config.Build(spec); err == nil {
					t.Fatalf("expected Build error for %s", tc.name)
				}
			})
		}
	})

	t.Run("afpacket config validation errors", func(t *testing.T) {
		cases := []struct {
			name string
			cfg  map[string]any
		}{
			{"unknown key", map[string]any{"bogus": 1}},
			{"empty iface", map[string]any{"iface": ""}},
			{"bad snaplen", map[string]any{"snaplen": 0}},
			{"negative max_packets", map[string]any{"max_packets": -1}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				spec := config.NewSpec()
				spec.IO["cap"] = config.ModuleSpec{Type: "afpacket", Config: tc.cfg}
				spec.Chains["c"] = config.ChainSpec{From: []config.EndpointRef{{Module: "cap"}}}
				if _, err := config.Build(spec); err == nil {
					t.Fatalf("expected Build error for %s", tc.name)
				}
			})
		}
	})
}

func TestEngineLogLevelValidation(t *testing.T) {
	spec := config.NewSpec()
	spec.Engine.LogLevel = "verbose"
	spec.IO["srv"] = config.ModuleSpec{Type: "udp_server", Config: map[string]any{"listen": "127.0.0.1:0"}}
	spec.Chains["c"] = config.ChainSpec{From: []config.EndpointRef{{Module: "srv"}}}

	if err := spec.Validate(); err == nil || !strings.Contains(err.Error(), "engine.log_level") {
		t.Fatalf("expected engine.log_level validation error, got %v", err)
	}

	spec.Engine.LogLevel = "debug"
	res, err := config.Build(spec)
	if err != nil {
		t.Fatalf("Build with debug log_level: %v", err)
	}
	defer func() { _ = res.Close() }()
	if res.Logger == nil {
		t.Fatal("expected non-nil BuildResult.Logger")
	}
}

func TestFlowSpecValidationAndBuild(t *testing.T) {
	spec := config.NewSpec()
	spec.Flows = &config.FlowSpec{
		MaxFlows:       1024,
		UDPTimeout:     "30s",
		TCPTimeout:     "2m",
		ClosingTimeout: "10s",
	}
	spec.IO["srv"] = config.ModuleSpec{Type: "udp_server", Config: map[string]any{"listen": "127.0.0.1:0"}}
	spec.IO["cli"] = config.ModuleSpec{Type: "udp_client", Config: map[string]any{"remote": "127.0.0.1:9999", "bidirectional": true}}
	spec.Transforms["fw"] = config.ModuleSpec{
		Type: "filter",
		Config: map[string]any{
			"default_action": "drop",
			"rules": []map[string]any{
				{"name": "est", "state": "established", "direction": "reverse", "action": "accept"},
			},
		},
	}
	cliRef := config.EndpointRef{Module: "cli"}
	spec.Chains["fwd"] = config.ChainSpec{
		From:       []config.EndpointRef{{Module: "srv"}},
		Transforms: []config.ModuleRef{{Ref: "fw"}},
		To:         &cliRef,
	}

	res, err := config.Build(spec)
	if err != nil {
		t.Fatalf("Build with FlowSpec: %v", err)
	}
	defer func() { _ = res.Close() }()
	if res.Flows == nil || res.Engine.FlowTable() != res.Flows {
		t.Fatal("expected BuildResult.Flows wired into Engine")
	}

	// Invalid duration rejected statically.
	badSpec := config.NewSpec()
	badSpec.Flows = &config.FlowSpec{UDPTimeout: "not-a-duration"}
	badSpec.IO["srv"] = config.ModuleSpec{Type: "udp_server", Config: map[string]any{"listen": "127.0.0.1:0"}}
	badSpec.Chains["c"] = config.ChainSpec{From: []config.EndpointRef{{Module: "srv"}}}
	if err := badSpec.Validate(); err == nil || !strings.Contains(err.Error(), "flows.udp_timeout") {
		t.Fatalf("expected flows.udp_timeout error, got %v", err)
	}
}

func TestBuildFileValidation(t *testing.T) {
	t.Run("file built and wired as output with path", func(t *testing.T) {
		outPath := filepath.Join(t.TempDir(), "payloads.txt")
		spec := config.NewSpec()
		spec.IO["srv"] = config.ModuleSpec{
			Type:   "udp_server",
			Config: map[string]any{"listen": "127.0.0.1:0"},
		}
		spec.IO["sink"] = config.ModuleSpec{
			Type: "file",
			Config: map[string]any{
				"path":        outPath,
				"append":      true,
				"delimiter":   "\n",
				"sync":        true,
				"max_packets": 10,
			},
		}
		spec.Chains["cat"] = config.ChainSpec{
			From: []config.EndpointRef{{Module: "srv"}},
			To:   &config.EndpointRef{Module: "sink"},
		}

		res, err := config.Build(spec)
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		fw, ok := res.IO["sink"].(*file.Writer)
		if !ok {
			t.Fatalf("expected *file.Writer, got %T", res.IO["sink"])
		}
		if fw.Path() != outPath {
			t.Fatalf("Path = %q; want %q", fw.Path(), outPath)
		}
		if err := res.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if _, err := os.Stat(outPath); err != nil {
			t.Fatalf("expected output file to exist: %v", err)
		}
	})

	t.Run("file defaults to stdout when path omitted", func(t *testing.T) {
		spec := config.NewSpec()
		spec.IO["srv"] = config.ModuleSpec{
			Type:   "udp_server",
			Config: map[string]any{"listen": "127.0.0.1:0"},
		}
		spec.IO["sink"] = config.ModuleSpec{Type: "file"}
		spec.Chains["cat"] = config.ChainSpec{
			From: []config.EndpointRef{{Module: "srv"}},
			To:   &config.EndpointRef{Module: "sink"},
		}

		res, err := config.Build(spec)
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		defer func() { _ = res.Close() }()
		fw, ok := res.IO["sink"].(*file.Writer)
		if !ok {
			t.Fatalf("expected *file.Writer, got %T", res.IO["sink"])
		}
		if fw.Path() != file.PathStdout {
			t.Fatalf("Path = %q; want %q", fw.Path(), file.PathStdout)
		}
	})

	t.Run("file config errors", func(t *testing.T) {
		cases := []struct {
			name string
			cfg  map[string]any
		}{
			{"unknown key", map[string]any{"bogus": true}},
			{"bad append type", map[string]any{"append": "yes"}},
			{"bad delimiter type", map[string]any{"delimiter": 123}},
			{"negative max_packets", map[string]any{"max_packets": -1}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				spec := config.NewSpec()
				spec.IO["srv"] = config.ModuleSpec{Type: "udp_server", Config: map[string]any{"listen": "127.0.0.1:0"}}
				spec.IO["sink"] = config.ModuleSpec{Type: "file", Config: tc.cfg}
				spec.Chains["c"] = config.ChainSpec{
					From: []config.EndpointRef{{Module: "srv"}},
					To:   &config.EndpointRef{Module: "sink"},
				}
				if _, err := config.Build(spec); err == nil {
					t.Fatalf("expected Build error for %s", tc.name)
				}
			})
		}
	})

	t.Run("file rejects unsupported hooks", func(t *testing.T) {
		spec := config.NewSpec()
		spec.IO["srv"] = config.ModuleSpec{Type: "udp_server", Config: map[string]any{"listen": "127.0.0.1:0"}}
		spec.IO["sink"] = config.ModuleSpec{
			Type: "file",
			Hooks: map[string][]config.ModuleRef{
				"write": {{Inline: &config.ModuleSpec{Type: "starlark", Config: map[string]any{"code": "def hook(ctx): pass"}}}},
			},
		}
		spec.Chains["c"] = config.ChainSpec{
			From: []config.EndpointRef{{Module: "srv"}},
			To:   &config.EndpointRef{Module: "sink"},
		}
		if _, err := config.Build(spec); err == nil || !strings.Contains(err.Error(), "does not support hooks") {
			t.Fatalf("expected unsupported hooks error, got %v", err)
		}
	})
}

func TestValidateRejectsDuplicateInputBindingsAndInvalidRouteMatch(t *testing.T) {
	// Duplicate input across two enabled chains.
	dupAcross := config.NewSpec()
	dupAcross.IO["srv"] = config.ModuleSpec{Type: "udp_server", Config: map[string]any{"listen": "127.0.0.1:0"}}
	dupAcross.Chains["c1"] = config.ChainSpec{From: []config.EndpointRef{{Module: "srv"}}}
	dupAcross.Chains["c2"] = config.ChainSpec{From: []config.EndpointRef{{Module: "srv"}}}
	if err := dupAcross.Validate(); err == nil || !strings.Contains(err.Error(), "already bound") {
		t.Fatalf("expected duplicate input across chains error, got %v", err)
	}

	// Duplicate input within a single chain's From list.
	dupWithin := config.NewSpec()
	dupWithin.IO["srv"] = config.ModuleSpec{Type: "udp_server", Config: map[string]any{"listen": "127.0.0.1:0"}}
	dupWithin.Chains["c1"] = config.ChainSpec{
		From: []config.EndpointRef{{Module: "srv"}, {Module: "srv"}},
	}
	if err := dupWithin.Validate(); err == nil || !strings.Contains(err.Error(), "duplicate input binding") {
		t.Fatalf("expected duplicate input within chain error, got %v", err)
	}

	// Invalid route match key must be caught statically by Validate().
	badRoute := config.NewSpec()
	badRoute.IO["srv"] = config.ModuleSpec{Type: "udp_server", Config: map[string]any{"listen": "127.0.0.1:0"}}
	badRoute.IO["out"] = config.ModuleSpec{Type: "file"}
	badRoute.FanOuts["router"] = config.FanOutSpec{
		Mode: config.FanOutModeRoute,
		Routes: []config.RouteSpec{
			{
				Name:  "bad",
				Match: map[string]any{"unknown_matcher": "x"},
				To:    config.EndpointRef{Module: "out"},
			},
		},
	}
	routerRef := config.EndpointRef{Module: "router"}
	badRoute.Chains["c1"] = config.ChainSpec{
		From: []config.EndpointRef{{Module: "srv"}},
		To:   &routerRef,
	}
	if err := badRoute.Validate(); err == nil || !strings.Contains(err.Error(), "unknown config key") {
		t.Fatalf("expected route match validation error, got %v", err)
	}
}

type orderCloserHook struct {
	name   string
	closed *[]string
}

func (h *orderCloserHook) Name() string { return h.name }
func (h *orderCloserHook) Run(_ context.Context, _ *hook.Context) (hook.Action, error) {
	return hook.Allow, nil
}
func (h *orderCloserHook) Close() error {
	*h.closed = append(*h.closed, h.name)
	return nil
}

type orderCloserTx struct {
	name   string
	closed *[]string
}

func (tx *orderCloserTx) Name() string { return tx.name }
func (tx *orderCloserTx) Process(_ context.Context, p *packet.Packet) (*packet.Packet, module.Action, error) {
	return p, module.Continue, nil
}
func (tx *orderCloserTx) Close() error {
	*tx.closed = append(*tx.closed, tx.name)
	return nil
}

func TestBuildResultClosesInLIFOOrder(t *testing.T) {
	var order []string
	reg := config.DefaultRegistry()
	if err := reg.RegisterHook("order_hook", func(_ config.BuildContext, name string, _ map[string]any) (hook.Hook, error) {
		return &orderCloserHook{name: name, closed: &order}, nil
	}); err != nil {
		t.Fatalf("RegisterHook: %v", err)
	}
	if err := reg.RegisterTransform("order_tx", func(_ config.BuildContext, name string, _ map[string]any) (module.Transformer, error) {
		return &orderCloserTx{name: name, closed: &order}, nil
	}); err != nil {
		t.Fatalf("RegisterTransform: %v", err)
	}

	spec := config.NewSpec()
	spec.Hooks["h1"] = config.ModuleSpec{Type: "order_hook"}
	spec.IO["srv"] = config.ModuleSpec{Type: "udp_server", Config: map[string]any{"listen": "127.0.0.1:0"}}
	spec.Transforms["tx1"] = config.ModuleSpec{
		Type:  "order_tx",
		Hooks: map[string][]config.ModuleRef{"packet": {{Ref: "h1"}}},
	}
	spec.Chains["c"] = config.ChainSpec{
		From:       []config.EndpointRef{{Module: "srv"}},
		Transforms: []config.ModuleRef{{Ref: "tx1"}},
	}

	res, err := config.Build(spec, config.WithRegistry(reg))
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if err := res.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if len(order) != 2 || order[0] != "tx1" || order[1] != "h1" {
		t.Fatalf("close order = %v; want [tx1 h1] (LIFO)", order)
	}
}

func TestDurationParsingRejectsNaNInfAndOverflow(t *testing.T) {
	badDurations := []any{
		math.NaN(),
		math.Inf(1),
		math.Inf(-1),
		int64(math.MaxInt64),
		float64(1e15),
		float64(1e-12),
	}
	for _, val := range badDurations {
		spec := config.NewSpec()
		spec.IO["srv"] = config.ModuleSpec{
			Type: "udp_server",
			Config: map[string]any{
				"listen":         "127.0.0.1:0",
				"client_timeout": val,
			},
		}
		spec.Chains["c"] = config.ChainSpec{From: []config.EndpointRef{{Module: "srv"}}}
		if _, err := config.Build(spec); err == nil {
			t.Errorf("expected Build error for client_timeout=%v", val)
		}
	}
}

func TestConfigValidationAndBuilderPolish(t *testing.T) {
	// Port names containing '.' are rejected in both From and To.
	spec := config.NewSpec()
	spec.IO["srv"] = config.ModuleSpec{Type: "udp_server", Config: map[string]any{"listen": "127.0.0.1:0"}}
	spec.Chains["c"] = config.ChainSpec{From: []config.EndpointRef{{Module: "srv", Port: "a.b"}}}
	if err := spec.Validate(); err == nil || !strings.Contains(err.Error(), "must not contain '.'") {
		t.Fatalf("expected dot port error, got %v", err)
	}

	// Unreachable FanOut is skipped by Validate and omitted from FormatDOT.
	spec2 := config.NewSpec()
	spec2.IO["srv"] = config.ModuleSpec{Type: "udp_server", Config: map[string]any{"listen": "127.0.0.1:0"}}
	spec2.IO["unused"] = config.ModuleSpec{Type: "file"}
	spec2.FanOuts["orphan"] = config.FanOutSpec{Mode: "bogus"}
	spec2.Chains["c"] = config.ChainSpec{From: []config.EndpointRef{{Module: "srv"}}}
	if err := spec2.Validate(); err != nil {
		t.Fatalf("expected unreachable fanout to be skipped, got %v", err)
	}
	dot := spec2.FormatDOT()
	if strings.Contains(dot, "orphan") || strings.Contains(dot, "unused") {
		t.Fatalf("FormatDOT should omit unreachable nodes, got:\n%s", dot)
	}

	// Named hook used by transform receives non-nil ctx.Flows when Flows is enabled,
	// and broader integer types work in link_type and proto matchers.
	reg := config.DefaultRegistry()
	var sawFlows atomic.Bool
	if err := reg.RegisterHook("check_flows_hook", func(ctx config.BuildContext, _ string, _ map[string]any) (hook.Hook, error) {
		sawFlows.Store(ctx.Flows != nil)
		return noopHook{}, nil
	}); err != nil {
		t.Fatalf("RegisterHook: %v", err)
	}

	spec3 := config.NewSpec()
	spec3.Engine.DefaultBufferSize = 64
	spec3.Flows = &config.FlowSpec{}
	spec3.Hooks["named_h"] = config.ModuleSpec{Type: "check_flows_hook"}
	spec3.IO["srv"] = config.ModuleSpec{Type: "udp_server", Config: map[string]any{"listen": "127.0.0.1:0"}}
	spec3.IO["cap"] = config.ModuleSpec{
		Type: "pcap",
		Config: map[string]any{
			"path":      filepath.Join(t.TempDir(), "t.pcap"),
			"link_type": uint16(101),
		},
	}
	spec3.Transforms["flt"] = config.ModuleSpec{
		Type: "filter",
		Config: map[string]any{
			"rules": []any{
				map[string]any{"name": "udp", "proto": uint8(17), "action": "accept"},
			},
		},
	}
	spec3.Transforms["pt"] = config.ModuleSpec{
		Type:  "passthrough",
		Hooks: map[string][]config.ModuleRef{"packet": {{Ref: "named_h"}}},
	}
	foRef := config.EndpointRef{Module: "tee"}
	spec3.FanOuts["tee"] = config.FanOutSpec{
		Branches: []config.EndpointRef{{Module: "cap"}},
	}
	spec3.Chains["c"] = config.ChainSpec{
		From:       []config.EndpointRef{{Module: "srv"}},
		Transforms: []config.ModuleRef{{Ref: "flt"}, {Ref: "pt"}},
		To:         &foRef,
	}
	res, err := config.Build(spec3, config.WithRegistry(reg))
	if err != nil {
		t.Fatalf("Build spec3: %v", err)
	}
	defer func() { _ = res.Close() }()
	if !sawFlows.Load() {
		t.Fatal("expected named non-flow hook to receive non-nil ctx.Flows")
	}
}
