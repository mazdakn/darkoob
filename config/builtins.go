package config

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"go.starlark.net/starlark"
	"go.starlark.net/starlarkstruct"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/flow"
	flowstarlark "github.com/mazdakn/darkoob/flow/starlark"
	"github.com/mazdakn/darkoob/internal/logutil"
	"github.com/mazdakn/darkoob/internal/netutil"
	"github.com/mazdakn/darkoob/internal/starutil"
	"github.com/mazdakn/darkoob/io/afpacket"
	"github.com/mazdakn/darkoob/io/file"
	"github.com/mazdakn/darkoob/io/pcap"
	"github.com/mazdakn/darkoob/io/pktgen"
	"github.com/mazdakn/darkoob/io/tcp"
	"github.com/mazdakn/darkoob/io/tun"
	"github.com/mazdakn/darkoob/io/udp"
	"github.com/mazdakn/darkoob/io/wireguard"
	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/transform/echo"
	"github.com/mazdakn/darkoob/transform/fault"
	"github.com/mazdakn/darkoob/transform/filter"
	"github.com/mazdakn/darkoob/transform/inspect"
	"github.com/mazdakn/darkoob/transform/ratelimit"
	starlarktx "github.com/mazdakn/darkoob/transform/starlark"
)

func (e *scriptEnv) predeclared() starlark.StringDict {
	varsDict := starlark.NewDict(len(e.vars))
	for _, k := range slices.Sorted(maps.Keys(e.vars)) {
		_ = varsDict.SetKey(starlark.String(k), starlark.String(e.vars[k]))
	}
	varsDict.Freeze()

	ioMod := &starlarkstruct.Module{
		Name: "io",
		Members: starlark.StringDict{
			"udp_server":  starlark.NewBuiltin("io.udp_server", e.builtinUDPServer),
			"udp_client":  starlark.NewBuiltin("io.udp_client", e.builtinUDPClient),
			"tcp_server":  starlark.NewBuiltin("io.tcp_server", e.builtinTCPServer),
			"tcp_client":  starlark.NewBuiltin("io.tcp_client", e.builtinTCPClient),
			"afpacket":    starlark.NewBuiltin("io.afpacket", e.builtinAFPacket),
			"file":        starlark.NewBuiltin("io.file", e.builtinFile),
			"pcap":        starlark.NewBuiltin("io.pcap", e.builtinPCAP),
			"pcap_reader": starlark.NewBuiltin("io.pcap_reader", e.builtinPCAPReader),
			"pktgen":      starlark.NewBuiltin("io.pktgen", e.builtinPktGen),
			"tun":         starlark.NewBuiltin("io.tun", e.builtinTUN),
			"wireguard":   starlark.NewBuiltin("io.wireguard", e.builtinWireGuard),
		},
	}

	txMod := &starlarkstruct.Module{
		Name: "transform",
		Members: starlark.StringDict{
			"filter":    starlark.NewBuiltin("transform.filter", e.builtinFilter),
			"echo":      starlark.NewBuiltin("transform.echo", e.builtinEcho),
			"fault":     starlark.NewBuiltin("transform.fault", e.builtinFault),
			"inspect":   starlark.NewBuiltin("transform.inspect", e.builtinInspect),
			"ratelimit": starlark.NewBuiltin("transform.ratelimit", e.builtinRateLimit),
			"starlark":  starlark.NewBuiltin("transform.starlark", e.builtinStarlarkTransform),
		},
	}

	return starlark.StringDict{
		"engine":    starlark.NewBuiltin("engine", e.builtinEngine),
		"flows":     starlark.NewBuiltin("flows", e.builtinFlows),
		"io":        ioMod,
		"transform": txMod,
		"rule":      starlark.NewBuiltin("rule", builtinRule),
		"peer":      starlark.NewBuiltin("peer", builtinPeer),
		"route":     starlark.NewBuiltin("route", builtinRoute),
		"fanout":    starlark.NewBuiltin("fanout", e.builtinFanOut),
		"chain":     starlark.NewBuiltin("chain", e.builtinChain),
		"var":       starlark.NewBuiltin("var", e.builtinVar),
		"vars":      varsDict,
	}
}

func isSet(v starlark.Value) bool {
	return v != nil && v != starlark.None
}

func setPosInt(dst *int, field string, v starlark.Value) error {
	if !isSet(v) {
		return nil
	}
	n, err := starutil.UnpackInt(field, v)
	if err != nil {
		return err
	}
	if n <= 0 {
		return fmt.Errorf("%s must be positive, got %d", field, n)
	}
	*dst = n
	return nil
}

func setNonNegInt(dst *int, field string, v starlark.Value) error {
	if !isSet(v) {
		return nil
	}
	n, err := starutil.UnpackInt(field, v)
	if err != nil {
		return err
	}
	if n < 0 {
		return fmt.Errorf("%s must be non-negative, got %d", field, n)
	}
	*dst = n
	return nil
}

func setLimitInt(dst *int, field string, v starlark.Value, unlimited int) error {
	if !isSet(v) {
		return nil
	}
	n, err := starutil.UnpackInt(field, v)
	if err != nil {
		return err
	}
	if n < 0 {
		return fmt.Errorf("%s must be non-negative, got %d", field, n)
	}
	if n == 0 {
		*dst = unlimited
	} else {
		*dst = n
	}
	return nil
}

func setPosDur(dst *time.Duration, field string, v starlark.Value) error {
	if !isSet(v) {
		return nil
	}
	d, err := unpackDuration(field, v)
	if err != nil {
		return err
	}
	*dst = d
	return nil
}

func (e *scriptEnv) addIO(name string, caps ioCaps, build func(*buildState) (any, error)) (starlark.Value, error) {
	if err := e.registerEndpoint(name, kindIO); err != nil {
		return nil, err
	}
	e.ioDefs[name] = &ioDef{name: name, caps: caps, build: build}
	return &endpointHandle{module: name, kind: kindIO}, nil
}

func (e *scriptEnv) registerTransform(name string) error {
	if name == "" {
		return fmt.Errorf("transform name must not be empty")
	}
	if _, exists := e.txNames[name]; exists {
		return fmt.Errorf("transform %q is already defined", name)
	}
	e.txNames[name] = struct{}{}
	return nil
}

func (e *scriptEnv) builtinVar(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var name string
	var defVal starlark.Value
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "name", &name, "default?", &defVal); err != nil {
		return nil, err
	}
	if v, ok := e.vars[name]; ok {
		return starlark.String(v), nil
	}
	if defVal != nil {
		return defVal, nil
	}
	return nil, fmt.Errorf("var %q is not set and has no default", name)
}

func (e *scriptEnv) builtinEngine(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var bufVal, levelVal, metricsVal starlark.Value
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"default_buffer_size?", &bufVal,
		"log_level?", &levelVal,
		"metrics_addr?", &metricsVal,
	); err != nil {
		return nil, err
	}
	if err := setNonNegInt(&e.defaultBufSize, "default_buffer_size", bufVal); err != nil {
		return nil, fmt.Errorf("engine: %w", err)
	}
	if isSet(levelVal) {
		s, ok := levelVal.(starlark.String)
		if !ok {
			return nil, fmt.Errorf("engine: log_level must be a string, got %s", levelVal.Type())
		}
		level := strings.ToLower(string(s))
		if _, err := logutil.ParseLevel(level); err != nil {
			return nil, fmt.Errorf("engine: %w", err)
		}
		e.logLevel = level
	}
	if isSet(metricsVal) {
		s, ok := metricsVal.(starlark.String)
		if !ok {
			return nil, fmt.Errorf("engine: metrics_addr must be a string, got %s", metricsVal.Type())
		}
		addr := string(s)
		if addr != "" {
			if err := netutil.ValidateHostPort(addr, true, true); err != nil {
				return nil, fmt.Errorf("engine: metrics_addr: %w", err)
			}
		}
		e.metricsAddr = addr
	}
	return starlark.None, nil
}

type scriptSpec struct {
	code     string
	file     string
	entry    string
	maxSteps uint64
}

func (e *scriptEnv) unpackScriptSpec(codeVal, fileVal starlark.Value, entry string, maxStepsVal starlark.Value) (scriptSpec, error) {
	var sc scriptSpec
	sc.entry = entry
	if isSet(codeVal) {
		s, ok := codeVal.(starlark.String)
		if !ok {
			return sc, fmt.Errorf("code must be a string, got %s", codeVal.Type())
		}
		if string(s) == "" {
			return sc, fmt.Errorf("code must not be empty")
		}
		sc.code = string(s)
	}
	if isSet(fileVal) {
		s, ok := fileVal.(starlark.String)
		if !ok {
			return sc, fmt.Errorf("file must be a string, got %s", fileVal.Type())
		}
		resolved, err := e.resolveSandboxedPath(string(s))
		if err != nil {
			return sc, err
		}
		sc.file = resolved
	}
	if isSet(maxStepsVal) {
		var n int
		if err := setPosInt(&n, "max_steps", maxStepsVal); err != nil {
			return sc, err
		}
		sc.maxSteps = uint64(n)
	}
	if sc.code != "" && sc.file != "" {
		return sc, fmt.Errorf("specify either code or file, not both")
	}
	if sc.code == "" && sc.file == "" {
		return sc, fmt.Errorf("either code or file is required")
	}
	return sc, nil
}

func compileFlowHooks[H any](
	e *scriptEnv,
	event string,
	v starlark.Value,
	compile func(flowstarlark.Options) (H, error),
) ([]H, error) {
	if !isSet(v) {
		return nil, nil
	}
	scripts, err := e.unpackFlowScripts(v)
	if err != nil {
		return nil, fmt.Errorf("flows: %s: %w", event, err)
	}
	out := make([]H, 0, len(scripts))
	for i, sc := range scripts {
		h, err := compile(flowstarlark.Options{
			Name:     fmt.Sprintf("flows:%s[%d]", event, i),
			Code:     sc.code,
			HasCode:  sc.code != "",
			File:     sc.file,
			Entry:    sc.entry,
			MaxSteps: sc.maxSteps,
			Logger:   e.runtimeLogger,
		})
		if err != nil {
			return nil, fmt.Errorf("flows: %s[%d]: %w", event, i, err)
		}
		out = append(out, h)
	}
	return out, nil
}

func (e *scriptEnv) builtinFlows(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if len(args) > 0 {
		return nil, fmt.Errorf("%s: unexpected positional arguments (use keyword arguments)", fn.Name())
	}
	var (
		maxFlowsVal, defTOVal, udpTOVal, tcpTOVal, icmpTOVal, closeTOVal starlark.Value
		onCreateVal, onEstVal, onExpVal                                  starlark.Value
		enabled                                                          = true
	)
	if err := starlark.UnpackArgs(fn.Name(), nil, kwargs,
		"max_flows?", &maxFlowsVal,
		"default_timeout?", &defTOVal,
		"udp_timeout?", &udpTOVal,
		"tcp_timeout?", &tcpTOVal,
		"icmp_timeout?", &icmpTOVal,
		"closing_timeout?", &closeTOVal,
		"enabled?", &enabled,
		"on_create?", &onCreateVal,
		"on_established?", &onEstVal,
		"on_expire?", &onExpVal,
	); err != nil {
		return nil, err
	}

	var cfg flow.TableConfig
	if err := setLimitInt(&cfg.MaxFlows, "max_flows", maxFlowsVal, flow.UnlimitedFlows); err != nil {
		return nil, fmt.Errorf("flows: %w", err)
	}
	for _, tc := range []struct {
		dst   *time.Duration
		field string
		val   starlark.Value
	}{
		{&cfg.DefaultTimeout, "default_timeout", defTOVal},
		{&cfg.UDPTimeout, "udp_timeout", udpTOVal},
		{&cfg.TCPTimeout, "tcp_timeout", tcpTOVal},
		{&cfg.ICMPTimeout, "icmp_timeout", icmpTOVal},
		{&cfg.ClosingTimeout, "closing_timeout", closeTOVal},
	} {
		if err := setPosDur(tc.dst, tc.field, tc.val); err != nil {
			return nil, fmt.Errorf("flows: %w", err)
		}
	}

	var err error
	if cfg.OnCreate, err = compileFlowHooks(e, "on_create", onCreateVal, flowstarlark.OnCreate); err != nil {
		return nil, err
	}
	if cfg.OnEstablished, err = compileFlowHooks(e, "on_established", onEstVal, flowstarlark.OnEstablished); err != nil {
		return nil, err
	}
	if cfg.OnExpire, err = compileFlowHooks(e, "on_expire", onExpVal, flowstarlark.OnExpire); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("flows: %w", err)
	}

	e.flowsEnabled = enabled
	e.flowCfg = &cfg
	return starlark.None, nil
}

func (e *scriptEnv) unpackFlowScripts(v starlark.Value) ([]scriptSpec, error) {
	return unpackSequence(v, true, "script string, dict, or list", func(item starlark.Value) (scriptSpec, error) {
		switch x := item.(type) {
		case starlark.String:
			return e.unpackScriptSpec(x, nil, "", nil)
		case *starlark.Dict:
			var codeVal, fileVal, maxStepsVal starlark.Value
			var entry string
			for _, kv := range x.Items() {
				keyVal, ok := kv[0].(starlark.String)
				if !ok {
					return scriptSpec{}, fmt.Errorf("script dict keys must be strings, got %s", kv[0].Type())
				}
				val := kv[1]
				if val == starlark.None {
					continue
				}
				switch k := string(keyVal); k {
				case "code":
					codeVal = val
				case "file":
					fileVal = val
				case "entry":
					s, ok := val.(starlark.String)
					if !ok {
						return scriptSpec{}, fmt.Errorf("entry must be a string, got %s", val.Type())
					}
					entry = string(s)
				case "max_steps":
					maxStepsVal = val
				default:
					return scriptSpec{}, fmt.Errorf("unknown script key %q", k)
				}
			}
			return e.unpackScriptSpec(codeVal, fileVal, entry, maxStepsVal)
		default:
			return scriptSpec{}, fmt.Errorf("expected script string or dict, got %s", item.Type())
		}
	})
}

// --- I/O Builtins ---

func (e *scriptEnv) builtinUDPServer(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var (
		name, listen      string
		readBuf, workersV starlark.Value
	)
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &name,
		"listen", &listen,
		"read_buffer_size?", &readBuf,
		"workers?", &workersV,
	); err != nil {
		return nil, err
	}
	cfg := udp.ServerConfig{
		Name:       name,
		ListenAddr: listen,
	}
	if err := setPosInt(&cfg.ReadBufferSize, "read_buffer_size", readBuf); err != nil {
		return nil, fmt.Errorf("io.udp_server(%q): %w", name, err)
	}
	if err := setPosInt(&cfg.Workers, "workers", workersV); err != nil {
		return nil, fmt.Errorf("io.udp_server(%q): %w", name, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("io.udp_server(%q): %w", name, err)
	}
	return e.addIO(name, ioCaps{isInput: true, outputPorts: []string{"reply"}}, func(b *buildState) (any, error) {
		c := cfg
		c.Logger = b.logger
		return udp.NewServer(c)
	})
}

func (e *scriptEnv) builtinUDPClient(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var (
		name, remote                       string
		usePacketDst, bidirectional        bool
		sessTO, maxSess, readBuf, replyBuf starlark.Value
	)
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &name,
		"remote?", &remote,
		"use_packet_dst?", &usePacketDst,
		"bidirectional?", &bidirectional,
		"session_timeout?", &sessTO,
		"max_sessions?", &maxSess,
		"read_buffer_size?", &readBuf,
		"reply_buffer_size?", &replyBuf,
	); err != nil {
		return nil, err
	}
	cfg := udp.ClientConfig{
		Name:          name,
		RemoteAddr:    remote,
		UsePacketDst:  usePacketDst,
		Bidirectional: bidirectional,
	}
	if err := setPosDur(&cfg.SessionTimeout, "session_timeout", sessTO); err != nil {
		return nil, fmt.Errorf("io.udp_client(%q): %w", name, err)
	}
	if err := setLimitInt(&cfg.MaxSessions, "max_sessions", maxSess, udp.UnlimitedSessions); err != nil {
		return nil, fmt.Errorf("io.udp_client(%q): %w", name, err)
	}
	if err := setPosInt(&cfg.ReadBufferSize, "read_buffer_size", readBuf); err != nil {
		return nil, fmt.Errorf("io.udp_client(%q): %w", name, err)
	}
	if err := setPosInt(&cfg.ReplyBufferSize, "reply_buffer_size", replyBuf); err != nil {
		return nil, fmt.Errorf("io.udp_client(%q): %w", name, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("io.udp_client(%q): %w", name, err)
	}
	caps := ioCaps{isOutput: true}
	if bidirectional {
		caps.inputPorts = []string{"reply"}
	}
	return e.addIO(name, caps, func(b *buildState) (any, error) {
		c := cfg
		c.Logger = b.logger
		c.Flows = b.flows
		return udp.NewClient(c)
	})
}

func (e *scriptEnv) builtinTCPServer(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var (
		name, listen                string
		readBuf, maxConnsV, idleTOV starlark.Value
	)
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &name,
		"listen", &listen,
		"read_buffer_size?", &readBuf,
		"max_connections?", &maxConnsV,
		"idle_timeout?", &idleTOV,
	); err != nil {
		return nil, err
	}
	cfg := tcp.ServerConfig{
		Name:       name,
		ListenAddr: listen,
	}
	if err := setPosInt(&cfg.ReadBufferSize, "read_buffer_size", readBuf); err != nil {
		return nil, fmt.Errorf("io.tcp_server(%q): %w", name, err)
	}
	if err := setLimitInt(&cfg.MaxConnections, "max_connections", maxConnsV, tcp.UnlimitedConnections); err != nil {
		return nil, fmt.Errorf("io.tcp_server(%q): %w", name, err)
	}
	if err := setPosDur(&cfg.IdleTimeout, "idle_timeout", idleTOV); err != nil {
		return nil, fmt.Errorf("io.tcp_server(%q): %w", name, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("io.tcp_server(%q): %w", name, err)
	}
	return e.addIO(name, ioCaps{isInput: true, outputPorts: []string{"reply"}}, func(b *buildState) (any, error) {
		c := cfg
		c.Logger = b.logger
		return tcp.NewServer(c)
	})
}

func (e *scriptEnv) builtinTCPClient(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var (
		name, remote                               string
		usePacketDst, bidirectional                bool
		dialTO, sessTO, maxSess, readBuf, replyBuf starlark.Value
	)
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &name,
		"remote?", &remote,
		"use_packet_dst?", &usePacketDst,
		"bidirectional?", &bidirectional,
		"dial_timeout?", &dialTO,
		"session_timeout?", &sessTO,
		"max_sessions?", &maxSess,
		"read_buffer_size?", &readBuf,
		"reply_buffer_size?", &replyBuf,
	); err != nil {
		return nil, err
	}
	cfg := tcp.ClientConfig{
		Name:          name,
		RemoteAddr:    remote,
		UsePacketDst:  usePacketDst,
		Bidirectional: bidirectional,
	}
	if err := setPosDur(&cfg.DialTimeout, "dial_timeout", dialTO); err != nil {
		return nil, fmt.Errorf("io.tcp_client(%q): %w", name, err)
	}
	if err := setPosDur(&cfg.SessionTimeout, "session_timeout", sessTO); err != nil {
		return nil, fmt.Errorf("io.tcp_client(%q): %w", name, err)
	}
	if err := setLimitInt(&cfg.MaxSessions, "max_sessions", maxSess, tcp.UnlimitedSessions); err != nil {
		return nil, fmt.Errorf("io.tcp_client(%q): %w", name, err)
	}
	if err := setPosInt(&cfg.ReadBufferSize, "read_buffer_size", readBuf); err != nil {
		return nil, fmt.Errorf("io.tcp_client(%q): %w", name, err)
	}
	if err := setPosInt(&cfg.ReplyBufferSize, "reply_buffer_size", replyBuf); err != nil {
		return nil, fmt.Errorf("io.tcp_client(%q): %w", name, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("io.tcp_client(%q): %w", name, err)
	}
	caps := ioCaps{isOutput: true}
	if bidirectional {
		caps.inputPorts = []string{"reply"}
	}
	return e.addIO(name, caps, func(b *buildState) (any, error) {
		c := cfg
		c.Logger = b.logger
		c.Flows = b.flows
		return tcp.NewClient(c)
	})
}

func (e *scriptEnv) builtinAFPacket(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var (
		name, iface        string
		snaplenV, maxPktsV starlark.Value
	)
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &name,
		"iface?", &iface,
		"snaplen?", &snaplenV,
		"max_packets?", &maxPktsV,
	); err != nil {
		return nil, err
	}
	cfg := afpacket.Config{
		Name:      name,
		Interface: iface,
	}
	if err := setPosInt(&cfg.SnapLen, "snaplen", snaplenV); err != nil {
		return nil, fmt.Errorf("io.afpacket(%q): %w", name, err)
	}
	if err := setNonNegInt(&cfg.MaxPackets, "max_packets", maxPktsV); err != nil {
		return nil, fmt.Errorf("io.afpacket(%q): %w", name, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("io.afpacket(%q): %w", name, err)
	}
	return e.addIO(name, ioCaps{isInput: true}, func(b *buildState) (any, error) {
		c := cfg
		c.Logger = b.logger
		return afpacket.New(c)
	})
}

func (e *scriptEnv) builtinFile(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var (
		name, path, delim string
		appendMode, syncF bool
		maxPktsV          starlark.Value
	)
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &name,
		"path?", &path,
		"append?", &appendMode,
		"delimiter?", &delim,
		"sync?", &syncF,
		"max_packets?", &maxPktsV,
	); err != nil {
		return nil, err
	}
	cfg := file.Config{
		Name:      name,
		Path:      path,
		Append:    appendMode,
		Delimiter: []byte(delim),
		Sync:      syncF,
	}
	if err := setNonNegInt(&cfg.MaxPackets, "max_packets", maxPktsV); err != nil {
		return nil, fmt.Errorf("io.file(%q): %w", name, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("io.file(%q): %w", name, err)
	}
	return e.addIO(name, ioCaps{isOutput: true}, func(_ *buildState) (any, error) {
		return file.New(cfg)
	})
}

func (e *scriptEnv) builtinPCAP(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var (
		name, path                    string
		snaplenV, linkTypeV, maxPktsV starlark.Value
		syncF                         bool
	)
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &name,
		"path", &path,
		"snaplen?", &snaplenV,
		"link_type?", &linkTypeV,
		"sync?", &syncF,
		"max_packets?", &maxPktsV,
	); err != nil {
		return nil, err
	}
	cfg := pcap.Config{
		Name: name,
		Path: path,
		Sync: syncF,
	}
	if isSet(snaplenV) {
		n, err := starutil.UnpackUint32("snaplen", snaplenV)
		if err != nil {
			return nil, fmt.Errorf("io.pcap(%q): %w", name, err)
		}
		if n == 0 {
			return nil, fmt.Errorf("io.pcap(%q): snaplen must be positive, got 0", name)
		}
		cfg.SnapLen = n
	}
	if isSet(linkTypeV) {
		lt, err := unpackPCAPLinkType(linkTypeV)
		if err != nil {
			return nil, fmt.Errorf("io.pcap(%q): %w", name, err)
		}
		cfg.LinkType = lt
	}
	if err := setNonNegInt(&cfg.MaxPackets, "max_packets", maxPktsV); err != nil {
		return nil, fmt.Errorf("io.pcap(%q): %w", name, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("io.pcap(%q): %w", name, err)
	}
	return e.addIO(name, ioCaps{isOutput: true}, func(_ *buildState) (any, error) {
		return pcap.New(cfg)
	})
}

func (e *scriptEnv) builtinPCAPReader(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var (
		name, path string
		maxPktsV   starlark.Value
		realtime   bool
	)
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &name,
		"path", &path,
		"max_packets?", &maxPktsV,
		"realtime?", &realtime,
	); err != nil {
		return nil, err
	}
	cfg := pcap.ReaderConfig{
		Name:     name,
		Path:     path,
		Realtime: realtime,
	}
	if err := setNonNegInt(&cfg.MaxPackets, "max_packets", maxPktsV); err != nil {
		return nil, fmt.Errorf("io.pcap_reader(%q): %w", name, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("io.pcap_reader(%q): %w", name, err)
	}
	return e.addIO(name, ioCaps{isInput: true}, func(b *buildState) (any, error) {
		c := cfg
		c.Logger = b.logger
		return pcap.NewReader(c)
	})
}

func unpackPCAPLinkType(v starlark.Value) (uint32, error) {
	switch x := v.(type) {
	case starlark.String:
		lt, err := pcap.ParseLinkType(string(x))
		if err != nil {
			return 0, fmt.Errorf("link_type: %w", err)
		}
		return lt, nil
	case starlark.Int:
		return starutil.UnpackUint32("link_type", x)
	default:
		return 0, fmt.Errorf("link_type must be a name or int, got %s", v.Type())
	}
}

func (e *scriptEnv) builtinPktGen(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var (
		name, srcCIDR, dstCIDR, ingressIface                 string
		protosV, srcPortMinV, srcPortMaxV                    starlark.Value
		dstPortMinV, dstPortMaxV, minPayloadV, maxPayloadV   starlark.Value
		maxPktsV, intervalV, seedV                           starlark.Value
	)
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &name,
		"protos?", &protosV,
		"src_cidr?", &srcCIDR,
		"dst_cidr?", &dstCIDR,
		"src_port_min?", &srcPortMinV,
		"src_port_max?", &srcPortMaxV,
		"dst_port_min?", &dstPortMinV,
		"dst_port_max?", &dstPortMaxV,
		"min_payload?", &minPayloadV,
		"max_payload?", &maxPayloadV,
		"ingress_iface?", &ingressIface,
		"max_packets?", &maxPktsV,
		"interval?", &intervalV,
		"seed?", &seedV,
	); err != nil {
		return nil, err
	}
	cfg := pktgen.Config{
		Name:         name,
		SrcCIDR:      srcCIDR,
		DstCIDR:      dstCIDR,
		IngressIface: ingressIface,
	}
	if isSet(protosV) {
		ps, err := unpackProtoList(protosV)
		if err != nil {
			return nil, fmt.Errorf("io.pktgen(%q): protos: %w", name, err)
		}
		cfg.Protos = ps
	}
	for _, pf := range []struct {
		dst   *uint16
		field string
		val   starlark.Value
	}{
		{&cfg.SrcPortMin, "src_port_min", srcPortMinV},
		{&cfg.SrcPortMax, "src_port_max", srcPortMaxV},
		{&cfg.DstPortMin, "dst_port_min", dstPortMinV},
		{&cfg.DstPortMax, "dst_port_max", dstPortMaxV},
	} {
		if !isSet(pf.val) {
			continue
		}
		p, err := starutil.UnpackUint16(pf.field, pf.val)
		if err != nil {
			return nil, fmt.Errorf("io.pktgen(%q): %w", name, err)
		}
		if p == 0 {
			return nil, fmt.Errorf("io.pktgen(%q): %s must be in [1, 65535], got 0", name, pf.field)
		}
		*pf.dst = p
	}
	if err := setNonNegInt(&cfg.MinPayload, "min_payload", minPayloadV); err != nil {
		return nil, fmt.Errorf("io.pktgen(%q): %w", name, err)
	}
	if err := setNonNegInt(&cfg.MaxPayload, "max_payload", maxPayloadV); err != nil {
		return nil, fmt.Errorf("io.pktgen(%q): %w", name, err)
	}
	if err := setNonNegInt(&cfg.MaxPackets, "max_packets", maxPktsV); err != nil {
		return nil, fmt.Errorf("io.pktgen(%q): %w", name, err)
	}
	if isSet(intervalV) {
		d, err := unpackNonNegDuration("interval", intervalV)
		if err != nil {
			return nil, fmt.Errorf("io.pktgen(%q): %w", name, err)
		}
		cfg.Interval = d
	}
	if isSet(seedV) {
		n, err := starutil.UnpackInt64("seed", seedV)
		if err != nil {
			return nil, fmt.Errorf("io.pktgen(%q): %w", name, err)
		}
		cfg.Seed = n
		cfg.HasSeed = true
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("io.pktgen(%q): %w", name, err)
	}
	return e.addIO(name, ioCaps{isInput: true}, func(b *buildState) (any, error) {
		c := cfg
		c.Logger = b.logger
		return pktgen.New(c)
	})
}

func (e *scriptEnv) builtinTUN(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var (
		name, iface, address string
		mtuV                 starlark.Value
		up                   bool
	)
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &name,
		"iface?", &iface,
		"mtu?", &mtuV,
		"address?", &address,
		"up?", &up,
	); err != nil {
		return nil, err
	}
	cfg := tun.Config{
		Name:      name,
		Interface: iface,
		Address:   address,
		Up:        up,
	}
	if err := setPosInt(&cfg.MTU, "mtu", mtuV); err != nil {
		return nil, fmt.Errorf("io.tun(%q): %w", name, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("io.tun(%q): %w", name, err)
	}
	return e.addIO(name, ioCaps{isInput: true, outputPorts: []string{"reply"}}, func(b *buildState) (any, error) {
		c := cfg
		c.Logger = b.logger
		return tun.New(c)
	})
}

func (e *scriptEnv) builtinWireGuard(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var (
		name, privKey, uapi                             string
		listenPortV, mtuV, outBufV, replyBufV, peersVal starlark.Value
	)
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &name,
		"private_key", &privKey,
		"listen_port?", &listenPortV,
		"mtu?", &mtuV,
		"uapi?", &uapi,
		"outbound_buffer_size?", &outBufV,
		"reply_buffer_size?", &replyBufV,
		"peers?", &peersVal,
	); err != nil {
		return nil, err
	}
	cfg := wireguard.Config{
		Name:       name,
		PrivateKey: privKey,
		UAPI:       uapi,
	}
	if err := setNonNegInt(&cfg.ListenPort, "listen_port", listenPortV); err != nil {
		return nil, fmt.Errorf("io.wireguard(%q): %w", name, err)
	}
	if err := setPosInt(&cfg.MTU, "mtu", mtuV); err != nil {
		return nil, fmt.Errorf("io.wireguard(%q): %w", name, err)
	}
	if err := setPosInt(&cfg.OutboundBufferSize, "outbound_buffer_size", outBufV); err != nil {
		return nil, fmt.Errorf("io.wireguard(%q): %w", name, err)
	}
	if err := setPosInt(&cfg.ReplyBufferSize, "reply_buffer_size", replyBufV); err != nil {
		return nil, fmt.Errorf("io.wireguard(%q): %w", name, err)
	}
	if isSet(peersVal) {
		peers, err := unpackSequence(peersVal, false, "list of peer(...)", func(item starlark.Value) (wireguard.PeerConfig, error) {
			ph, ok := item.(*opaqueHandle[wireguard.PeerConfig])
			if !ok {
				return wireguard.PeerConfig{}, fmt.Errorf("expected peer(...), got %s", item.Type())
			}
			return ph.val, nil
		})
		if err != nil {
			return nil, fmt.Errorf("io.wireguard(%q): peers: %w", name, err)
		}
		cfg.Peers = peers
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("io.wireguard(%q): %w", name, err)
	}
	return e.addIO(name, ioCaps{isOutput: true, inputPorts: []string{"reply"}}, func(b *buildState) (any, error) {
		c := cfg
		c.Logger = b.logger
		return wireguard.New(c)
	})
}

func builtinPeer(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if len(args) > 0 {
		return nil, fmt.Errorf("%s: unexpected positional arguments (use keyword arguments)", fn.Name())
	}
	var (
		pubKey, psk, endpoint string
		allowedVal, kaVal     starlark.Value
	)
	if err := starlark.UnpackArgs(fn.Name(), nil, kwargs,
		"public_key", &pubKey,
		"preshared_key?", &psk,
		"endpoint?", &endpoint,
		"allowed_ips?", &allowedVal,
		"persistent_keepalive?", &kaVal,
	); err != nil {
		return nil, err
	}
	p := wireguard.PeerConfig{
		PublicKey:    pubKey,
		PresharedKey: psk,
		Endpoint:     endpoint,
	}
	if isSet(allowedVal) {
		ips, err := unpackStringList(allowedVal)
		if err != nil {
			return nil, fmt.Errorf("peer: allowed_ips: %w", err)
		}
		p.AllowedIPs = ips
	}
	if err := setNonNegInt(&p.PersistentKeepalive, "persistent_keepalive", kaVal); err != nil {
		return nil, fmt.Errorf("peer: %w", err)
	}
	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("peer: %w", err)
	}
	return newOpaque("peer", fmt.Sprintf("peer(%q)", p.PublicKey), p), nil
}

// --- Transform & Rule Builtins ---

func (e *scriptEnv) builtinEcho(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var name, prefix string
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "name", &name, "prefix?", &prefix); err != nil {
		return nil, err
	}
	if err := e.registerTransform(name); err != nil {
		return nil, err
	}
	tx := echo.New(echo.Config{Name: name, Prefix: []byte(prefix)})
	return &transformHandle{tx: tx}, nil
}

func (e *scriptEnv) builtinRateLimit(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var (
		name, scopeStr                              string
		windowVal, maxPktsVal, maxBytesVal, maxKeys starlark.Value
	)
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &name,
		"scope?", &scopeStr,
		"window?", &windowVal,
		"max_packets?", &maxPktsVal,
		"max_bytes?", &maxBytesVal,
		"max_keys?", &maxKeys,
	); err != nil {
		return nil, err
	}
	scope, err := ratelimit.ParseScope(scopeStr)
	if err != nil {
		return nil, fmt.Errorf("transform.ratelimit(%q): %w", name, err)
	}
	cfg := ratelimit.Config{
		Name:  name,
		Scope: scope,
	}
	if err := setPosDur(&cfg.Window, "window", windowVal); err != nil {
		return nil, fmt.Errorf("transform.ratelimit(%q): %w", name, err)
	}
	if isSet(maxPktsVal) {
		n, err := starutil.UnpackInt64("max_packets", maxPktsVal)
		if err != nil {
			return nil, fmt.Errorf("transform.ratelimit(%q): %w", name, err)
		}
		if n <= 0 {
			return nil, fmt.Errorf("transform.ratelimit(%q): max_packets must be positive, got %d", name, n)
		}
		cfg.MaxPackets = uint64(n)
	}
	if isSet(maxBytesVal) {
		n, err := starutil.UnpackInt64("max_bytes", maxBytesVal)
		if err != nil {
			return nil, fmt.Errorf("transform.ratelimit(%q): %w", name, err)
		}
		if n <= 0 {
			return nil, fmt.Errorf("transform.ratelimit(%q): max_bytes must be positive, got %d", name, n)
		}
		cfg.MaxBytes = uint64(n)
	}
	if err := setLimitInt(&cfg.MaxKeys, "max_keys", maxKeys, ratelimit.UnlimitedKeys); err != nil {
		return nil, fmt.Errorf("transform.ratelimit(%q): %w", name, err)
	}
	tx, err := ratelimit.New(cfg)
	if err != nil {
		return nil, fmt.Errorf("transform.ratelimit(%q): %w", name, err)
	}
	if err := e.registerTransform(name); err != nil {
		return nil, err
	}
	return &transformHandle{tx: tx}, nil
}

func (e *scriptEnv) builtinFault(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var (
		name                                               string
		dropRateV, corruptRateV, delayVal, jitterVal, seed starlark.Value
	)
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &name,
		"drop_rate?", &dropRateV,
		"corrupt_rate?", &corruptRateV,
		"delay?", &delayVal,
		"jitter?", &jitterVal,
		"seed?", &seed,
	); err != nil {
		return nil, err
	}
	cfg := fault.Config{Name: name}
	if isSet(dropRateV) {
		f, err := unpackFloat("drop_rate", dropRateV)
		if err != nil {
			return nil, fmt.Errorf("transform.fault(%q): %w", name, err)
		}
		cfg.DropRate = f
	}
	if isSet(corruptRateV) {
		f, err := unpackFloat("corrupt_rate", corruptRateV)
		if err != nil {
			return nil, fmt.Errorf("transform.fault(%q): %w", name, err)
		}
		cfg.CorruptRate = f
	}
	if isSet(delayVal) {
		d, err := unpackNonNegDuration("delay", delayVal)
		if err != nil {
			return nil, fmt.Errorf("transform.fault(%q): %w", name, err)
		}
		cfg.Delay = d
	}
	if isSet(jitterVal) {
		d, err := unpackNonNegDuration("jitter", jitterVal)
		if err != nil {
			return nil, fmt.Errorf("transform.fault(%q): %w", name, err)
		}
		cfg.Jitter = d
	}
	if isSet(seed) {
		n, err := starutil.UnpackInt64("seed", seed)
		if err != nil {
			return nil, fmt.Errorf("transform.fault(%q): %w", name, err)
		}
		cfg.Seed = n
		cfg.HasSeed = true
	}
	tx, err := fault.New(cfg)
	if err != nil {
		return nil, fmt.Errorf("transform.fault(%q): %w", name, err)
	}
	if err := e.registerTransform(name); err != nil {
		return nil, err
	}
	return &transformHandle{tx: tx}, nil
}

func (e *scriptEnv) builtinInspect(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var (
		name      string
		protosVal starlark.Value
		tagFlow   = true
	)
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &name,
		"protocols?", &protosVal,
		"tag_flow?", &tagFlow,
	); err != nil {
		return nil, err
	}
	cfg := inspect.Config{
		Name:    name,
		TagFlow: tagFlow,
	}
	if isSet(protosVal) {
		protos, err := unpackStringList(protosVal)
		if err != nil {
			return nil, fmt.Errorf("transform.inspect(%q): protocols: %w", name, err)
		}
		cfg.Protocols = protos
	}
	tx, err := inspect.New(cfg)
	if err != nil {
		return nil, fmt.Errorf("transform.inspect(%q): %w", name, err)
	}
	if err := e.registerTransform(name); err != nil {
		return nil, err
	}
	return &transformHandle{tx: tx}, nil
}

func (e *scriptEnv) builtinStarlarkTransform(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var (
		name, entry                 string
		codeVal, fileVal, maxStepsV starlark.Value
	)
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &name,
		"code?", &codeVal,
		"file?", &fileVal,
		"entry?", &entry,
		"max_steps?", &maxStepsV,
	); err != nil {
		return nil, err
	}
	sc, err := e.unpackScriptSpec(codeVal, fileVal, entry, maxStepsV)
	if err != nil {
		return nil, fmt.Errorf("transform.starlark(%q): %w", name, err)
	}
	tx, err := starlarktx.New(starlarktx.Config{
		Name:     name,
		Code:     sc.code,
		File:     sc.file,
		Entry:    sc.entry,
		MaxSteps: sc.maxSteps,
		Logger:   e.runtimeLogger,
	})
	if err != nil {
		return nil, fmt.Errorf("transform.starlark(%q): %w", name, err)
	}
	if err := e.registerTransform(name); err != nil {
		return nil, err
	}
	return &transformHandle{tx: tx}, nil
}

func (e *scriptEnv) builtinFilter(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var (
		name, defaultAction string
		trace               bool
		rulesVal            starlark.Value
	)
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &name,
		"default_action?", &defaultAction,
		"trace?", &trace,
		"rules?", &rulesVal,
	); err != nil {
		return nil, err
	}
	cfg := filter.Config{
		Name:  name,
		Trace: trace,
	}
	if defaultAction != "" {
		act, err := filter.ParseAction(defaultAction)
		if err != nil {
			return nil, fmt.Errorf("transform.filter(%q): invalid default_action: %w", name, err)
		}
		cfg.DefaultAction = act
	}
	if isSet(rulesVal) {
		rules, err := unpackSequence(rulesVal, false, "list of rule(...)", func(item starlark.Value) (*filter.Rule, error) {
			rh, ok := item.(*opaqueHandle[*filter.Rule])
			if !ok {
				return nil, fmt.Errorf("expected rule(...), got %s", item.Type())
			}
			return rh.val, nil
		})
		if err != nil {
			return nil, fmt.Errorf("transform.filter(%q): rules: %w", name, err)
		}
		cfg.Rules = rules
	}
	tx, err := filter.New(cfg)
	if err != nil {
		return nil, fmt.Errorf("transform.filter(%q): %w", name, err)
	}
	if err := e.registerTransform(name); err != nil {
		return nil, err
	}
	return &transformHandle{tx: tx}, nil
}

func unpackRuleConfig(kwargs []starlark.Tuple, allowRuleMeta bool) (cfg filter.RuleConfig, actionSet bool, err error) {
	for _, kv := range kwargs {
		k := string(kv[0].(starlark.String))
		v := kv[1]
		if v == starlark.None {
			continue
		}
		switch k {
		case "proto":
			cfg.Protos, err = unpackProtoList(v)
		case "not_proto":
			cfg.NotProtos, err = unpackProtoList(v)
		case "src_net":
			cfg.SrcNets, err = unpackStringList(v)
		case "not_src_net":
			cfg.NotSrcNets, err = unpackStringList(v)
		case "dst_net":
			cfg.DstNets, err = unpackStringList(v)
		case "not_dst_net":
			cfg.NotDstNets, err = unpackStringList(v)
		case "src_port":
			cfg.SrcPorts, err = unpackPortList(v)
		case "not_src_port":
			cfg.NotSrcPorts, err = unpackPortList(v)
		case "dst_port":
			cfg.DstPorts, err = unpackPortList(v)
		case "not_dst_port":
			cfg.NotDstPorts, err = unpackPortList(v)
		case "src_addr_port":
			cfg.SrcAddrPorts, err = unpackStringList(v)
		case "not_src_addr_port":
			cfg.NotSrcAddrPorts, err = unpackStringList(v)
		case "dst_addr_port":
			cfg.DstAddrPorts, err = unpackStringList(v)
		case "not_dst_addr_port":
			cfg.NotDstAddrPorts, err = unpackStringList(v)
		case "src_iface":
			cfg.SrcIfaces, err = unpackStringList(v)
		case "not_src_iface":
			cfg.NotSrcIfaces, err = unpackStringList(v)
		case "dst_iface":
			cfg.DstIfaces, err = unpackStringList(v)
		case "not_dst_iface":
			cfg.NotDstIfaces, err = unpackStringList(v)
		case "state":
			cfg.States, err = unpackFlowStateList(v)
		case "not_state":
			cfg.NotStates, err = unpackFlowStateList(v)
		case "direction":
			cfg.Directions, err = unpackFlowDirectionList(v)
		case "not_direction":
			cfg.NotDirections, err = unpackFlowDirectionList(v)
		case "meta":
			cfg.Meta, err = unpackMetaDict(v)
		case "not_meta":
			cfg.NotMeta, err = unpackMetaDict(v)
		case "flow_meta":
			cfg.FlowMeta, err = unpackMetaDict(v)
		case "not_flow_meta":
			cfg.NotFlowMeta, err = unpackMetaDict(v)
		case "payload":
			s, ok := v.(starlark.String)
			if !ok {
				return cfg, false, fmt.Errorf("payload must be a string, got %s", v.Type())
			}
			cfg.Payload = string(s)
		case "name", "order", "action":
			if !allowRuleMeta {
				return cfg, false, fmt.Errorf("unexpected keyword argument %q", k)
			}
			switch k {
			case "name":
				s, ok := v.(starlark.String)
				if !ok {
					return cfg, false, fmt.Errorf("name must be a string, got %s", v.Type())
				}
				cfg.Name = string(s)
			case "order":
				var n int
				if err = setNonNegInt(&n, "order", v); err != nil {
					return cfg, false, err
				}
				cfg.Order = uint64(n)
			case "action":
				s, ok := v.(starlark.String)
				if !ok {
					return cfg, false, fmt.Errorf("action must be a string, got %s", v.Type())
				}
				cfg.Action, err = filter.ParseAction(string(s))
				if err != nil {
					return cfg, false, err
				}
				actionSet = true
			}
		default:
			return cfg, false, fmt.Errorf("unknown matcher key %q", k)
		}
		if err != nil {
			return cfg, false, fmt.Errorf("%s: %w", k, err)
		}
	}
	return cfg, actionSet, nil
}

func builtinRule(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if len(args) > 0 {
		return nil, fmt.Errorf("%s: unexpected positional arguments (use keyword arguments)", fn.Name())
	}
	cfg, actionSet, err := unpackRuleConfig(kwargs, true)
	if err != nil {
		return nil, fmt.Errorf("rule: %w", err)
	}
	if !actionSet {
		return nil, fmt.Errorf("rule: missing required argument %q", "action")
	}
	r, err := filter.NewRule(cfg)
	if err != nil {
		return nil, fmt.Errorf("rule: %w", err)
	}
	return newOpaque("rule", fmt.Sprintf("rule(%q)", r.Name()), r), nil
}

func builtinRoute(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if len(args) > 1 {
		return nil, fmt.Errorf("%s: got %d positional arguments, want at most 1 (to)", fn.Name(), len(args))
	}
	var toVal starlark.Value
	if len(args) == 1 {
		toVal = args[0]
	}
	var routeName string
	var matchKwargs []starlark.Tuple
	for _, kv := range kwargs {
		k := string(kv[0].(starlark.String))
		switch k {
		case "to":
			if toVal != nil {
				return nil, fmt.Errorf("%s: duplicate argument %q", fn.Name(), "to")
			}
			toVal = kv[1]
		case "name":
			if kv[1] == starlark.None {
				continue
			}
			s, ok := kv[1].(starlark.String)
			if !ok {
				return nil, fmt.Errorf("%s: name must be a string, got %s", fn.Name(), kv[1].Type())
			}
			routeName = string(s)
		default:
			matchKwargs = append(matchKwargs, kv)
		}
	}
	if toVal == nil {
		return nil, fmt.Errorf("%s: missing required argument %q", fn.Name(), "to")
	}
	target, err := unpackEndpoint(toVal)
	if err != nil {
		return nil, fmt.Errorf("%s: to: %w", fn.Name(), err)
	}
	cfg, _, err := unpackRuleConfig(matchKwargs, false)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", fn.Name(), err)
	}
	cfg.Name = routeName
	compiled, err := filter.NewRule(cfg)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", fn.Name(), err)
	}
	rt := compiledRoute{target: target, rule: compiled}
	return newOpaque("route", fmt.Sprintf("route(to=%s)", target.String()), rt), nil
}

// --- Topology Builtins ---

func (e *scriptEnv) builtinFanOut(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var (
		name, backpressure                         string
		bufSizeVal, branchesVal, routesVal, defVal starlark.Value
	)
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &name,
		"buffer_size?", &bufSizeVal,
		"backpressure?", &backpressure,
		"branches?", &branchesVal,
		"routes?", &routesVal,
		"default?", &defVal,
	); err != nil {
		return nil, err
	}
	var bufferSize int
	if err := setNonNegInt(&bufferSize, "buffer_size", bufSizeVal); err != nil {
		return nil, fmt.Errorf("fanout %q: %w", name, err)
	}

	var bp engine.Backpressure
	switch strings.ToLower(backpressure) {
	case "", "block":
		bp = engine.BackpressureBlock
	case "drop_newest":
		bp = engine.BackpressureDropNewest
	default:
		return nil, fmt.Errorf("fanout %q: unknown backpressure %q (supported: block, drop_newest)", name, backpressure)
	}

	var branches []*endpointHandle
	if isSet(branchesVal) {
		var err error
		branches, err = unpackSequence(branchesVal, true, "endpoint or list of endpoints", unpackEndpoint)
		if err != nil {
			return nil, fmt.Errorf("fanout %q branches: %w", name, err)
		}
	}

	var routes []compiledRoute
	if isSet(routesVal) {
		var err error
		routes, err = unpackSequence(routesVal, false, "list of route(...)", func(item starlark.Value) (compiledRoute, error) {
			rh, ok := item.(*opaqueHandle[compiledRoute])
			if !ok {
				return compiledRoute{}, fmt.Errorf("expected route(...), got %s", item.Type())
			}
			return rh.val, nil
		})
		if err != nil {
			return nil, fmt.Errorf("fanout %q routes: %w", name, err)
		}
	}

	var defaultTo *endpointHandle
	if isSet(defVal) {
		var err error
		defaultTo, err = unpackEndpoint(defVal)
		if err != nil {
			return nil, fmt.Errorf("fanout %q default: %w", name, err)
		}
	}

	hasBranches := len(branches) > 0
	hasRouting := len(routes) > 0 || defaultTo != nil
	if hasBranches && hasRouting {
		return nil, fmt.Errorf("fanout %q: specify either branches or routes/default, not both", name)
	}
	if !hasBranches && !hasRouting {
		return nil, fmt.Errorf("fanout %q: requires branches or routes/default", name)
	}

	if err := e.registerEndpoint(name, kindFanOut); err != nil {
		return nil, err
	}
	e.fanOutDefs[name] = &fanOutDef{
		name:         name,
		bufSize:      bufferSize,
		backpressure: bp,
		branches:     branches,
		routes:       routes,
		defaultTo:    defaultTo,
	}
	return &endpointHandle{module: name, kind: kindFanOut}, nil
}

func (e *scriptEnv) builtinChain(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var (
		name                              string
		inputVal, txsVal, out, bufSizeVal starlark.Value
		fanIn                             bool
		enabled                           = true
		trackFlows                        = true
	)
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &name,
		"input?", &inputVal,
		"transforms?", &txsVal,
		"output?", &out,
		"fan_in?", &fanIn,
		"buffer_size?", &bufSizeVal,
		"enabled?", &enabled,
		"track_flows?", &trackFlows,
	); err != nil {
		return nil, err
	}
	var bufferSize int
	if err := setNonNegInt(&bufferSize, "buffer_size", bufSizeVal); err != nil {
		return nil, fmt.Errorf("chain %q: %w", name, err)
	}

	var from []*endpointHandle
	if isSet(inputVal) {
		var err error
		from, err = unpackSequence(inputVal, true, "endpoint or list of endpoints", unpackEndpoint)
		if err != nil {
			return nil, fmt.Errorf("chain %q input: %w", name, err)
		}
	}

	var transforms []module.Transformer
	if isSet(txsVal) {
		var err error
		transforms, err = unpackSequence(txsVal, true, "transform or list of transforms", func(item starlark.Value) (module.Transformer, error) {
			th, ok := item.(*transformHandle)
			if !ok {
				return nil, fmt.Errorf("expected transform, got %s", item.Type())
			}
			return th.tx, nil
		})
		if err != nil {
			return nil, fmt.Errorf("chain %q transforms: %w", name, err)
		}
	}

	var to *endpointHandle
	if isSet(out) {
		var err error
		to, err = unpackEndpoint(out)
		if err != nil {
			return nil, fmt.Errorf("chain %q output: %w", name, err)
		}
	}

	if err := e.registerEndpoint(name, kindChain); err != nil {
		return nil, err
	}
	e.chainDefs[name] = &chainDef{
		name:         name,
		enabled:      enabled,
		trackFlows:   trackFlows,
		from:         from,
		fanIn:        fanIn,
		fanInBufSize: bufferSize,
		transforms:   transforms,
		to:           to,
	}
	return &endpointHandle{module: name, kind: kindChain}, nil
}
