package config

import (
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
	"time"

	"go.starlark.net/starlark"
	"go.starlark.net/starlarkstruct"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/internal/netutil"
	"github.com/mazdakn/darkoob/modules/io/afpacket"
	"github.com/mazdakn/darkoob/modules/io/pcap"
	"github.com/mazdakn/darkoob/modules/io/tcp"
	"github.com/mazdakn/darkoob/modules/io/tun"
	"github.com/mazdakn/darkoob/modules/io/udp"
	"github.com/mazdakn/darkoob/modules/io/wireguard"
	"github.com/mazdakn/darkoob/modules/transform/echo"
	"github.com/mazdakn/darkoob/modules/transform/filter"
	"github.com/mazdakn/darkoob/modules/transform/inspect"
	"github.com/mazdakn/darkoob/net/flow"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
	dkstar "github.com/mazdakn/darkoob/starlark"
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
			"pcap":        starlark.NewBuiltin("io.pcap", e.builtinPCAP),
			"pcap_reader": starlark.NewBuiltin("io.pcap_reader", e.builtinPCAPReader),
			"tun":         starlark.NewBuiltin("io.tun", e.builtinTUN),
			"wireguard":   starlark.NewBuiltin("io.wireguard", e.builtinWireGuard),
		},
	}

	txMod := &starlarkstruct.Module{
		Name: "transform",
		Members: starlark.StringDict{
			"filter":   starlark.NewBuiltin("transform.filter", e.builtinFilter),
			"echo":     starlark.NewBuiltin("transform.echo", e.builtinEcho),
			"inspect":  starlark.NewBuiltin("transform.inspect", e.builtinInspect),
			"starlark": starlark.NewBuiltin("transform.starlark", e.builtinStarlarkTransform),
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
		"router":    starlark.NewBuiltin("router", e.builtinRouter),
		"fanout":    starlark.NewBuiltin("fanout", e.builtinFanOut),
		"chain":     starlark.NewBuiltin("chain", e.builtinChain),
		"var":       starlark.NewBuiltin("var", e.builtinVar),
		"vars":      varsDict,
	}
}

type validatable interface {
	Validate() error
}

var (
	serverCaps = ioCaps{isInput: true, hasReplyOutput: true}
	inputCaps  = ioCaps{isInput: true}
	outputCaps = ioCaps{isOutput: true}
)

func clientCaps(bidirectional bool) ioCaps {
	return ioCaps{isOutput: true, hasReplyInput: bidirectional}
}

func (e *scriptEnv) registerIOBuild(fn *starlark.Builtin, name string, cfg validatable, caps ioCaps, build func(*buildState) (any, error)) (starlark.Value, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("%s(%q): %w", fn.Name(), name, err)
	}
	if err := e.registerEndpoint(name, kindIO); err != nil {
		return nil, err
	}
	e.ioDefs[name] = &ioDef{caps: caps, build: build}
	return &endpointHandle{module: name, kind: kindIO}, nil
}

func registerIO[C validatable, M any](e *scriptEnv, fn *starlark.Builtin, name string, cfg C, caps ioCaps, ctor func(C) (M, error)) (starlark.Value, error) {
	return e.registerIOBuild(fn, name, cfg, caps, func(_ *buildState) (any, error) {
		return ctor(cfg)
	})
}

func (e *scriptEnv) registerTransform(fn *starlark.Builtin, name string, build func() (engine.Transformer, error)) (starlark.Value, error) {
	if name == "" {
		return nil, fmt.Errorf("transform name must not be empty")
	}
	if _, exists := e.txNames[name]; exists {
		return nil, fmt.Errorf("transform %q is already defined", name)
	}
	tx, err := build()
	if err != nil {
		return nil, fmt.Errorf("%s(%q): %w", fn.Name(), name, err)
	}
	e.txNames[name] = struct{}{}
	return &transformHandle{tx: tx}, nil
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
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"default_buffer_size?", optBounded(&e.defaultBufSize, 0, netutil.MaxQueueBufferSize),
		"log_level?", optUnpacker(func(v starlark.Value) error {
			s, err := unpackString(v)
			if err != nil {
				return err
			}
			return e.setLogLevel(s)
		}),
		"metrics_addr?", optUnpacker(func(v starlark.Value) error {
			addr, err := unpackString(v)
			if err != nil {
				return err
			}
			return e.setMetricsAddr(addr)
		}),
	); err != nil {
		return nil, err
	}
	return starlark.None, nil
}

func scriptOptionsPairs(opts *dkstar.Options) []any {
	return []any{
		"code?", optNonEmptyString(&opts.Code, "code"),
		"file?", optNonEmptyString(&opts.File, "file"),
		"entry?", optString(&opts.Entry),
		"max_steps?", optBounded(&opts.MaxSteps, 1, math.MaxInt64),
	}
}

func (e *scriptEnv) loadScriptOptions(opts *dkstar.Options) error {
	if opts.File == "" {
		return nil
	}
	if opts.Code != "" {
		return fmt.Errorf("specify either code or file, not both")
	}
	data, err := e.readSandboxedFile(opts.File)
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return fmt.Errorf("file %q must not be empty", opts.File)
	}
	opts.Code = string(data)
	opts.File = ""
	return nil
}

func (e *scriptEnv) compileWithBudget(thread *starlark.Thread, fn func(budget *uint64) error) error {
	used := e.subCompileSteps
	if thread != nil {
		used += thread.ExecutionSteps()
	}
	if used >= e.maxSteps {
		return fmt.Errorf("compile step budget exceeded (%d steps)", e.maxSteps)
	}
	rem := e.maxSteps - used
	initial := rem
	err := fn(&rem)
	if initial > rem {
		e.subCompileSteps += initial - rem
		if thread != nil && e.subCompileSteps < e.maxSteps {
			thread.SetMaxExecutionSteps(e.maxSteps - e.subCompileSteps)
		}
	}
	return err
}

func compileFlowHooks[H any](
	e *scriptEnv,
	thread *starlark.Thread,
	event string,
	compile func(dkstar.Options) (H, error),
) func(starlark.Value) ([]H, error) {
	return func(v starlark.Value) ([]H, error) {
		scripts, err := e.unpackFlowScripts(v)
		if err != nil {
			return nil, err
		}
		out := make([]H, 0, len(scripts))
		for i, opts := range scripts {
			opts.Name = fmt.Sprintf("flows:%s[%d]", event, i)
			opts.Logger = e.runtimeLogger
			var h H
			err := e.compileWithBudget(thread, func(budget *uint64) error {
				opts.CompileBudget = budget
				var cerr error
				h, cerr = compile(opts)
				return cerr
			})
			if err != nil {
				return nil, fmt.Errorf("[%d]: %w", i, err)
			}
			out = append(out, h)
		}
		return out, nil
	}
}

func (e *scriptEnv) builtinFlows(thread *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	cfg := flow.TableConfig{MaxFlows: flow.DefaultMaxFlows}
	if e.flowCfg != nil {
		cfg = *e.flowCfg
	}
	enabled := true
	if err := unpackKwargsOnly(fn, args, kwargs,
		"max_flows?", optNonNegInt(&cfg.MaxFlows),
		"default_timeout?", optDur(&cfg.DefaultTimeout),
		"udp_timeout?", optDur(&cfg.UDPTimeout),
		"tcp_timeout?", optDur(&cfg.TCPTimeout),
		"icmp_timeout?", optDur(&cfg.ICMPTimeout),
		"closing_timeout?", optDur(&cfg.ClosingTimeout),
		"enabled?", optBool(&enabled),
		"on_create?", optParse(&cfg.OnCreate, compileFlowHooks(e, thread, "on_create", dkstar.OnCreate)),
		"on_established?", optParse(&cfg.OnEstablished, compileFlowHooks(e, thread, "on_established", dkstar.OnEstablished)),
		"on_expire?", optParse(&cfg.OnExpire, compileFlowHooks(e, thread, "on_expire", dkstar.OnExpire)),
	); err != nil {
		return nil, err
	}
	if enabled {
		e.flowCfg = &cfg
	} else {
		e.flowCfg = nil
	}
	return starlark.None, nil
}

func (e *scriptEnv) unpackFlowScripts(v starlark.Value) ([]dkstar.Options, error) {
	return unpackSequence(v, func(item starlark.Value) (dkstar.Options, error) {
		switch x := item.(type) {
		case starlark.String:
			if x == "" {
				return dkstar.Options{}, fmt.Errorf("code must not be empty")
			}
			return dkstar.Options{Code: string(x)}, nil
		case *starlark.Dict:
			var opts dkstar.Options
			if err := unpackDict("script", x, scriptOptionsPairs(&opts)...); err != nil {
				return opts, err
			}
			return opts, e.loadScriptOptions(&opts)
		default:
			return dkstar.Options{}, fmt.Errorf("expected script string or dict, got %s", item.Type())
		}
	})
}

// --- I/O Builtins ---

func (e *scriptEnv) builtinUDPServer(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	cfg := udp.ServerConfig{Logger: e.runtimeLogger}
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &cfg.Name,
		"listen", &cfg.ListenAddr,
		"read_buffer_size?", optPosInt(&cfg.ReadBufferSize),
		"workers?", optPosInt(&cfg.Workers),
	); err != nil {
		return nil, err
	}
	return registerIO(e, fn, cfg.Name, cfg, serverCaps, udp.NewServer)
}

func clientArgPairs(
	name, remote *string,
	usePacketDst, bidirectional *bool,
	sessionTimeout *time.Duration,
	maxSessions, readBuf, replyBuf *int,
) []any {
	return []any{
		"name", name,
		"remote?", optString(remote),
		"use_packet_dst?", optBool(usePacketDst),
		"bidirectional?", optBool(bidirectional),
		"session_timeout?", optDur(sessionTimeout),
		"max_sessions?", optNonNegInt(maxSessions),
		"read_buffer_size?", optPosInt(readBuf),
		"reply_buffer_size?", optPosInt(replyBuf),
	}
}

func (e *scriptEnv) builtinUDPClient(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	cfg := udp.ClientConfig{MaxSessions: udp.DefaultMaxSessions, Logger: e.runtimeLogger}
	pairs := clientArgPairs(&cfg.Name, &cfg.RemoteAddr, &cfg.UsePacketDst, &cfg.Bidirectional,
		&cfg.SessionTimeout, &cfg.MaxSessions, &cfg.ReadBufferSize, &cfg.ReplyBufferSize)
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, pairs...); err != nil {
		return nil, err
	}
	return e.registerIOBuild(fn, cfg.Name, cfg, clientCaps(cfg.Bidirectional), func(b *buildState) (any, error) {
		c := cfg
		c.Flows = b.flows
		return udp.NewClient(c)
	})
}

func (e *scriptEnv) builtinTCPServer(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	cfg := tcp.ServerConfig{MaxConnections: tcp.DefaultMaxConnections, Logger: e.runtimeLogger}
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &cfg.Name,
		"listen", &cfg.ListenAddr,
		"read_buffer_size?", optPosInt(&cfg.ReadBufferSize),
		"max_connections?", optNonNegInt(&cfg.MaxConnections),
		"idle_timeout?", optDur(&cfg.IdleTimeout),
	); err != nil {
		return nil, err
	}
	return registerIO(e, fn, cfg.Name, cfg, serverCaps, tcp.NewServer)
}

func (e *scriptEnv) builtinTCPClient(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	cfg := tcp.ClientConfig{MaxSessions: tcp.DefaultMaxSessions, Logger: e.runtimeLogger}
	pairs := append(
		clientArgPairs(&cfg.Name, &cfg.RemoteAddr, &cfg.UsePacketDst, &cfg.Bidirectional,
			&cfg.SessionTimeout, &cfg.MaxSessions, &cfg.ReadBufferSize, &cfg.ReplyBufferSize),
		"dial_timeout?", optDur(&cfg.DialTimeout),
	)
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, pairs...); err != nil {
		return nil, err
	}
	return e.registerIOBuild(fn, cfg.Name, cfg, clientCaps(cfg.Bidirectional), func(b *buildState) (any, error) {
		c := cfg
		c.Flows = b.flows
		return tcp.NewClient(c)
	})
}

func (e *scriptEnv) builtinAFPacket(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	cfg := afpacket.Config{Logger: e.runtimeLogger}
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &cfg.Name,
		"iface?", optString(&cfg.Interface),
		"snaplen?", optPosInt(&cfg.SnapLen),
		"max_packets?", optNonNegInt(&cfg.MaxPackets),
	); err != nil {
		return nil, err
	}
	return registerIO(e, fn, cfg.Name, cfg, inputCaps, afpacket.New)
}

func (e *scriptEnv) builtinPCAP(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var cfg pcap.Config
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &cfg.Name,
		"path", &cfg.Path,
		"snaplen?", optBounded(&cfg.SnapLen, 1, math.MaxUint32),
		"link_type?", optUnpacker(func(v starlark.Value) error {
			lt, err := unpackPCAPLinkType(v)
			if err != nil {
				return err
			}
			cfg.LinkType = lt
			cfg.HasLinkType = true
			return nil
		}),
		"sync?", optBool(&cfg.Sync),
		"max_packets?", optNonNegInt(&cfg.MaxPackets),
	); err != nil {
		return nil, err
	}
	return registerIO(e, fn, cfg.Name, cfg, outputCaps, pcap.New)
}

func (e *scriptEnv) builtinPCAPReader(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	cfg := pcap.ReaderConfig{Logger: e.runtimeLogger}
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &cfg.Name,
		"path", &cfg.Path,
		"max_packets?", optNonNegInt(&cfg.MaxPackets),
		"realtime?", optBool(&cfg.Realtime),
	); err != nil {
		return nil, err
	}
	return registerIO(e, fn, cfg.Name, cfg, inputCaps, pcap.NewReader)
}

func unpackPCAPLinkType(v starlark.Value) (uint32, error) {
	switch x := v.(type) {
	case starlark.String:
		return pcap.ParseLinkType(string(x))
	case starlark.Int:
		return dkstar.UnpackUint32("link_type", x)
	default:
		return 0, fmt.Errorf("link_type must be a name or int, got %s", v.Type())
	}
}

func (e *scriptEnv) builtinTUN(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	cfg := tun.Config{Logger: e.runtimeLogger}
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &cfg.Name,
		"iface?", optString(&cfg.Interface),
		"mtu?", optPosInt(&cfg.MTU),
		"address?", optString(&cfg.Address),
		"up?", optBool(&cfg.Up),
	); err != nil {
		return nil, err
	}
	return registerIO(e, fn, cfg.Name, cfg, serverCaps, tun.New)
}

func (e *scriptEnv) builtinWireGuard(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	cfg := wireguard.Config{Logger: e.runtimeLogger}
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &cfg.Name,
		"private_key", &cfg.PrivateKey,
		"listen_port?", optNonNegInt(&cfg.ListenPort),
		"mtu?", optPosInt(&cfg.MTU),
		"uapi?", optString(&cfg.UAPI),
		"outbound_buffer_size?", optPosInt(&cfg.OutboundBufferSize),
		"reply_buffer_size?", optPosInt(&cfg.ReplyBufferSize),
		"peers?", optOpaqueList(&cfg.Peers, "peer"),
	); err != nil {
		return nil, err
	}
	return registerIO(e, fn, cfg.Name, cfg, clientCaps(true), wireguard.New)
}

func builtinPeer(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var p wireguard.PeerConfig
	if err := unpackKwargsOnly(fn, args, kwargs,
		"public_key", &p.PublicKey,
		"preshared_key?", optString(&p.PresharedKey),
		"endpoint?", optString(&p.Endpoint),
		"allowed_ips?", optStrings(&p.AllowedIPs),
		"persistent_keepalive?", optNonNegInt(&p.PersistentKeepalive),
	); err != nil {
		return nil, err
	}
	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("peer: %w", err)
	}
	return newOpaque("peer", fmt.Sprintf("peer(%q)", p.PublicKey), p), nil
}

// --- Transform & Rule Builtins ---

func (e *scriptEnv) builtinEcho(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var cfg echo.Config
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &cfg.Name,
		"prefix?", optBytes(&cfg.Prefix),
	); err != nil {
		return nil, err
	}
	return e.registerTransform(fn, cfg.Name, func() (engine.Transformer, error) {
		return echo.New(cfg), nil
	})
}

func (e *scriptEnv) builtinInspect(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	cfg := inspect.Config{TagFlow: true}
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &cfg.Name,
		"protocols?", optStrings(&cfg.Protocols),
		"tag_flow?", optBool(&cfg.TagFlow),
	); err != nil {
		return nil, err
	}
	return e.registerTransform(fn, cfg.Name, func() (engine.Transformer, error) {
		return inspect.New(cfg)
	})
}

func (e *scriptEnv) builtinStarlarkTransform(thread *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	opts := dkstar.Options{Logger: e.runtimeLogger}
	pairs := append([]any{"name", &opts.Name}, scriptOptionsPairs(&opts)...)
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, pairs...); err != nil {
		return nil, err
	}
	return e.registerTransform(fn, opts.Name, func() (engine.Transformer, error) {
		if err := e.loadScriptOptions(&opts); err != nil {
			return nil, err
		}
		var tx *dkstar.Transformer
		err := e.compileWithBudget(thread, func(budget *uint64) error {
			opts.CompileBudget = budget
			var cerr error
			tx, cerr = dkstar.NewTransformer(opts)
			return cerr
		})
		return tx, err
	})
}

func (e *scriptEnv) builtinFilter(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var cfg filter.Config
	var defaultAction string
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &cfg.Name,
		"default_action?", optString(&defaultAction),
		"trace?", optBool(&cfg.Trace),
		"rules?", optOpaqueList(&cfg.Rules, "rule"),
	); err != nil {
		return nil, err
	}
	return e.registerTransform(fn, cfg.Name, func() (engine.Transformer, error) {
		if defaultAction != "" {
			act, err := filter.ParseAction(defaultAction)
			if err != nil {
				return nil, fmt.Errorf("invalid default_action: %w", err)
			}
			cfg.DefaultAction = act
		}
		if len(cfg.Rules) > 0 {
			cloned := make([]*filter.Rule, len(cfg.Rules))
			for i, r := range cfg.Rules {
				cloned[i] = r.Clone()
			}
			cfg.Rules = cloned
		}
		return filter.New(cfg)
	})
}

func unpackPort(v starlark.Value) (uint16, error) {
	return dkstar.UnpackUint16("port", v)
}

func unpackUint8(v starlark.Value) (uint8, error) {
	return dkstar.UnpackBounded[uint8]("value", v, 0, math.MaxUint8)
}

func criteriaMatchPairs(prefix string, c *filter.Criteria) []any {
	return []any{
		prefix + "proto?", optList(&c.Protos, func(v starlark.Value) (proto.Proto, error) {
			return dkstar.UnpackProto("proto", v)
		}),
		prefix + "src_net?", optStrings(&c.SrcNets),
		prefix + "dst_net?", optStrings(&c.DstNets),
		prefix + "src_port?", optList(&c.SrcPorts, unpackPort),
		prefix + "dst_port?", optList(&c.DstPorts, unpackPort),
		prefix + "src_addr_port?", optStrings(&c.SrcAddrPorts),
		prefix + "dst_addr_port?", optStrings(&c.DstAddrPorts),
		prefix + "src_iface?", optStrings(&c.SrcIfaces),
		prefix + "dst_iface?", optStrings(&c.DstIfaces),
		prefix + "state?", optParsedStrings(&c.States, flow.ParseState),
		prefix + "direction?", optParsedStrings(&c.Directions, flow.ParseDirection),
		prefix + "meta?", optParse(&c.Meta, unpackMetaDict),
		prefix + "flow_meta?", optParse(&c.FlowMeta, unpackMetaDict),
		prefix + "ip_flags?", optParsedStrings(&c.IPFlags, packet.ParseIPFlags),
		prefix + "tcp_flags?", optParsedStrings(&c.TCPFlags, packet.ParseTCPFlags),
		prefix + "icmp_type?", optList(&c.ICMPTypes, unpackUint8),
		prefix + "icmp_code?", optList(&c.ICMPCodes, unpackUint8),
	}
}

func ruleMatchPairs(cfg *filter.RuleConfig) []any {
	pairs := criteriaMatchPairs("", &cfg.Match)
	pairs = append(pairs, criteriaMatchPairs("not_", &cfg.Not)...)
	return append(pairs,
		"ip_fragment?", optBoolPtr(&cfg.IPFragment),
		"payload?", optString(&cfg.Payload),
	)
}

func builtinRule(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var cfg filter.RuleConfig
	var action string
	pairs := append([]any{
		"action", &action,
		"name?", optString(&cfg.Name),
		"order?", optBounded(&cfg.Order, 0, math.MaxInt64),
	}, ruleMatchPairs(&cfg)...)
	if err := unpackKwargsOnly(fn, args, kwargs, pairs...); err != nil {
		return nil, err
	}
	var err error
	if cfg.Action, err = filter.ParseAction(action); err != nil {
		return nil, fmt.Errorf("rule: action: %w", err)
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
	var cfg filter.RuleConfig
	pairs := append([]any{
		"to", &toVal,
		"name?", optString(&cfg.Name),
	}, ruleMatchPairs(&cfg)...)
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, pairs...); err != nil {
		return nil, err
	}
	target, err := unpackEndpoint(toVal)
	if err != nil {
		return nil, fmt.Errorf("%s: to: %w", fn.Name(), err)
	}
	compiled, err := filter.NewRule(cfg)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", fn.Name(), err)
	}
	rt := compiledRoute{target: target, rule: compiled}
	return newOpaque("route", fmt.Sprintf("route(to=%s)", target.String()), rt), nil
}

// --- Topology Builtins ---

func (e *scriptEnv) builtinFanOut(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var def fanOutDef
	var backpressure string
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &def.name,
		"branches", optList(&def.branches, unpackEndpoint),
		"buffer_size?", optBounded(&def.bufSize, 0, netutil.MaxQueueBufferSize),
		"backpressure?", optString(&backpressure),
	); err != nil {
		return nil, err
	}
	if len(def.branches) == 0 {
		return nil, fmt.Errorf("fanout %q: at least one branch is required", def.name)
	}
	switch strings.ToLower(backpressure) {
	case "", "block":
		def.backpressure = engine.BackpressureBlock
	case "drop_newest":
		def.backpressure = engine.BackpressureDropNewest
	default:
		return nil, fmt.Errorf("fanout %q: unknown backpressure %q (supported: block, drop_newest)", def.name, backpressure)
	}
	if err := e.registerEndpoint(def.name, kindFanOut); err != nil {
		return nil, err
	}
	e.fanOutDefs[def.name] = &def
	return &endpointHandle{module: def.name, kind: kindFanOut}, nil
}

func (e *scriptEnv) builtinRouter(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var def routerDef
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &def.name,
		"routes?", optOpaqueList(&def.routes, "route"),
		"default?", optParse(&def.defaultTo, unpackEndpoint),
	); err != nil {
		return nil, err
	}
	if len(def.routes) == 0 && def.defaultTo == nil {
		return nil, fmt.Errorf("router %q: requires routes or default", def.name)
	}
	if err := e.registerEndpoint(def.name, kindRouter); err != nil {
		return nil, err
	}
	e.routerDefs[def.name] = &def
	return &endpointHandle{module: def.name, kind: kindRouter}, nil
}

func chainFieldPairs(def *chainDef, inputSet *bool) []any {
	return []any{
		"input?", optUnpacker(func(v starlark.Value) error {
			if inputSet != nil {
				*inputSet = true
			}
			eps, err := unpackSequence(v, unpackEndpoint)
			if err != nil {
				return err
			}
			def.from = eps
			return nil
		}),
		"transforms?", optList(&def.transforms, unpackTransform),
		"output?", optParse(&def.to, unpackEndpoint),
		"fan_in?", optBool(&def.fanIn),
		"buffer_size?", optBounded(&def.fanInBufSize, 0, netutil.MaxQueueBufferSize),
		"enabled?", optBool(&def.enabled),
		"track_flows?", optBool(&def.trackFlows),
	}
}

func (e *scriptEnv) builtinChain(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	def := chainDef{enabled: true, trackFlows: true}
	var reverseVal starlark.Value
	pairs := append([]any{"name", &def.name}, chainFieldPairs(&def, nil)...)
	pairs = append(pairs, "reverse?", &reverseVal)
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, pairs...); err != nil {
		return nil, err
	}
	if err := e.registerEndpoint(def.name, kindChain); err != nil {
		return nil, err
	}

	var revDef *chainDef
	if reverseVal != nil && reverseVal != starlark.None {
		var err error
		revDef, err = e.unpackReverseChain(def, reverseVal)
		if err != nil {
			return nil, fmt.Errorf("chain %q: reverse: %w", def.name, err)
		}
	}
	if revDef != nil {
		if revDef.name == def.name {
			return nil, fmt.Errorf("duplicate endpoint name %q used by both %s and %s", revDef.name, kindChain, kindChain)
		}
		if err := e.registerEndpoint(revDef.name, kindChain); err != nil {
			return nil, err
		}
		e.chainDefs[revDef.name] = revDef
	}

	e.chainDefs[def.name] = &def
	return &endpointHandle{module: def.name, kind: kindChain}, nil
}

func (e *scriptEnv) unpackReverseChain(fwd chainDef, v starlark.Value) (*chainDef, error) {
	rev := chainDef{
		name:         fwd.name + "-reverse",
		enabled:      fwd.enabled,
		trackFlows:   fwd.trackFlows,
		fanInBufSize: fwd.fanInBufSize,
	}
	hasExplicitInput := false

	switch x := v.(type) {
	case starlark.Bool:
		if !bool(x) {
			return nil, nil
		}
	case *transformHandle, *starlark.List, starlark.Tuple:
		txs, err := unpackSequence(v, unpackTransform)
		if err != nil {
			return nil, err
		}
		rev.transforms = txs
	case *starlark.Dict:
		pairs := append([]any{"name?", optString(&rev.name)}, chainFieldPairs(&rev, &hasExplicitInput)...)
		if err := unpackDict("reverse", x, pairs...); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("expected bool, transform, list of transforms, or dict, got %s", v.Type())
	}

	if hasExplicitInput && len(rev.from) == 0 {
		return nil, fmt.Errorf("input must not be empty")
	}
	if rev.enabled {
		if len(rev.from) == 0 {
			if fwd.to == nil {
				return nil, fmt.Errorf("requires a forward output or explicit reverse input")
			}
			inferred := e.collectReplyInputs(fwd.to)
			if len(inferred) == 0 {
				return nil, fmt.Errorf("no reply input port found on output %q (enable bidirectional = True or set reverse input)", fwd.to.String())
			}
			rev.from = inferred
		}
		if rev.to == nil {
			out, err := e.inferReplyOutput(fwd.from)
			if err != nil {
				return nil, err
			}
			rev.to = out
		}
	}
	return &rev, nil
}

func (e *scriptEnv) collectReplyInputs(ep *endpointHandle) []*endpointHandle {
	var out []*endpointHandle
	visited := make(map[string]bool)

	var visit func(h *endpointHandle)
	visit = func(h *endpointHandle) {
		if h == nil || h.reply || visited[h.module] {
			return
		}
		visited[h.module] = true
		switch h.kind {
		case kindIO:
			if def, ok := e.ioDefs[h.module]; ok && def.caps.hasReplyInput {
				out = append(out, &endpointHandle{module: h.module, reply: true, kind: kindIO})
			}
		case kindFanOut:
			if fo, ok := e.fanOutDefs[h.module]; ok {
				_ = fo.forEachTarget(func(_ string, target *endpointHandle) error {
					visit(target)
					return nil
				})
			}
		case kindRouter:
			if rt, ok := e.routerDefs[h.module]; ok {
				_ = rt.forEachTarget(func(_ string, target *endpointHandle) error {
					visit(target)
					return nil
				})
			}
		case kindChain:
			if ch, ok := e.chainDefs[h.module]; ok && ch.enabled {
				visit(ch.to)
			}
		}
	}
	visit(ep)
	return out
}

func (e *scriptEnv) inferReplyOutput(from []*endpointHandle) (*endpointHandle, error) {
	if len(from) == 0 {
		return nil, fmt.Errorf("requires a forward input or explicit reverse output")
	}
	if len(from) > 1 {
		return nil, fmt.Errorf("cannot infer reply output from multiple forward inputs (set reverse output explicitly)")
	}
	in := from[0]
	if in.kind != kindIO || in.reply {
		return nil, fmt.Errorf("cannot infer reply output from %q (set reverse output explicitly)", in.String())
	}
	def, ok := e.ioDefs[in.module]
	if !ok || !def.caps.hasReplyOutput {
		return nil, fmt.Errorf("input %q does not expose a reply output (set reverse output explicitly)", in.module)
	}
	return &endpointHandle{module: in.module, reply: true, kind: kindIO}, nil
}
