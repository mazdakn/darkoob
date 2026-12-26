package config

import (
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"

	"go.starlark.net/starlark"
	"go.starlark.net/starlarkstruct"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/internal/netutil"
	"github.com/mazdakn/darkoob/internal/util"
	"github.com/mazdakn/darkoob/io/afpacket"
	"github.com/mazdakn/darkoob/io/file"
	"github.com/mazdakn/darkoob/io/pcap"
	"github.com/mazdakn/darkoob/io/pktgen"
	"github.com/mazdakn/darkoob/io/tcp"
	"github.com/mazdakn/darkoob/io/tun"
	"github.com/mazdakn/darkoob/io/udp"
	"github.com/mazdakn/darkoob/io/wireguard"
	"github.com/mazdakn/darkoob/net/flow"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
	dkstar "github.com/mazdakn/darkoob/starlark"
	"github.com/mazdakn/darkoob/transform/echo"
	"github.com/mazdakn/darkoob/transform/filter"
	"github.com/mazdakn/darkoob/transform/inspect"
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

func (e *scriptEnv) registerIO(fn *starlark.Builtin, name string, cfg validatable, caps ioCaps, build func(*buildState) (any, error)) (starlark.Value, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("%s(%q): %w", fn.Name(), name, err)
	}
	if err := e.registerEndpoint(name, kindIO); err != nil {
		return nil, err
	}
	e.ioDefs[name] = &ioDef{name: name, caps: caps, build: build}
	return &endpointHandle{module: name, kind: kindIO}, nil
}

func (e *scriptEnv) addTransform(fn *starlark.Builtin, name string, tx engine.Transformer, err error) (starlark.Value, error) {
	if err != nil {
		return nil, fmt.Errorf("%s(%q): %w", fn.Name(), name, err)
	}
	if name == "" {
		return nil, fmt.Errorf("transform name must not be empty")
	}
	if _, exists := e.txNames[name]; exists {
		return nil, fmt.Errorf("transform %q is already defined", name)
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
		"default_buffer_size?", optNonNegInt(&e.defaultBufSize),
		"log_level?", optUnpacker(func(v starlark.Value) error {
			s, err := unpackString(v)
			if err != nil {
				return err
			}
			level := strings.ToLower(s)
			if _, err := util.ParseLogLevel(level); err != nil {
				return err
			}
			e.logLevel = level
			return nil
		}),
		"metrics_addr?", optUnpacker(func(v starlark.Value) error {
			addr, err := unpackString(v)
			if err != nil {
				return err
			}
			if addr != "" {
				if err := netutil.ValidateHostPort(addr, true, true); err != nil {
					return err
				}
			}
			e.metricsAddr = addr
			return nil
		}),
	); err != nil {
		return nil, err
	}
	return starlark.None, nil
}

type scriptSpec struct {
	code     string
	file     string
	entry    string
	maxSteps uint64
}

func (e *scriptEnv) resolveScriptFile(sc *scriptSpec) error {
	if sc.file == "" {
		return nil
	}
	resolved, err := e.resolveSandboxedPath(sc.file)
	if err != nil {
		return err
	}
	sc.file = resolved
	return nil
}

func compileFlowHooks[H any](
	e *scriptEnv,
	event string,
	compile func(dkstar.Options) (H, error),
) func(starlark.Value) ([]H, error) {
	return func(v starlark.Value) ([]H, error) {
		scripts, err := e.unpackFlowScripts(v)
		if err != nil {
			return nil, err
		}
		out := make([]H, 0, len(scripts))
		for i, sc := range scripts {
			h, err := compile(dkstar.Options{
				Name:     fmt.Sprintf("flows:%s[%d]", event, i),
				Code:     sc.code,
				File:     sc.file,
				Entry:    sc.entry,
				MaxSteps: sc.maxSteps,
				Logger:   e.runtimeLogger,
			})
			if err != nil {
				return nil, fmt.Errorf("[%d]: %w", i, err)
			}
			out = append(out, h)
		}
		return out, nil
	}
}

func (e *scriptEnv) builtinFlows(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if len(args) > 0 {
		return nil, fmt.Errorf("%s: unexpected positional arguments (use keyword arguments)", fn.Name())
	}
	cfg := flow.TableConfig{MaxFlows: flow.DefaultMaxFlows}
	enabled := true
	if err := starlark.UnpackArgs(fn.Name(), nil, kwargs,
		"max_flows?", optNonNegInt(&cfg.MaxFlows),
		"default_timeout?", optDur(&cfg.DefaultTimeout, false),
		"udp_timeout?", optDur(&cfg.UDPTimeout, false),
		"tcp_timeout?", optDur(&cfg.TCPTimeout, false),
		"icmp_timeout?", optDur(&cfg.ICMPTimeout, false),
		"closing_timeout?", optDur(&cfg.ClosingTimeout, false),
		"enabled?", &enabled,
		"on_create?", optParse(&cfg.OnCreate, compileFlowHooks(e, "on_create", dkstar.OnCreate)),
		"on_established?", optParse(&cfg.OnEstablished, compileFlowHooks(e, "on_established", dkstar.OnEstablished)),
		"on_expire?", optParse(&cfg.OnExpire, compileFlowHooks(e, "on_expire", dkstar.OnExpire)),
	); err != nil {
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
			if x == "" {
				return scriptSpec{}, fmt.Errorf("code must not be empty")
			}
			return scriptSpec{code: string(x)}, nil
		case *starlark.Dict:
			var sc scriptSpec
			for _, kv := range x.Items() {
				k, err := unpackString(kv[0])
				if err != nil {
					return sc, fmt.Errorf("script dict keys: %w", err)
				}
				if kv[1] == starlark.None {
					continue
				}
				switch k {
				case "code":
					err = optNonEmptyString(&sc.code, "code").Unpack(kv[1])
				case "file":
					err = optNonEmptyString(&sc.file, "file").Unpack(kv[1])
				case "entry":
					err = optString(&sc.entry).Unpack(kv[1])
				case "max_steps":
					err = optBounded(&sc.maxSteps, 1, math.MaxInt64).Unpack(kv[1])
				default:
					return sc, fmt.Errorf("unknown script key %q", k)
				}
				if err != nil {
					return sc, fmt.Errorf("%s: %w", k, err)
				}
			}
			return sc, e.resolveScriptFile(&sc)
		default:
			return scriptSpec{}, fmt.Errorf("expected script string or dict, got %s", item.Type())
		}
	})
}

// --- I/O Builtins ---

func (e *scriptEnv) builtinUDPServer(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var cfg udp.ServerConfig
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &cfg.Name,
		"listen", &cfg.ListenAddr,
		"read_buffer_size?", optPosInt(&cfg.ReadBufferSize),
		"workers?", optPosInt(&cfg.Workers),
	); err != nil {
		return nil, err
	}
	return e.registerIO(fn, cfg.Name, cfg, serverCaps, func(b *buildState) (any, error) {
		c := cfg
		c.Logger = b.logger
		return udp.NewServer(c)
	})
}

func (e *scriptEnv) builtinUDPClient(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	cfg := udp.ClientConfig{MaxSessions: udp.DefaultMaxSessions}
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &cfg.Name,
		"remote?", &cfg.RemoteAddr,
		"use_packet_dst?", &cfg.UsePacketDst,
		"bidirectional?", &cfg.Bidirectional,
		"session_timeout?", optDur(&cfg.SessionTimeout, false),
		"max_sessions?", optNonNegInt(&cfg.MaxSessions),
		"read_buffer_size?", optPosInt(&cfg.ReadBufferSize),
		"reply_buffer_size?", optPosInt(&cfg.ReplyBufferSize),
	); err != nil {
		return nil, err
	}
	return e.registerIO(fn, cfg.Name, cfg, clientCaps(cfg.Bidirectional), func(b *buildState) (any, error) {
		c := cfg
		c.Logger = b.logger
		c.Flows = b.flows
		return udp.NewClient(c)
	})
}

func (e *scriptEnv) builtinTCPServer(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	cfg := tcp.ServerConfig{MaxConnections: tcp.DefaultMaxConnections}
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &cfg.Name,
		"listen", &cfg.ListenAddr,
		"read_buffer_size?", optPosInt(&cfg.ReadBufferSize),
		"max_connections?", optNonNegInt(&cfg.MaxConnections),
		"idle_timeout?", optDur(&cfg.IdleTimeout, false),
	); err != nil {
		return nil, err
	}
	return e.registerIO(fn, cfg.Name, cfg, serverCaps, func(b *buildState) (any, error) {
		c := cfg
		c.Logger = b.logger
		return tcp.NewServer(c)
	})
}

func (e *scriptEnv) builtinTCPClient(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	cfg := tcp.ClientConfig{MaxSessions: tcp.DefaultMaxSessions}
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &cfg.Name,
		"remote?", &cfg.RemoteAddr,
		"use_packet_dst?", &cfg.UsePacketDst,
		"bidirectional?", &cfg.Bidirectional,
		"dial_timeout?", optDur(&cfg.DialTimeout, false),
		"session_timeout?", optDur(&cfg.SessionTimeout, false),
		"max_sessions?", optNonNegInt(&cfg.MaxSessions),
		"read_buffer_size?", optPosInt(&cfg.ReadBufferSize),
		"reply_buffer_size?", optPosInt(&cfg.ReplyBufferSize),
	); err != nil {
		return nil, err
	}
	return e.registerIO(fn, cfg.Name, cfg, clientCaps(cfg.Bidirectional), func(b *buildState) (any, error) {
		c := cfg
		c.Logger = b.logger
		c.Flows = b.flows
		return tcp.NewClient(c)
	})
}

func (e *scriptEnv) builtinAFPacket(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var cfg afpacket.Config
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &cfg.Name,
		"iface?", &cfg.Interface,
		"snaplen?", optPosInt(&cfg.SnapLen),
		"max_packets?", optNonNegInt(&cfg.MaxPackets),
	); err != nil {
		return nil, err
	}
	return e.registerIO(fn, cfg.Name, cfg, inputCaps, func(b *buildState) (any, error) {
		c := cfg
		c.Logger = b.logger
		return afpacket.New(c)
	})
}

func (e *scriptEnv) builtinFile(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var cfg file.Config
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &cfg.Name,
		"path?", &cfg.Path,
		"append?", &cfg.Append,
		"delimiter?", optBytes(&cfg.Delimiter),
		"sync?", &cfg.Sync,
		"max_packets?", optNonNegInt(&cfg.MaxPackets),
	); err != nil {
		return nil, err
	}
	return e.registerIO(fn, cfg.Name, cfg, outputCaps, func(_ *buildState) (any, error) {
		return file.New(cfg)
	})
}

func (e *scriptEnv) builtinPCAP(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var cfg pcap.Config
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &cfg.Name,
		"path", &cfg.Path,
		"snaplen?", optBounded(&cfg.SnapLen, 1, math.MaxUint32),
		"link_type?", optParse(&cfg.LinkType, unpackPCAPLinkType),
		"sync?", &cfg.Sync,
		"max_packets?", optNonNegInt(&cfg.MaxPackets),
	); err != nil {
		return nil, err
	}
	return e.registerIO(fn, cfg.Name, cfg, outputCaps, func(_ *buildState) (any, error) {
		return pcap.New(cfg)
	})
}

func (e *scriptEnv) builtinPCAPReader(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var cfg pcap.ReaderConfig
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &cfg.Name,
		"path", &cfg.Path,
		"max_packets?", optNonNegInt(&cfg.MaxPackets),
		"realtime?", &cfg.Realtime,
	); err != nil {
		return nil, err
	}
	return e.registerIO(fn, cfg.Name, cfg, inputCaps, func(b *buildState) (any, error) {
		c := cfg
		c.Logger = b.logger
		return pcap.NewReader(c)
	})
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

func (e *scriptEnv) builtinPktGen(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var cfg pktgen.Config
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &cfg.Name,
		"protos?", optList(&cfg.Protos, true, "protocol or list of protocols", func(v starlark.Value) (proto.Proto, error) {
			return dkstar.UnpackProto("proto", v)
		}),
		"src_cidr?", &cfg.SrcCIDR,
		"dst_cidr?", &cfg.DstCIDR,
		"src_port_min?", optBounded(&cfg.SrcPortMin, 1, math.MaxUint16),
		"src_port_max?", optBounded(&cfg.SrcPortMax, 1, math.MaxUint16),
		"dst_port_min?", optBounded(&cfg.DstPortMin, 1, math.MaxUint16),
		"dst_port_max?", optBounded(&cfg.DstPortMax, 1, math.MaxUint16),
		"min_payload?", optNonNegInt(&cfg.MinPayload),
		"max_payload?", optNonNegInt(&cfg.MaxPayload),
		"ingress_iface?", &cfg.IngressIface,
		"max_packets?", optNonNegInt(&cfg.MaxPackets),
		"interval?", optDur(&cfg.Interval, true),
		"seed?", optUnpacker(func(v starlark.Value) error {
			n, err := dkstar.UnpackInt64("value", v)
			if err != nil {
				return err
			}
			cfg.Seed = n
			cfg.HasSeed = true
			return nil
		}),
	); err != nil {
		return nil, err
	}
	return e.registerIO(fn, cfg.Name, cfg, inputCaps, func(b *buildState) (any, error) {
		c := cfg
		c.Logger = b.logger
		return pktgen.New(c)
	})
}

func (e *scriptEnv) builtinTUN(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var cfg tun.Config
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &cfg.Name,
		"iface?", &cfg.Interface,
		"mtu?", optPosInt(&cfg.MTU),
		"address?", &cfg.Address,
		"up?", &cfg.Up,
	); err != nil {
		return nil, err
	}
	return e.registerIO(fn, cfg.Name, cfg, serverCaps, func(b *buildState) (any, error) {
		c := cfg
		c.Logger = b.logger
		return tun.New(c)
	})
}

func (e *scriptEnv) builtinWireGuard(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var cfg wireguard.Config
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &cfg.Name,
		"private_key", &cfg.PrivateKey,
		"listen_port?", optNonNegInt(&cfg.ListenPort),
		"mtu?", optPosInt(&cfg.MTU),
		"uapi?", &cfg.UAPI,
		"outbound_buffer_size?", optPosInt(&cfg.OutboundBufferSize),
		"reply_buffer_size?", optPosInt(&cfg.ReplyBufferSize),
		"peers?", optOpaqueList(&cfg.Peers, "peer"),
	); err != nil {
		return nil, err
	}
	return e.registerIO(fn, cfg.Name, cfg, clientCaps(true), func(b *buildState) (any, error) {
		c := cfg
		c.Logger = b.logger
		return wireguard.New(c)
	})
}

func builtinPeer(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if len(args) > 0 {
		return nil, fmt.Errorf("%s: unexpected positional arguments (use keyword arguments)", fn.Name())
	}
	var p wireguard.PeerConfig
	if err := starlark.UnpackArgs(fn.Name(), nil, kwargs,
		"public_key", &p.PublicKey,
		"preshared_key?", &p.PresharedKey,
		"endpoint?", &p.Endpoint,
		"allowed_ips?", optList(&p.AllowedIPs, true, "string or list of strings", unpackString),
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
	return e.addTransform(fn, cfg.Name, echo.New(cfg), nil)
}

func (e *scriptEnv) builtinInspect(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	cfg := inspect.Config{TagFlow: true}
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &cfg.Name,
		"protocols?", optList(&cfg.Protocols, true, "string or list of strings", unpackString),
		"tag_flow?", &cfg.TagFlow,
	); err != nil {
		return nil, err
	}
	tx, err := inspect.New(cfg)
	return e.addTransform(fn, cfg.Name, tx, err)
}

func (e *scriptEnv) builtinStarlarkTransform(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var name string
	var sc scriptSpec
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &name,
		"code?", optNonEmptyString(&sc.code, "code"),
		"file?", optNonEmptyString(&sc.file, "file"),
		"entry?", &sc.entry,
		"max_steps?", optBounded(&sc.maxSteps, 1, math.MaxInt64),
	); err != nil {
		return nil, err
	}
	if err := e.resolveScriptFile(&sc); err != nil {
		return nil, fmt.Errorf("%s(%q): %w", fn.Name(), name, err)
	}
	tx, err := dkstar.NewTransformer(dkstar.Options{
		Name:     name,
		Code:     sc.code,
		File:     sc.file,
		Entry:    sc.entry,
		MaxSteps: sc.maxSteps,
		Logger:   e.runtimeLogger,
	})
	return e.addTransform(fn, name, tx, err)
}

func (e *scriptEnv) builtinFilter(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var cfg filter.Config
	var defaultAction string
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &cfg.Name,
		"default_action?", &defaultAction,
		"trace?", &cfg.Trace,
		"rules?", optOpaqueList(&cfg.Rules, "rule"),
	); err != nil {
		return nil, err
	}
	if defaultAction != "" {
		act, err := filter.ParseAction(defaultAction)
		if err != nil {
			return nil, fmt.Errorf("%s(%q): invalid default_action: %w", fn.Name(), cfg.Name, err)
		}
		cfg.DefaultAction = act
	}
	tx, err := filter.New(cfg)
	return e.addTransform(fn, cfg.Name, tx, err)
}

func criteriaMatchPairs(prefix string, c *filter.Criteria) []any {
	return []any{
		prefix + "proto?", optList(&c.Protos, true, "protocol or list of protocols", func(v starlark.Value) (proto.Proto, error) {
			return dkstar.UnpackProto("proto", v)
		}),
		prefix + "src_net?", optList(&c.SrcNets, true, "string or list of strings", unpackString),
		prefix + "dst_net?", optList(&c.DstNets, true, "string or list of strings", unpackString),
		prefix + "src_port?", optList(&c.SrcPorts, true, "port or list of ports", func(v starlark.Value) (uint16, error) {
			return dkstar.UnpackUint16("port", v)
		}),
		prefix + "dst_port?", optList(&c.DstPorts, true, "port or list of ports", func(v starlark.Value) (uint16, error) {
			return dkstar.UnpackUint16("port", v)
		}),
		prefix + "src_addr_port?", optList(&c.SrcAddrPorts, true, "string or list of strings", unpackString),
		prefix + "dst_addr_port?", optList(&c.DstAddrPorts, true, "string or list of strings", unpackString),
		prefix + "src_iface?", optList(&c.SrcIfaces, true, "string or list of strings", unpackString),
		prefix + "dst_iface?", optList(&c.DstIfaces, true, "string or list of strings", unpackString),
		prefix + "state?", optParsedStrings(&c.States, flow.ParseState),
		prefix + "direction?", optParsedStrings(&c.Directions, flow.ParseDirection),
		prefix + "meta?", optParse(&c.Meta, unpackMetaDict),
		prefix + "flow_meta?", optParse(&c.FlowMeta, unpackMetaDict),
		prefix + "ip_flags?", optParsedStrings(&c.IPFlags, packet.ParseIPFlags),
		prefix + "tcp_flags?", optParsedStrings(&c.TCPFlags, packet.ParseTCPFlags),
		prefix + "icmp_type?", optList(&c.ICMPTypes, true, "uint8 or list of uint8", func(v starlark.Value) (uint8, error) {
			return dkstar.UnpackBounded[uint8]("value", v, 0, math.MaxUint8)
		}),
		prefix + "icmp_code?", optList(&c.ICMPCodes, true, "uint8 or list of uint8", func(v starlark.Value) (uint8, error) {
			return dkstar.UnpackBounded[uint8]("value", v, 0, math.MaxUint8)
		}),
	}
}

func ruleMatchPairs(cfg *filter.RuleConfig) []any {
	pairs := criteriaMatchPairs("", &cfg.Match)
	pairs = append(pairs, criteriaMatchPairs("not_", &cfg.Not)...)
	return append(pairs,
		"ip_fragment?", optUnpacker(func(v starlark.Value) error {
			var b bool
			if err := optBool(&b).Unpack(v); err != nil {
				return err
			}
			cfg.IPFragment = &b
			return nil
		}),
		"payload?", optString(&cfg.Payload),
	)
}

func builtinRule(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if len(args) > 0 {
		return nil, fmt.Errorf("%s: unexpected positional arguments (use keyword arguments)", fn.Name())
	}
	var cfg filter.RuleConfig
	var action string
	pairs := append([]any{
		"action", &action,
		"name?", optString(&cfg.Name),
		"order?", optBounded(&cfg.Order, 0, math.MaxInt64),
	}, ruleMatchPairs(&cfg)...)
	if err := starlark.UnpackArgs(fn.Name(), nil, kwargs, pairs...); err != nil {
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
		"buffer_size?", optNonNegInt(&def.bufSize),
		"backpressure?", &backpressure,
		"branches?", optList(&def.branches, true, "endpoint or list of endpoints", unpackEndpoint),
		"routes?", optOpaqueList(&def.routes, "route"),
		"default?", optParse(&def.defaultTo, unpackEndpoint),
	); err != nil {
		return nil, err
	}
	switch strings.ToLower(backpressure) {
	case "", "block":
		def.backpressure = engine.BackpressureBlock
	case "drop_newest":
		def.backpressure = engine.BackpressureDropNewest
	default:
		return nil, fmt.Errorf("fanout %q: unknown backpressure %q (supported: block, drop_newest)", def.name, backpressure)
	}
	hasBranches := len(def.branches) > 0
	hasRouting := len(def.routes) > 0 || def.defaultTo != nil
	if hasBranches && hasRouting {
		return nil, fmt.Errorf("fanout %q: specify either branches or routes/default, not both", def.name)
	}
	if !hasBranches && !hasRouting {
		return nil, fmt.Errorf("fanout %q: requires branches or routes/default", def.name)
	}
	if err := e.registerEndpoint(def.name, kindFanOut); err != nil {
		return nil, err
	}
	e.fanOutDefs[def.name] = &def
	return &endpointHandle{module: def.name, kind: kindFanOut}, nil
}

func (e *scriptEnv) builtinRouter(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var def fanOutDef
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
	if err := e.registerEndpoint(def.name, kindFanOut); err != nil {
		return nil, err
	}
	e.fanOutDefs[def.name] = &def
	return &endpointHandle{module: def.name, kind: kindFanOut}, nil
}

func (e *scriptEnv) builtinChain(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	def := chainDef{enabled: true, trackFlows: true}
	var reverseVal starlark.Value
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &def.name,
		"input?", optList(&def.from, true, "endpoint or list of endpoints", unpackEndpoint),
		"transforms?", optList(&def.transforms, true, "transform or list of transforms", unpackTransform),
		"output?", optParse(&def.to, unpackEndpoint),
		"fan_in?", &def.fanIn,
		"buffer_size?", optNonNegInt(&def.fanInBufSize),
		"enabled?", &def.enabled,
		"track_flows?", &def.trackFlows,
		"reverse?", &reverseVal,
	); err != nil {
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

	if err := e.registerEndpoint(def.name, kindChain); err != nil {
		return nil, err
	}
	e.chainDefs[def.name] = &def

	if revDef != nil {
		if err := e.registerEndpoint(revDef.name, kindChain); err != nil {
			delete(e.endpoints, def.name)
			delete(e.chainDefs, def.name)
			return nil, err
		}
		e.chainDefs[revDef.name] = revDef
	}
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
		txs, err := unpackSequence(v, true, "transform or list of transforms", unpackTransform)
		if err != nil {
			return nil, err
		}
		rev.transforms = txs
	case *starlark.Dict:
		for _, kv := range x.Items() {
			k, err := unpackString(kv[0])
			if err != nil {
				return nil, fmt.Errorf("dict keys: %w", err)
			}
			if kv[1] == starlark.None {
				continue
			}
			switch k {
			case "name":
				err = optString(&rev.name).Unpack(kv[1])
			case "input":
				hasExplicitInput = true
				err = optList(&rev.from, true, "endpoint or list of endpoints", unpackEndpoint).Unpack(kv[1])
			case "transforms":
				err = optList(&rev.transforms, true, "transform or list of transforms", unpackTransform).Unpack(kv[1])
			case "output":
				err = optParse(&rev.to, unpackEndpoint).Unpack(kv[1])
			case "fan_in":
				err = optBool(&rev.fanIn).Unpack(kv[1])
			case "buffer_size":
				err = optNonNegInt(&rev.fanInBufSize).Unpack(kv[1])
			case "enabled":
				err = optBool(&rev.enabled).Unpack(kv[1])
			case "track_flows":
				err = optBool(&rev.trackFlows).Unpack(kv[1])
			default:
				return nil, fmt.Errorf("unknown reverse key %q", k)
			}
			if err != nil {
				return nil, fmt.Errorf("%s: %w", k, err)
			}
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
	seenIO := make(map[string]bool)
	visitedChain := make(map[string]bool)
	visitedFO := make(map[string]bool)

	var visit func(h *endpointHandle)
	visit = func(h *endpointHandle) {
		if h == nil {
			return
		}
		switch h.kind {
		case kindIO:
			if h.reply || seenIO[h.module] {
				return
			}
			if def, ok := e.ioDefs[h.module]; ok && def.caps.hasReplyInput {
				seenIO[h.module] = true
				out = append(out, &endpointHandle{module: h.module, reply: true, kind: kindIO})
			}
		case kindFanOut:
			if visitedFO[h.module] {
				return
			}
			visitedFO[h.module] = true
			if fo, ok := e.fanOutDefs[h.module]; ok {
				_ = fo.forEachTarget(func(target *endpointHandle) error {
					visit(target)
					return nil
				})
			}
		case kindChain:
			if visitedChain[h.module] {
				return
			}
			visitedChain[h.module] = true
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
