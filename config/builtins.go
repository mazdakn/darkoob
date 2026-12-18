package config

import (
	"fmt"
	"log/slog"
	"maps"
	"math"
	"slices"
	"strings"
	"time"

	"go.starlark.net/starlark"
	"go.starlark.net/starlarkstruct"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/flow"
	flowstarlark "github.com/mazdakn/darkoob/flow/starlark"
	"github.com/mazdakn/darkoob/io/afpacket"
	"github.com/mazdakn/darkoob/io/file"
	"github.com/mazdakn/darkoob/io/pcap"
	"github.com/mazdakn/darkoob/io/tun"
	"github.com/mazdakn/darkoob/io/udpclient"
	"github.com/mazdakn/darkoob/io/udpserver"
	"github.com/mazdakn/darkoob/io/wireguard"
	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/transform/echo"
	"github.com/mazdakn/darkoob/transform/filter"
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
			"udp_server": starlark.NewBuiltin("io.udp_server", e.builtinUDPServer),
			"udp_client": starlark.NewBuiltin("io.udp_client", e.builtinUDPClient),
			"afpacket":   starlark.NewBuiltin("io.afpacket", e.builtinAFPacket),
			"file":       starlark.NewBuiltin("io.file", e.builtinFile),
			"pcap":       starlark.NewBuiltin("io.pcap", e.builtinPCAP),
			"tun":        starlark.NewBuiltin("io.tun", e.builtinTUN),
			"wireguard":  starlark.NewBuiltin("io.wireguard", e.builtinWireGuard),
		},
	}

	txMod := &starlarkstruct.Module{
		Name: "transform",
		Members: starlark.StringDict{
			"filter":   starlark.NewBuiltin("transform.filter", e.builtinFilter),
			"echo":     starlark.NewBuiltin("transform.echo", e.builtinEcho),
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
		"fanout":    starlark.NewBuiltin("fanout", e.builtinFanOut),
		"chain":     starlark.NewBuiltin("chain", e.builtinChain),
		"var":       starlark.NewBuiltin("var", e.builtinVar),
		"vars":      varsDict,
	}
}

type optBuilder[O any] struct {
	prefix string
	opts   []O
	err    error
}

func newOptBuilder[O any](prefix string, base ...O) *optBuilder[O] {
	return &optBuilder[O]{prefix: prefix, opts: base}
}

func (b *optBuilder[O]) fail(err error) {
	if b.err == nil && err != nil {
		b.err = fmt.Errorf("%s: %w", b.prefix, err)
	}
}

func (b *optBuilder[O]) intOpt(field string, v starlark.Value, fn func(int) O) {
	if b.err != nil || !isSet(v) {
		return
	}
	n, err := unpackInt(field, v)
	if err != nil {
		b.fail(err)
		return
	}
	b.opts = append(b.opts, fn(n))
}

func (b *optBuilder[O]) durOpt(field string, v starlark.Value, fn func(time.Duration) O) {
	if b.err != nil || !isSet(v) {
		return
	}
	d, err := unpackDuration(field, v)
	if err != nil {
		b.fail(err)
		return
	}
	b.opts = append(b.opts, fn(d))
}

func (b *optBuilder[O]) nonEmptyStrOpt(val string, fn func(string) O) {
	if b.err == nil && val != "" {
		b.opts = append(b.opts, fn(val))
	}
}

func (e *scriptEnv) addIO(name string, build func(*buildState) (any, error)) (starlark.Value, error) {
	if err := e.registerEndpoint(name, kindIO); err != nil {
		return nil, err
	}
	e.ioDefs[name] = &ioDef{name: name, build: build}
	return &endpointHandle{module: name, kind: kindIO}, nil
}

func (e *scriptEnv) addTransform(name string, build func(*buildState) (module.Transformer, error)) (starlark.Value, error) {
	if name == "" {
		return nil, fmt.Errorf("transform name must not be empty")
	}
	if _, exists := e.txDefs[name]; exists {
		return nil, fmt.Errorf("transform %q is already defined", name)
	}
	e.txDefs[name] = &txDef{name: name, build: build}
	return &transformHandle{name: name}, nil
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
	var bufVal, levelVal starlark.Value
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"default_buffer_size?", &bufVal,
		"log_level?", &levelVal,
	); err != nil {
		return nil, err
	}
	if isSet(bufVal) {
		n, err := unpackInt("default_buffer_size", bufVal)
		if err != nil {
			return nil, fmt.Errorf("engine: %w", err)
		}
		if n < 0 {
			return nil, fmt.Errorf("engine: default_buffer_size must be non-negative, got %d", n)
		}
		e.defaultBufSize = n
	}
	if isSet(levelVal) {
		s, ok := levelVal.(starlark.String)
		if !ok {
			return nil, fmt.Errorf("engine: log_level must be a string, got %s", levelVal.Type())
		}
		level := strings.ToLower(string(s))
		if _, err := ParseLogLevel(level); err != nil {
			return nil, fmt.Errorf("engine: %w", err)
		}
		e.logLevel = level
	}
	return starlark.None, nil
}

type flowScriptSpec struct {
	code     string
	file     string
	entry    string
	maxSteps uint64
}

func appendFlowHooks[H any](
	dst []flow.Option,
	event string,
	scripts []flowScriptSpec,
	logger *slog.Logger,
	compile func(flowstarlark.Options) (H, error),
	wrap func(H) flow.Option,
) ([]flow.Option, error) {
	for i, sc := range scripts {
		h, err := compile(flowstarlark.Options{
			Name:     fmt.Sprintf("flows:%s[%d]", event, i),
			Code:     sc.code,
			HasCode:  sc.code != "",
			File:     sc.file,
			Entry:    sc.entry,
			MaxSteps: sc.maxSteps,
			Logger:   logger,
		})
		if err != nil {
			return nil, fmt.Errorf("%s[%d]: %w", event, i, err)
		}
		dst = append(dst, wrap(h))
	}
	return dst, nil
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

	ob := newOptBuilder[flow.Option]("flows")
	if isSet(maxFlowsVal) {
		n, err := unpackInt("max_flows", maxFlowsVal)
		if err != nil {
			ob.fail(err)
		} else if n < 0 {
			ob.fail(fmt.Errorf("max_flows must be non-negative, got %d", n))
		} else {
			ob.opts = append(ob.opts, flow.WithMaxFlows(n))
		}
	}
	ob.durOpt("default_timeout", defTOVal, flow.WithDefaultTimeout)
	ob.durOpt("udp_timeout", udpTOVal, flow.WithUDPTimeout)
	ob.durOpt("tcp_timeout", tcpTOVal, flow.WithTCPTimeout)
	ob.durOpt("icmp_timeout", icmpTOVal, flow.WithICMPTimeout)
	ob.durOpt("closing_timeout", closeTOVal, flow.WithClosingTimeout)
	if ob.err != nil {
		return nil, ob.err
	}

	unpackEvent := func(label string, v starlark.Value) ([]flowScriptSpec, error) {
		if !isSet(v) {
			return nil, nil
		}
		scripts, err := e.unpackFlowScripts(v)
		if err != nil {
			return nil, fmt.Errorf("flows: %s: %w", label, err)
		}
		return scripts, nil
	}
	createScripts, err := unpackEvent("on_create", onCreateVal)
	if err != nil {
		return nil, err
	}
	estScripts, err := unpackEvent("on_established", onEstVal)
	if err != nil {
		return nil, err
	}
	expScripts, err := unpackEvent("on_expire", onExpVal)
	if err != nil {
		return nil, err
	}

	baseOpts := ob.opts
	e.flowsEnabled = enabled
	e.flowBuild = func(logger *slog.Logger) (*flow.Table, error) {
		allOpts := make([]flow.Option, 0, len(baseOpts)+1+len(createScripts)+len(estScripts)+len(expScripts))
		allOpts = append(allOpts, flow.WithLogger(logger))
		allOpts = append(allOpts, baseOpts...)
		if allOpts, err = appendFlowHooks(allOpts, "on_create", createScripts, logger, flowstarlark.OnCreate, flow.WithOnCreate); err != nil {
			return nil, err
		}
		if allOpts, err = appendFlowHooks(allOpts, "on_established", estScripts, logger, flowstarlark.OnEstablished, flow.WithOnEstablished); err != nil {
			return nil, err
		}
		if allOpts, err = appendFlowHooks(allOpts, "on_expire", expScripts, logger, flowstarlark.OnExpire, flow.WithOnExpire); err != nil {
			return nil, err
		}
		return flow.NewTable(allOpts...)
	}
	return starlark.None, nil
}

func (e *scriptEnv) unpackFlowScripts(v starlark.Value) ([]flowScriptSpec, error) {
	return unpackSequence(v, true, "script string, dict, or list", func(item starlark.Value) (flowScriptSpec, error) {
		switch x := item.(type) {
		case starlark.String:
			if string(x) == "" {
				return flowScriptSpec{}, fmt.Errorf("script code must not be empty")
			}
			return flowScriptSpec{code: string(x)}, nil
		case *starlark.Dict:
			var sc flowScriptSpec
			for _, kv := range x.Items() {
				keyVal, ok := kv[0].(starlark.String)
				if !ok {
					return flowScriptSpec{}, fmt.Errorf("script dict keys must be strings, got %s", kv[0].Type())
				}
				k := string(keyVal)
				val := kv[1]
				if val == starlark.None {
					continue
				}
				switch k {
				case "code":
					s, ok := val.(starlark.String)
					if !ok {
						return flowScriptSpec{}, fmt.Errorf("code must be a string, got %s", val.Type())
					}
					sc.code = string(s)
				case "file":
					s, ok := val.(starlark.String)
					if !ok {
						return flowScriptSpec{}, fmt.Errorf("file must be a string, got %s", val.Type())
					}
					resolved, err := e.resolveSandboxedPath(string(s))
					if err != nil {
						return flowScriptSpec{}, err
					}
					sc.file = resolved
				case "entry":
					s, ok := val.(starlark.String)
					if !ok {
						return flowScriptSpec{}, fmt.Errorf("entry must be a string, got %s", val.Type())
					}
					sc.entry = string(s)
				case "max_steps":
					n, err := unpackInt("max_steps", val)
					if err != nil {
						return flowScriptSpec{}, err
					}
					if n <= 0 {
						return flowScriptSpec{}, fmt.Errorf("max_steps must be positive, got %d", n)
					}
					sc.maxSteps = uint64(n)
				default:
					return flowScriptSpec{}, fmt.Errorf("unknown script key %q", k)
				}
			}
			if sc.code != "" && sc.file != "" {
				return flowScriptSpec{}, fmt.Errorf("specify either code or file, not both")
			}
			if sc.code == "" && sc.file == "" {
				return flowScriptSpec{}, fmt.Errorf("either code or file is required")
			}
			return sc, nil
		default:
			return flowScriptSpec{}, fmt.Errorf("expected script string or dict, got %s", item.Type())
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
	if listen == "" {
		return nil, fmt.Errorf("io.udp_server(%q): listen must not be empty", name)
	}
	ob := newOptBuilder(fmt.Sprintf("io.udp_server(%q)", name),
		udpserver.WithName(name),
		udpserver.WithListenAddr(listen),
	)
	ob.intOpt("read_buffer_size", readBuf, udpserver.WithReadBufferSize)
	ob.intOpt("workers", workersV, udpserver.WithWorkers)
	if ob.err != nil {
		return nil, ob.err
	}
	return e.addIO(name, func(b *buildState) (any, error) {
		return udpserver.New(append(slices.Clone(ob.opts), udpserver.WithLogger(b.logger))...)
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
	if remote == "" && !usePacketDst {
		return nil, fmt.Errorf("io.udp_client(%q): remote or use_packet_dst=True is required", name)
	}
	ob := newOptBuilder(fmt.Sprintf("io.udp_client(%q)", name),
		udpclient.WithName(name),
		udpclient.WithUsePacketDst(usePacketDst),
		udpclient.WithBidirectional(bidirectional),
	)
	ob.nonEmptyStrOpt(remote, udpclient.WithRemoteAddr)
	ob.durOpt("session_timeout", sessTO, udpclient.WithSessionTimeout)
	ob.intOpt("max_sessions", maxSess, udpclient.WithMaxSessions)
	ob.intOpt("read_buffer_size", readBuf, udpclient.WithReadBufferSize)
	ob.intOpt("reply_buffer_size", replyBuf, udpclient.WithReplyBufferSize)
	if ob.err != nil {
		return nil, ob.err
	}
	return e.addIO(name, func(b *buildState) (any, error) {
		all := append(slices.Clone(ob.opts), udpclient.WithLogger(b.logger))
		if b.flows != nil {
			all = append(all, udpclient.WithFlowTable(b.flows))
		}
		return udpclient.New(all...)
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
	ob := newOptBuilder(fmt.Sprintf("io.afpacket(%q)", name), afpacket.WithName(name))
	ob.nonEmptyStrOpt(iface, afpacket.WithInterface)
	ob.intOpt("snaplen", snaplenV, afpacket.WithSnapLen)
	ob.intOpt("max_packets", maxPktsV, afpacket.WithMaxPackets)
	if ob.err != nil {
		return nil, ob.err
	}
	return e.addIO(name, func(b *buildState) (any, error) {
		return afpacket.New(append(slices.Clone(ob.opts), afpacket.WithLogger(b.logger))...)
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
	ob := newOptBuilder(fmt.Sprintf("io.file(%q)", name),
		file.WithName(name),
		file.WithAppend(appendMode),
		file.WithSync(syncF),
	)
	ob.nonEmptyStrOpt(path, file.WithPath)
	ob.nonEmptyStrOpt(delim, func(s string) file.Option { return file.WithDelimiter([]byte(s)) })
	ob.intOpt("max_packets", maxPktsV, file.WithMaxPackets)
	if ob.err != nil {
		return nil, ob.err
	}
	return e.addIO(name, func(b *buildState) (any, error) {
		return file.New(append(slices.Clone(ob.opts), file.WithLogger(b.logger))...)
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
	if path == "" {
		return nil, fmt.Errorf("io.pcap(%q): path must not be empty", name)
	}
	ob := newOptBuilder(fmt.Sprintf("io.pcap(%q)", name),
		pcap.WithName(name),
		pcap.WithPath(path),
		pcap.WithSync(syncF),
	)
	if isSet(snaplenV) {
		n, err := unpackInt("snaplen", snaplenV)
		if err != nil {
			ob.fail(err)
		} else if n <= 0 || uint64(n) > math.MaxUint32 {
			ob.fail(fmt.Errorf("snaplen must be in [1, %d], got %d", uint32(math.MaxUint32), n))
		} else {
			ob.opts = append(ob.opts, pcap.WithSnapLen(uint32(n)))
		}
	}
	if isSet(linkTypeV) {
		lt, err := unpackPCAPLinkType(linkTypeV)
		if err != nil {
			ob.fail(err)
		} else {
			ob.opts = append(ob.opts, pcap.WithLinkType(lt))
		}
	}
	ob.intOpt("max_packets", maxPktsV, pcap.WithMaxPackets)
	if ob.err != nil {
		return nil, ob.err
	}
	return e.addIO(name, func(b *buildState) (any, error) {
		return pcap.New(append(slices.Clone(ob.opts), pcap.WithLogger(b.logger))...)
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
		n, err := unpackInt("link_type", x)
		if err != nil {
			return 0, err
		}
		if n < 0 || uint64(n) > math.MaxUint32 {
			return 0, fmt.Errorf("link_type %d out of range", n)
		}
		return uint32(n), nil
	default:
		return 0, fmt.Errorf("link_type must be a name or int, got %s", v.Type())
	}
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
	ob := newOptBuilder(fmt.Sprintf("io.tun(%q)", name), tun.WithName(name), tun.WithUp(up))
	ob.nonEmptyStrOpt(iface, tun.WithInterface)
	ob.nonEmptyStrOpt(address, tun.WithAddress)
	ob.intOpt("mtu", mtuV, tun.WithMTU)
	if ob.err != nil {
		return nil, ob.err
	}
	return e.addIO(name, func(b *buildState) (any, error) {
		return tun.New(append(slices.Clone(ob.opts), tun.WithLogger(b.logger))...)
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
	if privKey == "" {
		return nil, fmt.Errorf("io.wireguard(%q): private_key must not be empty", name)
	}
	ob := newOptBuilder(fmt.Sprintf("io.wireguard(%q)", name),
		wireguard.WithName(name),
		wireguard.WithPrivateKey(privKey),
	)
	ob.intOpt("listen_port", listenPortV, wireguard.WithListenPort)
	ob.intOpt("mtu", mtuV, wireguard.WithMTU)
	ob.nonEmptyStrOpt(uapi, wireguard.WithUAPI)
	ob.intOpt("outbound_buffer_size", outBufV, wireguard.WithOutboundBufferSize)
	ob.intOpt("reply_buffer_size", replyBufV, wireguard.WithReplyBufferSize)
	if isSet(peersVal) && ob.err == nil {
		peers, err := unpackSequence(peersVal, false, "list of peer(...)", func(item starlark.Value) (wireguard.PeerConfig, error) {
			ph, ok := item.(*peerHandle)
			if !ok {
				return wireguard.PeerConfig{}, fmt.Errorf("expected peer(...), got %s", item.Type())
			}
			return ph.cfg, nil
		})
		if err != nil {
			ob.fail(fmt.Errorf("peers: %w", err))
		}
		for _, p := range peers {
			ob.opts = append(ob.opts, wireguard.WithPeer(p))
		}
	}
	if ob.err != nil {
		return nil, ob.err
	}
	return e.addIO(name, func(b *buildState) (any, error) {
		return wireguard.New(append(slices.Clone(ob.opts), wireguard.WithLogger(b.logger))...)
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
	if pubKey == "" {
		return nil, fmt.Errorf("peer: public_key must not be empty")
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
	if isSet(kaVal) {
		n, err := unpackInt("persistent_keepalive", kaVal)
		if err != nil {
			return nil, fmt.Errorf("peer: %w", err)
		}
		if n < 0 {
			return nil, fmt.Errorf("peer: persistent_keepalive must be non-negative, got %d", n)
		}
		p.PersistentKeepalive = n
	}
	return &peerHandle{cfg: p}, nil
}

// --- Transform & Rule Builtins ---

func (e *scriptEnv) builtinEcho(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var name, prefix string
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "name", &name, "prefix?", &prefix); err != nil {
		return nil, err
	}
	ob := newOptBuilder(fmt.Sprintf("transform.echo(%q)", name), echo.WithName(name))
	ob.nonEmptyStrOpt(prefix, func(s string) echo.Option { return echo.WithPrefix([]byte(s)) })
	return e.addTransform(name, func(_ *buildState) (module.Transformer, error) {
		return echo.New(ob.opts...)
	})
}

func (e *scriptEnv) builtinStarlarkTransform(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var (
		name, code, filePath, entry string
		maxStepsVal                 starlark.Value
	)
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &name,
		"code?", &code,
		"file?", &filePath,
		"entry?", &entry,
		"max_steps?", &maxStepsVal,
	); err != nil {
		return nil, err
	}
	hasFile := hasKwarg(kwargs, "file")
	hasCode := hasKwarg(kwargs, "code")
	if hasCode && hasFile {
		return nil, fmt.Errorf("transform.starlark(%q): specify either code or file, not both", name)
	}
	if !hasCode && !hasFile {
		return nil, fmt.Errorf("transform.starlark(%q): either code or file is required", name)
	}

	ob := newOptBuilder(fmt.Sprintf("transform.starlark(%q)", name), starlarktx.WithName(name))
	if hasCode {
		ob.opts = append(ob.opts, starlarktx.WithCode(code))
	}
	if hasFile {
		resolved, err := e.resolveSandboxedPath(filePath)
		if err != nil {
			ob.fail(err)
		} else {
			ob.opts = append(ob.opts, starlarktx.WithFile(resolved))
		}
	}
	ob.nonEmptyStrOpt(entry, starlarktx.WithEntry)
	if isSet(maxStepsVal) {
		n, err := unpackInt("max_steps", maxStepsVal)
		if err != nil {
			ob.fail(err)
		} else if n <= 0 {
			ob.fail(fmt.Errorf("max_steps must be positive, got %d", n))
		} else {
			ob.opts = append(ob.opts, starlarktx.WithMaxSteps(uint64(n)))
		}
	}
	if ob.err != nil {
		return nil, ob.err
	}
	return e.addTransform(name, func(b *buildState) (module.Transformer, error) {
		return starlarktx.New(append(slices.Clone(ob.opts), starlarktx.WithLogger(b.logger))...)
	})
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
	opts := []filter.Option{
		filter.WithFilterName(name),
		filter.WithTrace(trace),
	}
	if defaultAction != "" {
		act, err := filter.ParseAction(defaultAction)
		if err != nil {
			return nil, fmt.Errorf("transform.filter(%q): invalid default_action: %w", name, err)
		}
		opts = append(opts, filter.WithDefaultAction(act))
	}
	var rules []*filter.Rule
	if isSet(rulesVal) {
		var err error
		rules, err = unpackSequence(rulesVal, false, "list of rule(...)", func(item starlark.Value) (*filter.Rule, error) {
			rh, ok := item.(*ruleHandle)
			if !ok {
				return nil, fmt.Errorf("expected rule(...), got %s", item.Type())
			}
			return rh.rule, nil
		})
		if err != nil {
			return nil, fmt.Errorf("transform.filter(%q): rules: %w", name, err)
		}
	}
	return e.addTransform(name, func(_ *buildState) (module.Transformer, error) {
		f, err := filter.New(opts...)
		if err != nil {
			return nil, err
		}
		for i, r := range rules {
			if err := f.AddRule(r); err != nil {
				return nil, fmt.Errorf("rules[%d]: %w", i, err)
			}
		}
		return f, nil
	})
}

func listRuleMatcher[T any](parse func(starlark.Value) ([]T, error), fn func(T) filter.RuleOption) func(starlark.Value) ([]filter.RuleOption, error) {
	return func(v starlark.Value) ([]filter.RuleOption, error) {
		vals, err := parse(v)
		if err != nil {
			return nil, err
		}
		out := make([]filter.RuleOption, len(vals))
		for i, item := range vals {
			out[i] = fn(item)
		}
		return out, nil
	}
}

var starlarkRuleMatchers = map[string]func(starlark.Value) ([]filter.RuleOption, error){
	"proto":             listRuleMatcher(unpackProtoList, filter.WithProto),
	"not_proto":         listRuleMatcher(unpackProtoList, filter.WithNotProto),
	"src_net":           listRuleMatcher(unpackStringList, filter.WithSrcNet),
	"not_src_net":       listRuleMatcher(unpackStringList, filter.WithNotSrcNet),
	"dst_net":           listRuleMatcher(unpackStringList, filter.WithDstNet),
	"not_dst_net":       listRuleMatcher(unpackStringList, filter.WithNotDstNet),
	"src_port":          listRuleMatcher(unpackPortList, filter.WithSrcPort),
	"not_src_port":      listRuleMatcher(unpackPortList, filter.WithNotSrcPort),
	"dst_port":          listRuleMatcher(unpackPortList, filter.WithDstPort),
	"not_dst_port":      listRuleMatcher(unpackPortList, filter.WithNotDstPort),
	"src_addr_port":     listRuleMatcher(unpackStringList, filter.WithSrcAddrPort),
	"not_src_addr_port": listRuleMatcher(unpackStringList, filter.WithNotSrcAddrPort),
	"dst_addr_port":     listRuleMatcher(unpackStringList, filter.WithDstAddrPort),
	"not_dst_addr_port": listRuleMatcher(unpackStringList, filter.WithNotDstAddrPort),
	"src_iface":         listRuleMatcher(unpackStringList, filter.WithSrcIface),
	"not_src_iface":     listRuleMatcher(unpackStringList, filter.WithNotSrcIface),
	"dst_iface":         listRuleMatcher(unpackStringList, filter.WithDstIface),
	"not_dst_iface":     listRuleMatcher(unpackStringList, filter.WithNotDstIface),
	"state":             listRuleMatcher(unpackFlowStateList, filter.WithState),
	"not_state":         listRuleMatcher(unpackFlowStateList, filter.WithNotState),
	"direction":         listRuleMatcher(unpackFlowDirectionList, filter.WithDirection),
	"not_direction":     listRuleMatcher(unpackFlowDirectionList, filter.WithNotDirection),
}

func unpackRuleMatchers(kwargs []starlark.Tuple, allowRuleMeta bool) (opts []filter.RuleOption, actionSet bool, err error) {
	for _, kv := range kwargs {
		k := string(kv[0].(starlark.String))
		v := kv[1]
		if v == starlark.None {
			continue
		}
		if parseFn, ok := starlarkRuleMatchers[k]; ok {
			parsed, err := parseFn(v)
			if err != nil {
				return nil, false, fmt.Errorf("%s: %w", k, err)
			}
			opts = append(opts, parsed...)
			continue
		}
		switch k {
		case "name":
			if !allowRuleMeta {
				return nil, false, fmt.Errorf("unexpected keyword argument %q", k)
			}
			s, ok := v.(starlark.String)
			if !ok {
				return nil, false, fmt.Errorf("name must be a string, got %s", v.Type())
			}
			if string(s) != "" {
				opts = append(opts, filter.WithName(string(s)))
			}
		case "order":
			if !allowRuleMeta {
				return nil, false, fmt.Errorf("unexpected keyword argument %q", k)
			}
			n, err := unpackInt("order", v)
			if err != nil {
				return nil, false, err
			}
			if n < 0 {
				return nil, false, fmt.Errorf("order must be non-negative, got %d", n)
			}
			opts = append(opts, filter.WithOrder(uint64(n)))
		case "action":
			if !allowRuleMeta {
				return nil, false, fmt.Errorf("unexpected keyword argument %q", k)
			}
			s, ok := v.(starlark.String)
			if !ok {
				return nil, false, fmt.Errorf("action must be a string, got %s", v.Type())
			}
			act, err := filter.ParseAction(string(s))
			if err != nil {
				return nil, false, err
			}
			opts = append(opts, filter.WithAction(act))
			actionSet = true
		case "payload":
			s, ok := v.(starlark.String)
			if !ok {
				return nil, false, fmt.Errorf("payload must be a string, got %s", v.Type())
			}
			if string(s) != "" {
				opts = append(opts, filter.WithPayload(string(s)))
			}
		default:
			return nil, false, fmt.Errorf("unknown matcher key %q", k)
		}
	}
	return opts, actionSet, nil
}

func builtinRule(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if len(args) > 0 {
		return nil, fmt.Errorf("%s: unexpected positional arguments (use keyword arguments)", fn.Name())
	}
	opts, actionSet, err := unpackRuleMatchers(kwargs, true)
	if err != nil {
		return nil, fmt.Errorf("rule: %w", err)
	}
	if !actionSet {
		return nil, fmt.Errorf("rule: missing required argument %q", "action")
	}
	r, err := filter.NewRule(opts...)
	if err != nil {
		return nil, fmt.Errorf("rule: %w", err)
	}
	return &ruleHandle{rule: r}, nil
}

func builtinRoute(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if len(args) > 1 {
		return nil, fmt.Errorf("%s: got %d positional arguments, want at most 1 (to)", fn.Name(), len(args))
	}
	var toVal starlark.Value
	if len(args) == 1 {
		toVal = args[0]
	}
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
			if _, ok := kv[1].(starlark.String); !ok {
				return nil, fmt.Errorf("%s: name must be a string, got %s", fn.Name(), kv[1].Type())
			}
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
	opts, _, err := unpackRuleMatchers(matchKwargs, false)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", fn.Name(), err)
	}
	compiled, err := filter.NewRule(opts...)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", fn.Name(), err)
	}
	return &routeHandle{
		route: compiledRoute{
			target: target,
			rule:   compiled,
		},
	}, nil
}

// --- Topology Builtins ---

func (e *scriptEnv) builtinFanOut(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var (
		name, mode, backpressure       string
		bufferSize                     int
		branchesVal, routesVal, defVal starlark.Value
	)
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &name,
		"mode?", &mode,
		"buffer_size?", &bufferSize,
		"backpressure?", &backpressure,
		"branches?", &branchesVal,
		"routes?", &routesVal,
		"default?", &defVal,
	); err != nil {
		return nil, err
	}
	if bufferSize < 0 {
		return nil, fmt.Errorf("fanout %q: buffer_size must be non-negative, got %d", name, bufferSize)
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
			rh, ok := item.(*routeHandle)
			if !ok {
				return compiledRoute{}, fmt.Errorf("expected route(...), got %s", item.Type())
			}
			return rh.route, nil
		})
		if err != nil {
			return nil, fmt.Errorf("fanout %q routes: %w", name, err)
		}
		if mode == "" {
			mode = "route"
		}
	}

	var defaultTo *endpointHandle
	if isSet(defVal) {
		var err error
		defaultTo, err = unpackEndpoint(defVal)
		if err != nil {
			return nil, fmt.Errorf("fanout %q default: %w", name, err)
		}
		if mode == "" {
			mode = "route"
		}
	}

	mode = strings.ToLower(mode)
	if mode == "" {
		mode = "broadcast"
	}
	switch mode {
	case "broadcast":
		if len(routes) > 0 || defaultTo != nil {
			return nil, fmt.Errorf("fanout %q: broadcast mode cannot specify routes or default", name)
		}
		if len(branches) == 0 {
			return nil, fmt.Errorf("fanout %q: broadcast mode requires at least one branch", name)
		}
	case "route":
		if len(branches) > 0 {
			return nil, fmt.Errorf("fanout %q: route mode cannot specify branches (use routes/default)", name)
		}
		if len(routes) == 0 && defaultTo == nil {
			return nil, fmt.Errorf("fanout %q: route mode requires at least one route or default", name)
		}
	default:
		return nil, fmt.Errorf("fanout %q: unknown mode %q (supported: broadcast, route)", name, mode)
	}

	if err := e.registerEndpoint(name, kindFanOut); err != nil {
		return nil, err
	}
	e.fanOutDefs[name] = &fanOutDef{
		name:         name,
		mode:         mode,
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
		name                             string
		inputVal, inputsVal, txsVal, out starlark.Value
		fanIn                            bool
		bufferSize                       int
		enabled                          = true
		trackFlows                       = true
	)
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &name,
		"input?", &inputVal,
		"inputs?", &inputsVal,
		"transforms?", &txsVal,
		"output?", &out,
		"fan_in?", &fanIn,
		"buffer_size?", &bufferSize,
		"enabled?", &enabled,
		"track_flows?", &trackFlows,
	); err != nil {
		return nil, err
	}
	if bufferSize < 0 {
		return nil, fmt.Errorf("chain %q: buffer_size must be non-negative, got %d", name, bufferSize)
	}
	if isSet(inputVal) && isSet(inputsVal) {
		return nil, fmt.Errorf("chain %q: specify either input or inputs, not both", name)
	}

	var from []*endpointHandle
	if isSet(inputVal) {
		var err error
		from, err = unpackSequence(inputVal, true, "endpoint or list of endpoints", unpackEndpoint)
		if err != nil {
			return nil, fmt.Errorf("chain %q input: %w", name, err)
		}
	} else if isSet(inputsVal) {
		var err error
		from, err = unpackSequence(inputsVal, true, "endpoint or list of endpoints", unpackEndpoint)
		if err != nil {
			return nil, fmt.Errorf("chain %q inputs: %w", name, err)
		}
	}

	var transforms []*transformHandle
	if isSet(txsVal) {
		var err error
		transforms, err = unpackSequence(txsVal, true, "transform or list of transforms", func(item starlark.Value) (*transformHandle, error) {
			th, ok := item.(*transformHandle)
			if !ok {
				return nil, fmt.Errorf("expected transform, got %s", item.Type())
			}
			return th, nil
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

func isSet(v starlark.Value) bool {
	return v != nil && v != starlark.None
}

func hasKwarg(kwargs []starlark.Tuple, key string) bool {
	for _, kv := range kwargs {
		if string(kv[0].(starlark.String)) == key && kv[1] != starlark.None {
			return true
		}
	}
	return false
}
