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
	"github.com/mazdakn/darkoob/internal/starutil"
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

	var opts []flow.Option
	if isSet(maxFlowsVal) {
		n, err := unpackInt("max_flows", maxFlowsVal)
		if err != nil {
			return nil, fmt.Errorf("flows: %w", err)
		}
		if n < 0 {
			return nil, fmt.Errorf("flows: max_flows must be non-negative, got %d", n)
		}
		opts = append(opts, flow.WithMaxFlows(n))
	}
	addDur := func(label string, v starlark.Value, optFn func(time.Duration) flow.Option) error {
		if !isSet(v) {
			return nil
		}
		d, err := unpackDuration(label, v)
		if err != nil {
			return fmt.Errorf("flows: %w", err)
		}
		opts = append(opts, optFn(d))
		return nil
	}
	if err := addDur("default_timeout", defTOVal, flow.WithDefaultTimeout); err != nil {
		return nil, err
	}
	if err := addDur("udp_timeout", udpTOVal, flow.WithUDPTimeout); err != nil {
		return nil, err
	}
	if err := addDur("tcp_timeout", tcpTOVal, flow.WithTCPTimeout); err != nil {
		return nil, err
	}
	if err := addDur("icmp_timeout", icmpTOVal, flow.WithICMPTimeout); err != nil {
		return nil, err
	}
	if err := addDur("closing_timeout", closeTOVal, flow.WithClosingTimeout); err != nil {
		return nil, err
	}

	var createScripts, estScripts, expScripts []flowScriptSpec
	var err error
	if isSet(onCreateVal) {
		if createScripts, err = e.unpackFlowScripts(onCreateVal); err != nil {
			return nil, fmt.Errorf("flows: on_create: %w", err)
		}
	}
	if isSet(onEstVal) {
		if estScripts, err = e.unpackFlowScripts(onEstVal); err != nil {
			return nil, fmt.Errorf("flows: on_established: %w", err)
		}
	}
	if isSet(onExpVal) {
		if expScripts, err = e.unpackFlowScripts(onExpVal); err != nil {
			return nil, fmt.Errorf("flows: on_expire: %w", err)
		}
	}

	e.flowsEnabled = enabled
	e.flowBuild = func(logger *slog.Logger) (*flow.Table, error) {
		allOpts := make([]flow.Option, 0, len(opts)+1+len(createScripts)+len(estScripts)+len(expScripts))
		allOpts = append(allOpts, flow.WithLogger(logger))
		allOpts = append(allOpts, opts...)

		toOpts := func(name string, sc flowScriptSpec) flowstarlark.Options {
			return flowstarlark.Options{
				Name:     name,
				Code:     sc.code,
				HasCode:  sc.code != "",
				File:     sc.file,
				Entry:    sc.entry,
				MaxSteps: sc.maxSteps,
				Logger:   logger,
			}
		}
		for i, sc := range createScripts {
			fn, err := flowstarlark.OnCreate(toOpts(fmt.Sprintf("flows:on_create[%d]", i), sc))
			if err != nil {
				return nil, fmt.Errorf("on_create[%d]: %w", i, err)
			}
			allOpts = append(allOpts, flow.WithOnCreate(fn))
		}
		for i, sc := range estScripts {
			fn, err := flowstarlark.OnEstablished(toOpts(fmt.Sprintf("flows:on_established[%d]", i), sc))
			if err != nil {
				return nil, fmt.Errorf("on_established[%d]: %w", i, err)
			}
			allOpts = append(allOpts, flow.WithOnEstablished(fn))
		}
		for i, sc := range expScripts {
			fn, err := flowstarlark.OnExpire(toOpts(fmt.Sprintf("flows:on_expire[%d]", i), sc))
			if err != nil {
				return nil, fmt.Errorf("on_expire[%d]: %w", i, err)
			}
			allOpts = append(allOpts, flow.WithOnExpire(fn))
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
			goVal, err := starutil.ToGo(x, nil)
			if err != nil {
				return flowScriptSpec{}, err
			}
			m := goVal.(map[string]any)
			var sc flowScriptSpec
			for _, k := range slices.Sorted(maps.Keys(m)) {
				val := m[k]
				if val == nil {
					continue
				}
				switch k {
				case "code":
					s, ok := val.(string)
					if !ok {
						return flowScriptSpec{}, fmt.Errorf("code must be a string, got %T", val)
					}
					sc.code = s
				case "file":
					s, ok := val.(string)
					if !ok {
						return flowScriptSpec{}, fmt.Errorf("file must be a string, got %T", val)
					}
					resolved, err := e.resolveSandboxedPath(s)
					if err != nil {
						return flowScriptSpec{}, err
					}
					sc.file = resolved
				case "entry":
					s, ok := val.(string)
					if !ok {
						return flowScriptSpec{}, fmt.Errorf("entry must be a string, got %T", val)
					}
					sc.entry = s
				case "max_steps":
					n, ok := val.(int)
					if !ok {
						return flowScriptSpec{}, fmt.Errorf("max_steps must be an int, got %T", val)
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
		name, listen       string
		readBuf, workersV  starlark.Value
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
	opts := []udpserver.Option{
		udpserver.WithName(name),
		udpserver.WithListenAddr(listen),
	}
	if isSet(readBuf) {
		n, err := unpackInt("read_buffer_size", readBuf)
		if err != nil {
			return nil, fmt.Errorf("io.udp_server(%q): %w", name, err)
		}
		opts = append(opts, udpserver.WithReadBufferSize(n))
	}
	if isSet(workersV) {
		n, err := unpackInt("workers", workersV)
		if err != nil {
			return nil, fmt.Errorf("io.udp_server(%q): %w", name, err)
		}
		opts = append(opts, udpserver.WithWorkers(n))
	}
	return e.addIO(name, func(b *buildState) (any, error) {
		return udpserver.New(append(slices.Clone(opts), udpserver.WithLogger(b.logger))...)
	})
}

func (e *scriptEnv) builtinUDPClient(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var (
		name, remote                                           string
		usePacketDst, bidirectional                            bool
		sessTO, maxSess, readBuf, replyBuf                     starlark.Value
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
	opts := []udpclient.Option{
		udpclient.WithName(name),
		udpclient.WithUsePacketDst(usePacketDst),
		udpclient.WithBidirectional(bidirectional),
	}
	if remote != "" {
		opts = append(opts, udpclient.WithRemoteAddr(remote))
	}
	if isSet(sessTO) {
		d, err := unpackDuration("session_timeout", sessTO)
		if err != nil {
			return nil, fmt.Errorf("io.udp_client(%q): %w", name, err)
		}
		opts = append(opts, udpclient.WithSessionTimeout(d))
	}
	if isSet(maxSess) {
		n, err := unpackInt("max_sessions", maxSess)
		if err != nil {
			return nil, fmt.Errorf("io.udp_client(%q): %w", name, err)
		}
		opts = append(opts, udpclient.WithMaxSessions(n))
	}
	if isSet(readBuf) {
		n, err := unpackInt("read_buffer_size", readBuf)
		if err != nil {
			return nil, fmt.Errorf("io.udp_client(%q): %w", name, err)
		}
		opts = append(opts, udpclient.WithReadBufferSize(n))
	}
	if isSet(replyBuf) {
		n, err := unpackInt("reply_buffer_size", replyBuf)
		if err != nil {
			return nil, fmt.Errorf("io.udp_client(%q): %w", name, err)
		}
		opts = append(opts, udpclient.WithReplyBufferSize(n))
	}
	return e.addIO(name, func(b *buildState) (any, error) {
		all := append(slices.Clone(opts), udpclient.WithLogger(b.logger))
		if b.flows != nil {
			all = append(all, udpclient.WithFlowTable(b.flows))
		}
		return udpclient.New(all...)
	})
}

func (e *scriptEnv) builtinAFPacket(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var (
		name, iface          string
		snaplenV, maxPktsV   starlark.Value
	)
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &name,
		"iface?", &iface,
		"snaplen?", &snaplenV,
		"max_packets?", &maxPktsV,
	); err != nil {
		return nil, err
	}
	opts := []afpacket.Option{afpacket.WithName(name)}
	if iface != "" {
		opts = append(opts, afpacket.WithInterface(iface))
	}
	if isSet(snaplenV) {
		n, err := unpackInt("snaplen", snaplenV)
		if err != nil {
			return nil, fmt.Errorf("io.afpacket(%q): %w", name, err)
		}
		opts = append(opts, afpacket.WithSnapLen(n))
	}
	if isSet(maxPktsV) {
		n, err := unpackInt("max_packets", maxPktsV)
		if err != nil {
			return nil, fmt.Errorf("io.afpacket(%q): %w", name, err)
		}
		opts = append(opts, afpacket.WithMaxPackets(n))
	}
	return e.addIO(name, func(b *buildState) (any, error) {
		return afpacket.New(append(slices.Clone(opts), afpacket.WithLogger(b.logger))...)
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
	opts := []file.Option{
		file.WithName(name),
		file.WithAppend(appendMode),
		file.WithSync(syncF),
	}
	if path != "" {
		opts = append(opts, file.WithPath(path))
	}
	if delim != "" {
		opts = append(opts, file.WithDelimiter([]byte(delim)))
	}
	if isSet(maxPktsV) {
		n, err := unpackInt("max_packets", maxPktsV)
		if err != nil {
			return nil, fmt.Errorf("io.file(%q): %w", name, err)
		}
		opts = append(opts, file.WithMaxPackets(n))
	}
	return e.addIO(name, func(b *buildState) (any, error) {
		return file.New(append(slices.Clone(opts), file.WithLogger(b.logger))...)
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
	opts := []pcap.Option{
		pcap.WithName(name),
		pcap.WithPath(path),
		pcap.WithSync(syncF),
	}
	if isSet(snaplenV) {
		n, err := unpackInt("snaplen", snaplenV)
		if err != nil {
			return nil, fmt.Errorf("io.pcap(%q): %w", name, err)
		}
		if n <= 0 || uint64(n) > math.MaxUint32 {
			return nil, fmt.Errorf("io.pcap(%q): snaplen must be in [1, %d], got %d", name, uint32(math.MaxUint32), n)
		}
		opts = append(opts, pcap.WithSnapLen(uint32(n)))
	}
	if isSet(linkTypeV) {
		var lt uint32
		switch x := linkTypeV.(type) {
		case starlark.String:
			parsed, err := pcap.ParseLinkType(string(x))
			if err != nil {
				return nil, fmt.Errorf("io.pcap(%q): link_type: %w", name, err)
			}
			lt = parsed
		case starlark.Int:
			n, err := unpackInt("link_type", x)
			if err != nil {
				return nil, fmt.Errorf("io.pcap(%q): %w", name, err)
			}
			if n < 0 || uint64(n) > math.MaxUint32 {
				return nil, fmt.Errorf("io.pcap(%q): link_type %d out of range", name, n)
			}
			lt = uint32(n)
		default:
			return nil, fmt.Errorf("io.pcap(%q): link_type must be a name or int, got %s", name, linkTypeV.Type())
		}
		opts = append(opts, pcap.WithLinkType(lt))
	}
	if isSet(maxPktsV) {
		n, err := unpackInt("max_packets", maxPktsV)
		if err != nil {
			return nil, fmt.Errorf("io.pcap(%q): %w", name, err)
		}
		opts = append(opts, pcap.WithMaxPackets(n))
	}
	return e.addIO(name, func(b *buildState) (any, error) {
		return pcap.New(append(slices.Clone(opts), pcap.WithLogger(b.logger))...)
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
	opts := []tun.Option{
		tun.WithName(name),
		tun.WithUp(up),
	}
	if iface != "" {
		opts = append(opts, tun.WithInterface(iface))
	}
	if address != "" {
		opts = append(opts, tun.WithAddress(address))
	}
	if isSet(mtuV) {
		n, err := unpackInt("mtu", mtuV)
		if err != nil {
			return nil, fmt.Errorf("io.tun(%q): %w", name, err)
		}
		opts = append(opts, tun.WithMTU(n))
	}
	return e.addIO(name, func(b *buildState) (any, error) {
		return tun.New(append(slices.Clone(opts), tun.WithLogger(b.logger))...)
	})
}

func (e *scriptEnv) builtinWireGuard(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var (
		name, privKey, uapi                              string
		listenPortV, mtuV, outBufV, replyBufV, peersVal  starlark.Value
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
	opts := []wireguard.Option{
		wireguard.WithName(name),
		wireguard.WithPrivateKey(privKey),
	}
	if isSet(listenPortV) {
		n, err := unpackInt("listen_port", listenPortV)
		if err != nil {
			return nil, fmt.Errorf("io.wireguard(%q): %w", name, err)
		}
		opts = append(opts, wireguard.WithListenPort(n))
	}
	if isSet(mtuV) {
		n, err := unpackInt("mtu", mtuV)
		if err != nil {
			return nil, fmt.Errorf("io.wireguard(%q): %w", name, err)
		}
		opts = append(opts, wireguard.WithMTU(n))
	}
	if uapi != "" {
		opts = append(opts, wireguard.WithUAPI(uapi))
	}
	if isSet(outBufV) {
		n, err := unpackInt("outbound_buffer_size", outBufV)
		if err != nil {
			return nil, fmt.Errorf("io.wireguard(%q): %w", name, err)
		}
		opts = append(opts, wireguard.WithOutboundBufferSize(n))
	}
	if isSet(replyBufV) {
		n, err := unpackInt("reply_buffer_size", replyBufV)
		if err != nil {
			return nil, fmt.Errorf("io.wireguard(%q): %w", name, err)
		}
		opts = append(opts, wireguard.WithReplyBufferSize(n))
	}
	if isSet(peersVal) {
		peers, err := unpackSequence(peersVal, false, "list of peer(...)", func(item starlark.Value) (wireguard.PeerConfig, error) {
			ph, ok := item.(*peerHandle)
			if !ok {
				return wireguard.PeerConfig{}, fmt.Errorf("expected peer(...), got %s", item.Type())
			}
			return ph.cfg, nil
		})
		if err != nil {
			return nil, fmt.Errorf("io.wireguard(%q): peers: %w", name, err)
		}
		for _, p := range peers {
			opts = append(opts, wireguard.WithPeer(p))
		}
	}
	return e.addIO(name, func(b *buildState) (any, error) {
		return wireguard.New(append(slices.Clone(opts), wireguard.WithLogger(b.logger))...)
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
	opts := []echo.Option{echo.WithName(name)}
	if prefix != "" {
		opts = append(opts, echo.WithPrefix([]byte(prefix)))
	}
	return e.addTransform(name, func(_ *buildState) (module.Transformer, error) {
		return echo.New(opts...)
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

	opts := []starlarktx.Option{starlarktx.WithName(name)}
	if hasCode {
		opts = append(opts, starlarktx.WithCode(code))
	}
	if hasFile {
		resolved, err := e.resolveSandboxedPath(filePath)
		if err != nil {
			return nil, fmt.Errorf("transform.starlark(%q): %w", name, err)
		}
		opts = append(opts, starlarktx.WithFile(resolved))
	}
	if entry != "" {
		opts = append(opts, starlarktx.WithEntry(entry))
	}
	if isSet(maxStepsVal) {
		n, err := unpackInt("max_steps", maxStepsVal)
		if err != nil {
			return nil, fmt.Errorf("transform.starlark(%q): %w", name, err)
		}
		if n <= 0 {
			return nil, fmt.Errorf("transform.starlark(%q): max_steps must be positive, got %d", name, n)
		}
		opts = append(opts, starlarktx.WithMaxSteps(uint64(n)))
	}
	return e.addTransform(name, func(b *buildState) (module.Transformer, error) {
		return starlarktx.New(append(slices.Clone(opts), starlarktx.WithLogger(b.logger))...)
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
		name, mode, backpressure        string
		bufferSize                      int
		branchesVal, routesVal, defVal  starlark.Value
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
