package config

import (
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"
	"time"

	"github.com/mazdakn/darkoob/hook"
	starlarkhook "github.com/mazdakn/darkoob/hook/starlark"
	wasmhook "github.com/mazdakn/darkoob/hook/wasm"
	"github.com/mazdakn/darkoob/internal/conv"
	"github.com/mazdakn/darkoob/io/afpacket"
	"github.com/mazdakn/darkoob/io/pcap"
	"github.com/mazdakn/darkoob/io/tun"
	"github.com/mazdakn/darkoob/io/udpclient"
	"github.com/mazdakn/darkoob/io/udpserver"
	"github.com/mazdakn/darkoob/io/wireguard"
	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/proto"
	"github.com/mazdakn/darkoob/transform/echo"
	"github.com/mazdakn/darkoob/transform/filter"
	"github.com/mazdakn/darkoob/transform/passthrough"
)

func registerBuiltins(r *Registry) {
	_ = r.RegisterIO("udp_server", buildUDPServer)
	_ = r.RegisterIO("udp_client", buildUDPClient)
	_ = r.RegisterIO("afpacket", buildAFPacket)
	_ = r.RegisterIO("pcap", buildPCAP)
	_ = r.RegisterIO("tun", buildTUN)
	_ = r.RegisterIO("wireguard", buildWireGuard)
	_ = r.RegisterTransform("filter", buildFilterTransform)
	_ = r.RegisterTransform("echo", buildEchoTransform)
	_ = r.RegisterTransform("passthrough", buildPassthroughTransform)
	_ = r.RegisterHook("starlark", buildStarlarkHook)
	_ = r.RegisterHook("wasm", buildWasmHook)
}

func rejectUnsupportedHooks(ctx BuildContext) error {
	if len(ctx.Hooks) == 0 {
		return nil
	}
	return fmt.Errorf("module does not support hooks (got events: %v)", slices.Sorted(maps.Keys(ctx.Hooks)))
}

func buildUDPServer(ctx BuildContext, name string, cfg map[string]any) (any, error) {
	if err := checkAllowedKeys(cfg, "listen", "read_buffer_size", "client_timeout", "max_clients", "workers"); err != nil {
		return nil, err
	}

	listen, ok, err := optString(cfg, "listen")
	if err != nil {
		return nil, err
	}
	if !ok || listen == "" {
		return nil, fmt.Errorf("missing required field %q", "listen")
	}

	opts := []udpserver.Option{
		udpserver.WithName(name),
		udpserver.WithListenAddr(listen),
		udpserver.WithLogger(ctx.Logger),
	}

	if readBuf, hasBuf, err := optInt(cfg, "read_buffer_size"); err != nil {
		return nil, err
	} else if hasBuf {
		opts = append(opts, udpserver.WithReadBufferSize(readBuf))
	}

	if workers, hasWorkers, err := optInt(cfg, "workers"); err != nil {
		return nil, err
	} else if hasWorkers {
		opts = append(opts, udpserver.WithWorkers(workers))
	}

	if timeout, hasTimeout, err := optDuration(cfg, "client_timeout"); err != nil {
		return nil, err
	} else if hasTimeout {
		opts = append(opts, udpserver.WithClientTimeout(timeout))
	}

	if maxClients, hasMaxClients, err := optInt(cfg, "max_clients"); err != nil {
		return nil, err
	} else if hasMaxClients {
		opts = append(opts, udpserver.WithMaxClients(maxClients))
	}

	for _, event := range slices.Sorted(maps.Keys(ctx.Hooks)) {
		for _, h := range ctx.Hooks[event] {
			opts = append(opts, udpserver.WithHook(event, h))
		}
	}

	return udpserver.New(opts...)
}

func buildUDPClient(ctx BuildContext, name string, cfg map[string]any) (any, error) {
	if err := rejectUnsupportedHooks(ctx); err != nil {
		return nil, err
	}
	if err := checkAllowedKeys(cfg,
		"remote",
		"use_packet_dst",
		"bidirectional",
		"session_timeout",
		"max_sessions",
		"read_buffer_size",
		"reply_buffer_size",
	); err != nil {
		return nil, err
	}

	opts := []udpclient.Option{
		udpclient.WithName(name),
		udpclient.WithLogger(ctx.Logger),
	}

	if remote, ok, err := optString(cfg, "remote"); err != nil {
		return nil, err
	} else if ok && remote != "" {
		opts = append(opts, udpclient.WithRemoteAddr(remote))
	}

	if useDst, ok, err := optBool(cfg, "use_packet_dst"); err != nil {
		return nil, err
	} else if ok {
		opts = append(opts, udpclient.WithUsePacketDst(useDst))
	}

	if bidi, ok, err := optBool(cfg, "bidirectional"); err != nil {
		return nil, err
	} else if ok {
		opts = append(opts, udpclient.WithBidirectional(bidi))
	}

	if timeout, ok, err := optDuration(cfg, "session_timeout"); err != nil {
		return nil, err
	} else if ok {
		opts = append(opts, udpclient.WithSessionTimeout(timeout))
	}

	if maxSessions, ok, err := optInt(cfg, "max_sessions"); err != nil {
		return nil, err
	} else if ok {
		opts = append(opts, udpclient.WithMaxSessions(maxSessions))
	}

	if readBuf, ok, err := optInt(cfg, "read_buffer_size"); err != nil {
		return nil, err
	} else if ok {
		opts = append(opts, udpclient.WithReadBufferSize(readBuf))
	}

	if replyBuf, ok, err := optInt(cfg, "reply_buffer_size"); err != nil {
		return nil, err
	} else if ok {
		opts = append(opts, udpclient.WithReplyBufferSize(replyBuf))
	}

	return udpclient.New(opts...)
}

func buildAFPacket(ctx BuildContext, name string, cfg map[string]any) (any, error) {
	if err := rejectUnsupportedHooks(ctx); err != nil {
		return nil, err
	}
	if err := checkAllowedKeys(cfg, "iface", "snaplen", "max_packets"); err != nil {
		return nil, err
	}

	opts := []afpacket.Option{
		afpacket.WithName(name),
		afpacket.WithLogger(ctx.Logger),
	}

	if iface, ok, err := optString(cfg, "iface"); err != nil {
		return nil, err
	} else if ok {
		opts = append(opts, afpacket.WithInterface(iface))
	}

	if snapLen, ok, err := optInt(cfg, "snaplen"); err != nil {
		return nil, err
	} else if ok {
		opts = append(opts, afpacket.WithSnapLen(snapLen))
	}

	if maxPackets, ok, err := optInt(cfg, "max_packets"); err != nil {
		return nil, err
	} else if ok {
		opts = append(opts, afpacket.WithMaxPackets(maxPackets))
	}

	return afpacket.New(opts...)
}

func buildPCAP(ctx BuildContext, name string, cfg map[string]any) (any, error) {
	if err := rejectUnsupportedHooks(ctx); err != nil {
		return nil, err
	}
	if err := checkAllowedKeys(cfg, "path", "snaplen", "link_type", "sync", "max_packets"); err != nil {
		return nil, err
	}

	path, ok, err := optString(cfg, "path")
	if err != nil {
		return nil, err
	}
	if !ok || path == "" {
		return nil, fmt.Errorf("missing required field %q", "path")
	}

	opts := []pcap.Option{
		pcap.WithName(name),
		pcap.WithPath(path),
		pcap.WithLogger(ctx.Logger),
	}

	if snapLen, ok, err := optInt(cfg, "snaplen"); err != nil {
		return nil, err
	} else if ok {
		if snapLen <= 0 || uint64(snapLen) > math.MaxUint32 {
			return nil, fmt.Errorf("snaplen must be in [1, %d], got %d", uint32(math.MaxUint32), snapLen)
		}
		opts = append(opts, pcap.WithSnapLen(uint32(snapLen)))
	}

	if rawLT, exists := cfg["link_type"]; exists && rawLT != nil {
		lt, err := parsePCAPLinkType(rawLT)
		if err != nil {
			return nil, fmt.Errorf("link_type: %w", err)
		}
		opts = append(opts, pcap.WithLinkType(lt))
	}

	if syncWrites, ok, err := optBool(cfg, "sync"); err != nil {
		return nil, err
	} else if ok {
		opts = append(opts, pcap.WithSync(syncWrites))
	}

	if maxPackets, ok, err := optInt(cfg, "max_packets"); err != nil {
		return nil, err
	} else if ok {
		opts = append(opts, pcap.WithMaxPackets(maxPackets))
	}

	return pcap.New(opts...)
}

func buildTUN(ctx BuildContext, name string, cfg map[string]any) (any, error) {
	if err := rejectUnsupportedHooks(ctx); err != nil {
		return nil, err
	}
	if err := checkAllowedKeys(cfg, "iface", "mtu", "address", "up"); err != nil {
		return nil, err
	}

	opts := []tun.Option{
		tun.WithName(name),
		tun.WithLogger(ctx.Logger),
	}

	if iface, ok, err := optString(cfg, "iface"); err != nil {
		return nil, err
	} else if ok {
		opts = append(opts, tun.WithInterface(iface))
	}

	if mtu, ok, err := optInt(cfg, "mtu"); err != nil {
		return nil, err
	} else if ok {
		opts = append(opts, tun.WithMTU(mtu))
	}

	if addr, ok, err := optString(cfg, "address"); err != nil {
		return nil, err
	} else if ok && addr != "" {
		opts = append(opts, tun.WithAddress(addr))
	}

	if up, ok, err := optBool(cfg, "up"); err != nil {
		return nil, err
	} else if ok {
		opts = append(opts, tun.WithUp(up))
	}

	return tun.New(opts...)
}

func buildWireGuard(ctx BuildContext, name string, cfg map[string]any) (any, error) {
	if err := rejectUnsupportedHooks(ctx); err != nil {
		return nil, err
	}
	if err := checkAllowedKeys(cfg,
		"private_key",
		"listen_port",
		"mtu",
		"uapi",
		"outbound_buffer_size",
		"reply_buffer_size",
		"peers",
	); err != nil {
		return nil, err
	}

	privKey, ok, err := optString(cfg, "private_key")
	if err != nil {
		return nil, err
	}
	if !ok || privKey == "" {
		return nil, fmt.Errorf("missing required field %q", "private_key")
	}

	opts := []wireguard.Option{
		wireguard.WithName(name),
		wireguard.WithPrivateKey(privKey),
		wireguard.WithLogger(ctx.Logger),
	}

	if port, ok, err := optInt(cfg, "listen_port"); err != nil {
		return nil, err
	} else if ok {
		opts = append(opts, wireguard.WithListenPort(port))
	}

	if mtu, ok, err := optInt(cfg, "mtu"); err != nil {
		return nil, err
	} else if ok {
		opts = append(opts, wireguard.WithMTU(mtu))
	}

	if uapi, ok, err := optString(cfg, "uapi"); err != nil {
		return nil, err
	} else if ok && uapi != "" {
		opts = append(opts, wireguard.WithUAPI(uapi))
	}

	if outBuf, ok, err := optInt(cfg, "outbound_buffer_size"); err != nil {
		return nil, err
	} else if ok {
		opts = append(opts, wireguard.WithOutboundBufferSize(outBuf))
	}

	if replyBuf, ok, err := optInt(cfg, "reply_buffer_size"); err != nil {
		return nil, err
	} else if ok {
		opts = append(opts, wireguard.WithReplyBufferSize(replyBuf))
	}

	if rawPeers, exists := cfg["peers"]; exists && rawPeers != nil {
		peerMaps, err := toMapSlice(rawPeers)
		if err != nil {
			return nil, fmt.Errorf("peers: %w", err)
		}
		for i, pm := range peerMaps {
			p, err := buildWireGuardPeer(pm)
			if err != nil {
				return nil, fmt.Errorf("peers[%d]: %w", i, err)
			}
			opts = append(opts, wireguard.WithPeer(p))
		}
	}

	return wireguard.New(opts...)
}

func buildWireGuardPeer(cfg map[string]any) (wireguard.PeerConfig, error) {
	if err := checkAllowedKeys(cfg,
		"public_key",
		"preshared_key",
		"endpoint",
		"allowed_ips",
		"persistent_keepalive",
	); err != nil {
		return wireguard.PeerConfig{}, err
	}

	pubKey, ok, err := optString(cfg, "public_key")
	if err != nil {
		return wireguard.PeerConfig{}, err
	}
	if !ok || pubKey == "" {
		return wireguard.PeerConfig{}, fmt.Errorf("missing required field %q", "public_key")
	}

	p := wireguard.PeerConfig{PublicKey: pubKey}

	if psk, ok, err := optString(cfg, "preshared_key"); err != nil {
		return wireguard.PeerConfig{}, err
	} else if ok {
		p.PresharedKey = psk
	}

	if ep, ok, err := optString(cfg, "endpoint"); err != nil {
		return wireguard.PeerConfig{}, err
	} else if ok {
		p.Endpoint = ep
	}

	if allowedIPs, ok, err := optStringList(cfg, "allowed_ips"); err != nil {
		return wireguard.PeerConfig{}, err
	} else if ok {
		p.AllowedIPs = allowedIPs
	}

	if ka, ok, err := optInt(cfg, "persistent_keepalive"); err != nil {
		return wireguard.PeerConfig{}, err
	} else if ok {
		if ka < 0 {
			return wireguard.PeerConfig{}, fmt.Errorf("persistent_keepalive must be non-negative, got %d", ka)
		}
		p.PersistentKeepalive = ka
	}

	return p, nil
}

func parsePCAPLinkType(v any) (uint32, error) {
	switch lt := v.(type) {
	case string:
		return pcap.ParseLinkType(lt)
	case int, int64, uint32, float64:
		n, err := conv.ToInt(lt)
		if err != nil {
			return 0, err
		}
		if n < 0 || uint64(n) > math.MaxUint32 {
			return 0, fmt.Errorf("link_type %d out of range", n)
		}
		return uint32(n), nil
	default:
		return 0, fmt.Errorf("must be a link type name or integer, got %T", v)
	}
}

func buildEchoTransform(ctx BuildContext, name string, cfg map[string]any) (module.Transformer, error) {
	if err := rejectUnsupportedHooks(ctx); err != nil {
		return nil, err
	}
	if err := checkAllowedKeys(cfg, "prefix"); err != nil {
		return nil, err
	}

	opts := []echo.Option{echo.WithName(name)}
	if prefix, ok, err := optString(cfg, "prefix"); err != nil {
		return nil, err
	} else if ok {
		opts = append(opts, echo.WithPrefix([]byte(prefix)))
	}

	return echo.New(opts...)
}

func buildPassthroughTransform(ctx BuildContext, name string, cfg map[string]any) (module.Transformer, error) {
	if err := checkAllowedKeys(cfg); err != nil {
		return nil, err
	}

	opts := []passthrough.Option{passthrough.WithName(name)}
	for _, event := range slices.Sorted(maps.Keys(ctx.Hooks)) {
		for _, h := range ctx.Hooks[event] {
			opts = append(opts, passthrough.WithHook(event, h))
		}
	}
	return passthrough.New(opts...)
}

func buildStarlarkHook(ctx BuildContext, name string, cfg map[string]any) (hook.Hook, error) {
	if err := checkAllowedKeys(cfg, "code", "file", "entry", "max_steps"); err != nil {
		return nil, err
	}

	opts := []starlarkhook.Option{
		starlarkhook.WithName(name),
		starlarkhook.WithLogger(ctx.Logger),
	}

	if code, ok, err := optString(cfg, "code"); err != nil {
		return nil, err
	} else if ok {
		opts = append(opts, starlarkhook.WithCode(code))
	}

	if file, ok, err := optString(cfg, "file"); err != nil {
		return nil, err
	} else if ok {
		opts = append(opts, starlarkhook.WithFile(file))
	}

	if entry, ok, err := optString(cfg, "entry"); err != nil {
		return nil, err
	} else if ok {
		opts = append(opts, starlarkhook.WithEntry(entry))
	}

	if maxSteps, ok, err := optInt(cfg, "max_steps"); err != nil {
		return nil, err
	} else if ok {
		if maxSteps < 0 {
			return nil, fmt.Errorf("max_steps must be non-negative, got %d", maxSteps)
		}
		opts = append(opts, starlarkhook.WithMaxSteps(uint64(maxSteps)))
	}

	return starlarkhook.New(opts...)
}

func buildWasmHook(ctx BuildContext, name string, cfg map[string]any) (hook.Hook, error) {
	if err := checkAllowedKeys(cfg, "file", "entry", "timeout", "memory_limit_pages", "max_pool_size"); err != nil {
		return nil, err
	}

	opts := []wasmhook.Option{
		wasmhook.WithName(name),
		wasmhook.WithLogger(ctx.Logger),
	}

	if file, ok, err := optString(cfg, "file"); err != nil {
		return nil, err
	} else if ok {
		opts = append(opts, wasmhook.WithFile(file))
	}

	if entry, ok, err := optString(cfg, "entry"); err != nil {
		return nil, err
	} else if ok {
		opts = append(opts, wasmhook.WithEntry(entry))
	}

	if timeout, ok, err := optDuration(cfg, "timeout"); err != nil {
		return nil, err
	} else if ok {
		opts = append(opts, wasmhook.WithTimeout(timeout))
	}

	if pages, ok, err := optInt(cfg, "memory_limit_pages"); err != nil {
		return nil, err
	} else if ok {
		if pages < 0 || uint64(pages) > math.MaxUint32 {
			return nil, fmt.Errorf("memory_limit_pages must be in [0, %d], got %d", uint32(math.MaxUint32), pages)
		}
		opts = append(opts, wasmhook.WithMemoryLimitPages(uint32(pages)))
	}

	if maxPool, ok, err := optInt(cfg, "max_pool_size"); err != nil {
		return nil, err
	} else if ok {
		opts = append(opts, wasmhook.WithMaxPoolSize(maxPool))
	}

	return wasmhook.New(opts...)
}

func buildFilterTransform(ctx BuildContext, name string, cfg map[string]any) (module.Transformer, error) {
	if err := rejectUnsupportedHooks(ctx); err != nil {
		return nil, err
	}
	if err := checkAllowedKeys(cfg, "default_action", "trace", "rules"); err != nil {
		return nil, err
	}

	opts := []filter.Option{filter.WithFilterName(name)}

	if actStr, ok, err := optString(cfg, "default_action"); err != nil {
		return nil, err
	} else if ok && actStr != "" {
		act, err := filter.ParseAction(actStr)
		if err != nil {
			return nil, fmt.Errorf("invalid default_action: %w", err)
		}
		opts = append(opts, filter.WithDefaultAction(act))
	}

	if trace, ok, err := optBool(cfg, "trace"); err != nil {
		return nil, err
	} else if ok {
		opts = append(opts, filter.WithTrace(trace))
	}

	f, err := filter.New(opts...)
	if err != nil {
		return nil, err
	}

	if rawRules, exists := cfg["rules"]; exists && rawRules != nil {
		ruleMaps, err := toMapSlice(rawRules)
		if err != nil {
			return nil, fmt.Errorf("rules: %w", err)
		}
		for i, rm := range ruleMaps {
			r, err := buildFilterRule(rm)
			if err != nil {
				return nil, fmt.Errorf("rules[%d]: %w", i, err)
			}
			if err := f.AddRule(r); err != nil {
				return nil, fmt.Errorf("rules[%d]: %w", i, err)
			}
		}
	}

	return f, nil
}

var ruleMatchKeys = []string{
	"proto", "not_proto",
	"src_net", "not_src_net",
	"dst_net", "not_dst_net",
	"src_port", "not_src_port",
	"dst_port", "not_dst_port",
	"src_addr_port", "not_src_addr_port",
	"dst_addr_port", "not_dst_addr_port",
	"src_iface", "not_src_iface",
	"dst_iface", "not_dst_iface",
	"payload",
}

func buildFilterRule(cfg map[string]any) (*filter.Rule, error) {
	allowed := append([]string{"name", "order", "action"}, ruleMatchKeys...)
	if err := checkAllowedKeys(cfg, allowed...); err != nil {
		return nil, err
	}

	var opts []filter.RuleOption

	if name, ok, err := optString(cfg, "name"); err != nil {
		return nil, err
	} else if ok && name != "" {
		opts = append(opts, filter.WithName(name))
	}

	if order, ok, err := optInt(cfg, "order"); err != nil {
		return nil, err
	} else if ok {
		if order < 0 {
			return nil, fmt.Errorf("order must be non-negative, got %d", order)
		}
		opts = append(opts, filter.WithOrder(uint64(order)))
	}

	actStr, ok, err := optString(cfg, "action")
	if err != nil {
		return nil, err
	}
	if !ok || actStr == "" {
		return nil, fmt.Errorf("missing required field %q", "action")
	}
	act, err := filter.ParseAction(actStr)
	if err != nil {
		return nil, err
	}
	opts = append(opts, filter.WithAction(act))

	matchOpts, err := parseRuleMatchOptions(cfg)
	if err != nil {
		return nil, err
	}
	opts = append(opts, matchOpts...)

	return filter.NewRule(opts...)
}

func buildRouteMatcher(match map[string]any) (*filter.Rule, error) {
	if err := checkAllowedKeys(match, ruleMatchKeys...); err != nil {
		return nil, err
	}
	opts, err := parseRuleMatchOptions(match)
	if err != nil {
		return nil, err
	}
	return filter.NewRule(opts...)
}

func parseRuleMatchOptions(cfg map[string]any) ([]filter.RuleOption, error) {
	var opts []filter.RuleOption

	addProtos := func(key string, fn func(proto.Proto) filter.RuleOption) error {
		vals, ok, err := optProtoList(cfg, key)
		if err != nil || !ok {
			return err
		}
		for _, p := range vals {
			opts = append(opts, fn(p))
		}
		return nil
	}

	addStrings := func(key string, fn func(string) filter.RuleOption) error {
		vals, ok, err := optStringList(cfg, key)
		if err != nil || !ok {
			return err
		}
		for _, s := range vals {
			opts = append(opts, fn(s))
		}
		return nil
	}

	addPorts := func(key string, fn func(uint16) filter.RuleOption) error {
		vals, ok, err := optPortList(cfg, key)
		if err != nil || !ok {
			return err
		}
		for _, p := range vals {
			opts = append(opts, fn(p))
		}
		return nil
	}

	if err := addProtos("proto", filter.WithProto); err != nil {
		return nil, err
	}
	if err := addProtos("not_proto", filter.WithNotProto); err != nil {
		return nil, err
	}
	if err := addStrings("src_net", filter.WithSrcNet); err != nil {
		return nil, err
	}
	if err := addStrings("not_src_net", filter.WithNotSrcNet); err != nil {
		return nil, err
	}
	if err := addStrings("dst_net", filter.WithDstNet); err != nil {
		return nil, err
	}
	if err := addStrings("not_dst_net", filter.WithNotDstNet); err != nil {
		return nil, err
	}
	if err := addPorts("src_port", filter.WithSrcPort); err != nil {
		return nil, err
	}
	if err := addPorts("not_src_port", filter.WithNotSrcPort); err != nil {
		return nil, err
	}
	if err := addPorts("dst_port", filter.WithDstPort); err != nil {
		return nil, err
	}
	if err := addPorts("not_dst_port", filter.WithNotDstPort); err != nil {
		return nil, err
	}
	if err := addStrings("src_addr_port", filter.WithSrcAddrPort); err != nil {
		return nil, err
	}
	if err := addStrings("not_src_addr_port", filter.WithNotSrcAddrPort); err != nil {
		return nil, err
	}
	if err := addStrings("dst_addr_port", filter.WithDstAddrPort); err != nil {
		return nil, err
	}
	if err := addStrings("not_dst_addr_port", filter.WithNotDstAddrPort); err != nil {
		return nil, err
	}
	if err := addStrings("src_iface", filter.WithSrcIface); err != nil {
		return nil, err
	}
	if err := addStrings("not_src_iface", filter.WithNotSrcIface); err != nil {
		return nil, err
	}
	if err := addStrings("dst_iface", filter.WithDstIface); err != nil {
		return nil, err
	}
	if err := addStrings("not_dst_iface", filter.WithNotDstIface); err != nil {
		return nil, err
	}

	if payload, ok, err := optString(cfg, "payload"); err != nil {
		return nil, err
	} else if ok && payload != "" {
		opts = append(opts, filter.WithPayload(payload))
	}

	return opts, nil
}

func checkAllowedKeys(cfg map[string]any, allowed ...string) error {
	if len(cfg) == 0 {
		return nil
	}
	set := make(map[string]bool, len(allowed))
	for _, k := range allowed {
		set[k] = true
	}
	for _, k := range slices.Sorted(maps.Keys(cfg)) {
		if !set[k] {
			return fmt.Errorf("unknown config key %q", k)
		}
	}
	return nil
}

func optString(cfg map[string]any, key string) (string, bool, error) {
	v, ok := cfg[key]
	if !ok || v == nil {
		return "", false, nil
	}
	s, ok := v.(string)
	if !ok {
		return "", false, fmt.Errorf("%s must be a string, got %T", key, v)
	}
	return s, true, nil
}

func optBool(cfg map[string]any, key string) (bool, bool, error) {
	v, ok := cfg[key]
	if !ok || v == nil {
		return false, false, nil
	}
	b, ok := v.(bool)
	if !ok {
		return false, false, fmt.Errorf("%s must be a bool, got %T", key, v)
	}
	return b, true, nil
}

func optInt(cfg map[string]any, key string) (int, bool, error) {
	v, ok := cfg[key]
	if !ok || v == nil {
		return 0, false, nil
	}
	n, err := conv.ToInt(v)
	if err != nil {
		return 0, false, fmt.Errorf("%s: %w", key, err)
	}
	return n, true, nil
}

func optDuration(cfg map[string]any, key string) (time.Duration, bool, error) {
	v, ok := cfg[key]
	if !ok || v == nil {
		return 0, false, nil
	}
	switch d := v.(type) {
	case time.Duration:
		return d, true, nil
	case string:
		parsed, err := time.ParseDuration(d)
		if err != nil {
			return 0, false, fmt.Errorf("%s: invalid duration %q: %w", key, d, err)
		}
		return parsed, true, nil
	case int, int64, float64:
		secs, err := toFloat64(v)
		if err != nil {
			return 0, false, fmt.Errorf("%s: %w", key, err)
		}
		return time.Duration(secs * float64(time.Second)), true, nil
	default:
		return 0, false, fmt.Errorf("%s must be a duration string or seconds, got %T", key, v)
	}
}

func toFloat64(v any) (float64, error) {
	switch n := v.(type) {
	case int:
		return float64(n), nil
	case int64:
		return float64(n), nil
	case float64:
		return n, nil
	default:
		return 0, fmt.Errorf("must be numeric, got %T", v)
	}
}

func parseHookCaps(cfg map[string]any) (hook.Capability, bool, error) {
	if len(cfg) == 0 {
		return hook.CapAll, false, nil
	}
	names, ok, err := optStringList(cfg, "caps")
	if err != nil {
		return hook.CapNone, false, err
	}
	if !ok {
		return hook.CapAll, false, nil
	}
	var caps hook.Capability
	for i, name := range names {
		c, valid := hook.ParseCapability(name)
		if !valid {
			return hook.CapNone, false, fmt.Errorf("caps[%d]: unknown capability %q (supported: read, meta, write, verdict)", i, name)
		}
		caps |= c
	}
	return caps, true, nil
}

func optStringList(cfg map[string]any, key string) ([]string, bool, error) {
	v, ok := cfg[key]
	if !ok || v == nil {
		return nil, false, nil
	}
	switch val := v.(type) {
	case string:
		return []string{val}, true, nil
	case []string:
		return val, true, nil
	case []any:
		out := make([]string, len(val))
		for i, elem := range val {
			s, ok := elem.(string)
			if !ok {
				return nil, false, fmt.Errorf("%s[%d] must be a string, got %T", key, i, elem)
			}
			out[i] = s
		}
		return out, true, nil
	default:
		return nil, false, fmt.Errorf("%s must be a string or list of strings, got %T", key, v)
	}
}

func optPortList(cfg map[string]any, key string) ([]uint16, bool, error) {
	v, ok := cfg[key]
	if !ok || v == nil {
		return nil, false, nil
	}
	parseOne := func(elem any) (uint16, error) {
		n, err := conv.ToInt(elem)
		if err != nil {
			return 0, err
		}
		if n < 0 || n > math.MaxUint16 {
			return 0, fmt.Errorf("port %d out of range [0, 65535]", n)
		}
		return uint16(n), nil
	}

	switch val := v.(type) {
	case []uint16:
		return val, true, nil
	case []int:
		out := make([]uint16, len(val))
		for i, n := range val {
			p, err := parseOne(n)
			if err != nil {
				return nil, false, fmt.Errorf("%s[%d]: %w", key, i, err)
			}
			out[i] = p
		}
		return out, true, nil
	case []any:
		out := make([]uint16, len(val))
		for i, elem := range val {
			p, err := parseOne(elem)
			if err != nil {
				return nil, false, fmt.Errorf("%s[%d]: %w", key, i, err)
			}
			out[i] = p
		}
		return out, true, nil
	default:
		p, err := parseOne(val)
		if err != nil {
			return nil, false, fmt.Errorf("%s: %w", key, err)
		}
		return []uint16{p}, true, nil
	}
}

func optProtoList(cfg map[string]any, key string) ([]proto.Proto, bool, error) {
	v, ok := cfg[key]
	if !ok || v == nil {
		return nil, false, nil
	}
	parseOne := func(elem any) (proto.Proto, error) {
		switch p := elem.(type) {
		case string:
			return proto.Parse(p)
		case int, int64, uint16, float64:
			n, err := conv.ToInt(p)
			if err != nil {
				return 0, err
			}
			return proto.Parse(strconv.Itoa(n))
		default:
			return 0, fmt.Errorf("must be a protocol name or number, got %T", elem)
		}
	}

	switch val := v.(type) {
	case []string:
		out := make([]proto.Proto, len(val))
		for i, s := range val {
			p, err := proto.Parse(s)
			if err != nil {
				return nil, false, fmt.Errorf("%s[%d]: %w", key, i, err)
			}
			out[i] = p
		}
		return out, true, nil
	case []any:
		out := make([]proto.Proto, len(val))
		for i, elem := range val {
			p, err := parseOne(elem)
			if err != nil {
				return nil, false, fmt.Errorf("%s[%d]: %w", key, i, err)
			}
			out[i] = p
		}
		return out, true, nil
	default:
		p, err := parseOne(val)
		if err != nil {
			return nil, false, fmt.Errorf("%s: %w", key, err)
		}
		return []proto.Proto{p}, true, nil
	}
}

func toMapSlice(v any) ([]map[string]any, error) {
	switch val := v.(type) {
	case []map[string]any:
		return val, nil
	case []any:
		out := make([]map[string]any, len(val))
		for i, elem := range val {
			m, ok := elem.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("element %d must be a map, got %T", i, elem)
			}
			out[i] = m
		}
		return out, nil
	default:
		return nil, fmt.Errorf("must be a list of maps, got %T", v)
	}
}
