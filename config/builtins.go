package config

import (
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"
	"time"

	"github.com/mazdakn/darkoob/flow"
	"github.com/mazdakn/darkoob/hook"
	starlarkhook "github.com/mazdakn/darkoob/hook/starlark"
	"github.com/mazdakn/darkoob/internal/conv"
	"github.com/mazdakn/darkoob/io/afpacket"
	"github.com/mazdakn/darkoob/io/file"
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
	_ = r.RegisterIO("file", buildFile)
	_ = r.RegisterIO("pcap", buildPCAP)
	_ = r.RegisterIO("tun", buildTUN)
	_ = r.RegisterIO("wireguard", buildWireGuard)
	_ = r.RegisterTransform("filter", buildFilterTransform)
	_ = r.RegisterTransform("echo", buildEchoTransform)
	_ = r.RegisterTransform("passthrough", buildPassthroughTransform)
	_ = r.RegisterHook("starlark", buildStarlarkHook)
}

func rejectUnsupportedHooks(ctx BuildContext) error {
	if len(ctx.Hooks) == 0 {
		return nil
	}
	return fmt.Errorf("module does not support hooks (got events: %v)", slices.Sorted(maps.Keys(ctx.Hooks)))
}

func appendHooks[O any](opts []O, hooks map[string][]hook.Hook, fn func(string, hook.Hook) O) []O {
	for _, event := range slices.Sorted(maps.Keys(hooks)) {
		for _, h := range hooks[event] {
			opts = append(opts, fn(event, h))
		}
	}
	return opts
}

func buildUDPServer(ctx BuildContext, name string, cfg map[string]any) (any, error) {
	r := newCfgReader(cfg)
	listen := r.reqString("listen")
	opts := []udpserver.Option{
		udpserver.WithName(name),
		udpserver.WithListenAddr(listen),
		udpserver.WithLogger(ctx.Logger),
	}
	r.intVal("read_buffer_size", func(n int) { opts = append(opts, udpserver.WithReadBufferSize(n)) })
	r.intVal("workers", func(n int) { opts = append(opts, udpserver.WithWorkers(n)) })
	r.duration("client_timeout", func(d time.Duration) { opts = append(opts, udpserver.WithClientTimeout(d)) })
	r.intVal("max_clients", func(n int) { opts = append(opts, udpserver.WithMaxClients(n)) })
	if err := r.finish(); err != nil {
		return nil, err
	}
	opts = appendHooks(opts, ctx.Hooks, udpserver.WithHook)
	return udpserver.New(opts...)
}

func buildUDPClient(ctx BuildContext, name string, cfg map[string]any) (any, error) {
	if err := rejectUnsupportedHooks(ctx); err != nil {
		return nil, err
	}
	r := newCfgReader(cfg)
	opts := []udpclient.Option{
		udpclient.WithName(name),
		udpclient.WithLogger(ctx.Logger),
	}
	if ctx.Flows != nil {
		opts = append(opts, udpclient.WithFlowTable(ctx.Flows))
	}
	r.nonEmptyStr("remote", func(s string) { opts = append(opts, udpclient.WithRemoteAddr(s)) })
	r.boolVal("use_packet_dst", func(b bool) { opts = append(opts, udpclient.WithUsePacketDst(b)) })
	r.boolVal("bidirectional", func(b bool) { opts = append(opts, udpclient.WithBidirectional(b)) })
	r.duration("session_timeout", func(d time.Duration) { opts = append(opts, udpclient.WithSessionTimeout(d)) })
	r.intVal("max_sessions", func(n int) { opts = append(opts, udpclient.WithMaxSessions(n)) })
	r.intVal("read_buffer_size", func(n int) { opts = append(opts, udpclient.WithReadBufferSize(n)) })
	r.intVal("reply_buffer_size", func(n int) { opts = append(opts, udpclient.WithReplyBufferSize(n)) })
	if err := r.finish(); err != nil {
		return nil, err
	}
	return udpclient.New(opts...)
}

func buildAFPacket(ctx BuildContext, name string, cfg map[string]any) (any, error) {
	if err := rejectUnsupportedHooks(ctx); err != nil {
		return nil, err
	}
	r := newCfgReader(cfg)
	opts := []afpacket.Option{
		afpacket.WithName(name),
		afpacket.WithLogger(ctx.Logger),
	}
	r.str("iface", func(s string) { opts = append(opts, afpacket.WithInterface(s)) })
	r.intVal("snaplen", func(n int) { opts = append(opts, afpacket.WithSnapLen(n)) })
	r.intVal("max_packets", func(n int) { opts = append(opts, afpacket.WithMaxPackets(n)) })
	if err := r.finish(); err != nil {
		return nil, err
	}
	return afpacket.New(opts...)
}

func buildFile(ctx BuildContext, name string, cfg map[string]any) (any, error) {
	if err := rejectUnsupportedHooks(ctx); err != nil {
		return nil, err
	}
	r := newCfgReader(cfg)
	opts := []file.Option{
		file.WithName(name),
		file.WithLogger(ctx.Logger),
	}
	r.nonEmptyStr("path", func(s string) { opts = append(opts, file.WithPath(s)) })
	r.boolVal("append", func(b bool) { opts = append(opts, file.WithAppend(b)) })
	r.str("delimiter", func(s string) { opts = append(opts, file.WithDelimiter([]byte(s))) })
	r.boolVal("sync", func(b bool) { opts = append(opts, file.WithSync(b)) })
	r.intVal("max_packets", func(n int) { opts = append(opts, file.WithMaxPackets(n)) })
	if err := r.finish(); err != nil {
		return nil, err
	}
	return file.New(opts...)
}

func buildPCAP(ctx BuildContext, name string, cfg map[string]any) (any, error) {
	if err := rejectUnsupportedHooks(ctx); err != nil {
		return nil, err
	}
	r := newCfgReader(cfg)
	path := r.reqString("path")
	opts := []pcap.Option{
		pcap.WithName(name),
		pcap.WithPath(path),
		pcap.WithLogger(ctx.Logger),
	}
	r.intVal("snaplen", func(n int) {
		if n <= 0 || uint64(n) > math.MaxUint32 {
			r.fail(fmt.Errorf("snaplen must be in [1, %d], got %d", uint32(math.MaxUint32), n))
			return
		}
		opts = append(opts, pcap.WithSnapLen(uint32(n)))
	})
	r.raw("link_type", func(v any) error {
		lt, err := parsePCAPLinkType(v)
		if err != nil {
			return fmt.Errorf("link_type: %w", err)
		}
		opts = append(opts, pcap.WithLinkType(lt))
		return nil
	})
	r.boolVal("sync", func(b bool) { opts = append(opts, pcap.WithSync(b)) })
	r.intVal("max_packets", func(n int) { opts = append(opts, pcap.WithMaxPackets(n)) })
	if err := r.finish(); err != nil {
		return nil, err
	}
	return pcap.New(opts...)
}

func buildTUN(ctx BuildContext, name string, cfg map[string]any) (any, error) {
	if err := rejectUnsupportedHooks(ctx); err != nil {
		return nil, err
	}
	r := newCfgReader(cfg)
	opts := []tun.Option{
		tun.WithName(name),
		tun.WithLogger(ctx.Logger),
	}
	r.str("iface", func(s string) { opts = append(opts, tun.WithInterface(s)) })
	r.intVal("mtu", func(n int) { opts = append(opts, tun.WithMTU(n)) })
	r.nonEmptyStr("address", func(s string) { opts = append(opts, tun.WithAddress(s)) })
	r.boolVal("up", func(b bool) { opts = append(opts, tun.WithUp(b)) })
	if err := r.finish(); err != nil {
		return nil, err
	}
	return tun.New(opts...)
}

func buildWireGuard(ctx BuildContext, name string, cfg map[string]any) (any, error) {
	if err := rejectUnsupportedHooks(ctx); err != nil {
		return nil, err
	}
	r := newCfgReader(cfg)
	privKey := r.reqString("private_key")
	opts := []wireguard.Option{
		wireguard.WithName(name),
		wireguard.WithPrivateKey(privKey),
		wireguard.WithLogger(ctx.Logger),
	}
	r.intVal("listen_port", func(n int) { opts = append(opts, wireguard.WithListenPort(n)) })
	r.intVal("mtu", func(n int) { opts = append(opts, wireguard.WithMTU(n)) })
	r.nonEmptyStr("uapi", func(s string) { opts = append(opts, wireguard.WithUAPI(s)) })
	r.intVal("outbound_buffer_size", func(n int) { opts = append(opts, wireguard.WithOutboundBufferSize(n)) })
	r.intVal("reply_buffer_size", func(n int) { opts = append(opts, wireguard.WithReplyBufferSize(n)) })
	r.raw("peers", func(v any) error {
		peerMaps, err := toMapSlice(v)
		if err != nil {
			return fmt.Errorf("peers: %w", err)
		}
		for i, pm := range peerMaps {
			p, err := buildWireGuardPeer(pm)
			if err != nil {
				return fmt.Errorf("peers[%d]: %w", i, err)
			}
			opts = append(opts, wireguard.WithPeer(p))
		}
		return nil
	})
	if err := r.finish(); err != nil {
		return nil, err
	}
	return wireguard.New(opts...)
}

func buildWireGuardPeer(cfg map[string]any) (wireguard.PeerConfig, error) {
	r := newCfgReader(cfg)
	p := wireguard.PeerConfig{PublicKey: r.reqString("public_key")}
	r.str("preshared_key", func(s string) { p.PresharedKey = s })
	r.str("endpoint", func(s string) { p.Endpoint = s })
	r.raw("allowed_ips", func(v any) error {
		ips, err := parseStringList("allowed_ips", v)
		if err != nil {
			return err
		}
		p.AllowedIPs = ips
		return nil
	})
	r.intVal("persistent_keepalive", func(n int) {
		if n < 0 {
			r.fail(fmt.Errorf("persistent_keepalive must be non-negative, got %d", n))
			return
		}
		p.PersistentKeepalive = n
	})
	if err := r.finish(); err != nil {
		return wireguard.PeerConfig{}, err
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
	r := newCfgReader(cfg)
	opts := []echo.Option{echo.WithName(name)}
	r.str("prefix", func(s string) { opts = append(opts, echo.WithPrefix([]byte(s))) })
	if err := r.finish(); err != nil {
		return nil, err
	}
	return echo.New(opts...)
}

func buildPassthroughTransform(ctx BuildContext, name string, cfg map[string]any) (module.Transformer, error) {
	if err := newCfgReader(cfg).finish(); err != nil {
		return nil, err
	}
	opts := appendHooks([]passthrough.Option{passthrough.WithName(name)}, ctx.Hooks, passthrough.WithHook)
	return passthrough.New(opts...)
}

func buildStarlarkHook(ctx BuildContext, name string, cfg map[string]any) (hook.Hook, error) {
	r := newCfgReader(cfg)
	opts := []starlarkhook.Option{
		starlarkhook.WithName(name),
		starlarkhook.WithLogger(ctx.Logger),
	}
	r.str("code", func(s string) { opts = append(opts, starlarkhook.WithCode(s)) })
	r.str("file", func(s string) { opts = append(opts, starlarkhook.WithFile(s)) })
	r.str("entry", func(s string) { opts = append(opts, starlarkhook.WithEntry(s)) })
	r.intVal("max_steps", func(n int) {
		if n <= 0 {
			r.fail(fmt.Errorf("max_steps must be positive, got %d", n))
			return
		}
		opts = append(opts, starlarkhook.WithMaxSteps(uint64(n)))
	})
	if err := r.finish(); err != nil {
		return nil, err
	}
	return starlarkhook.New(opts...)
}

func buildFilterTransform(ctx BuildContext, name string, cfg map[string]any) (module.Transformer, error) {
	if err := rejectUnsupportedHooks(ctx); err != nil {
		return nil, err
	}
	r := newCfgReader(cfg)
	opts := []filter.Option{filter.WithFilterName(name)}
	r.nonEmptyStr("default_action", func(s string) {
		act, err := filter.ParseAction(s)
		if err != nil {
			r.fail(fmt.Errorf("invalid default_action: %w", err))
			return
		}
		opts = append(opts, filter.WithDefaultAction(act))
	})
	r.boolVal("trace", func(b bool) { opts = append(opts, filter.WithTrace(b)) })

	var ruleMaps []map[string]any
	r.raw("rules", func(v any) error {
		var err error
		ruleMaps, err = toMapSlice(v)
		if err != nil {
			return fmt.Errorf("rules: %w", err)
		}
		return nil
	})
	if err := r.finish(); err != nil {
		return nil, err
	}

	f, err := filter.New(opts...)
	if err != nil {
		return nil, err
	}
	for i, rm := range ruleMaps {
		rule, err := buildFilterRule(rm)
		if err != nil {
			return nil, fmt.Errorf("rules[%d]: %w", i, err)
		}
		if err := f.AddRule(rule); err != nil {
			return nil, fmt.Errorf("rules[%d]: %w", i, err)
		}
	}
	return f, nil
}

func buildFilterRule(cfg map[string]any) (*filter.Rule, error) {
	r := newCfgReader(cfg)
	var opts []filter.RuleOption
	r.nonEmptyStr("name", func(s string) { opts = append(opts, filter.WithName(s)) })
	r.intVal("order", func(n int) {
		if n < 0 {
			r.fail(fmt.Errorf("order must be non-negative, got %d", n))
			return
		}
		opts = append(opts, filter.WithOrder(uint64(n)))
	})
	if actStr := r.reqString("action"); actStr != "" {
		act, err := filter.ParseAction(actStr)
		if err != nil {
			r.fail(err)
		} else {
			opts = append(opts, filter.WithAction(act))
		}
	}
	opts = append(opts, parseRuleMatchOptions(r)...)
	if err := r.finish(); err != nil {
		return nil, err
	}
	return filter.NewRule(opts...)
}

func buildRouteMatcher(match map[string]any) (*filter.Rule, error) {
	r := newCfgReader(match)
	opts := parseRuleMatchOptions(r)
	if err := r.finish(); err != nil {
		return nil, err
	}
	return filter.NewRule(opts...)
}

type ruleMatcher struct {
	key   string
	parse func(key string, v any) ([]filter.RuleOption, error)
}

func mapRuleOpts[T any](vals []T, fn func(T) filter.RuleOption) []filter.RuleOption {
	out := make([]filter.RuleOption, len(vals))
	for i, v := range vals {
		out[i] = fn(v)
	}
	return out
}

func listMatcher[T any](key string, parse func(string, any) ([]T, error), fn func(T) filter.RuleOption) ruleMatcher {
	return ruleMatcher{
		key: key,
		parse: func(k string, v any) ([]filter.RuleOption, error) {
			vals, err := parse(k, v)
			if err != nil {
				return nil, err
			}
			return mapRuleOpts(vals, fn), nil
		},
	}
}

var ruleMatchers = []ruleMatcher{
	listMatcher("proto", parseProtoList, filter.WithProto),
	listMatcher("not_proto", parseProtoList, filter.WithNotProto),
	listMatcher("src_net", parseStringList, filter.WithSrcNet),
	listMatcher("not_src_net", parseStringList, filter.WithNotSrcNet),
	listMatcher("dst_net", parseStringList, filter.WithDstNet),
	listMatcher("not_dst_net", parseStringList, filter.WithNotDstNet),
	listMatcher("src_port", parsePortList, filter.WithSrcPort),
	listMatcher("not_src_port", parsePortList, filter.WithNotSrcPort),
	listMatcher("dst_port", parsePortList, filter.WithDstPort),
	listMatcher("not_dst_port", parsePortList, filter.WithNotDstPort),
	listMatcher("src_addr_port", parseStringList, filter.WithSrcAddrPort),
	listMatcher("not_src_addr_port", parseStringList, filter.WithNotSrcAddrPort),
	listMatcher("dst_addr_port", parseStringList, filter.WithDstAddrPort),
	listMatcher("not_dst_addr_port", parseStringList, filter.WithNotDstAddrPort),
	listMatcher("src_iface", parseStringList, filter.WithSrcIface),
	listMatcher("not_src_iface", parseStringList, filter.WithNotSrcIface),
	listMatcher("dst_iface", parseStringList, filter.WithDstIface),
	listMatcher("not_dst_iface", parseStringList, filter.WithNotDstIface),
	listMatcher("state", parseFlowStateList, filter.WithState),
	listMatcher("not_state", parseFlowStateList, filter.WithNotState),
	listMatcher("direction", parseFlowDirectionList, filter.WithDirection),
	listMatcher("not_direction", parseFlowDirectionList, filter.WithNotDirection),
}

func parseRuleMatchOptions(r *cfgReader) []filter.RuleOption {
	var opts []filter.RuleOption
	for _, m := range ruleMatchers {
		r.raw(m.key, func(v any) error {
			parsed, err := m.parse(m.key, v)
			if err != nil {
				return err
			}
			opts = append(opts, parsed...)
			return nil
		})
	}
	r.nonEmptyStr("payload", func(s string) { opts = append(opts, filter.WithPayload(s)) })
	return opts
}

// cfgReader parses keys from a module config map with sticky error handling
// and tracks every key inspected so finish() can reject unknown keys.
type cfgReader struct {
	cfg  map[string]any
	seen map[string]bool
	err  error
}

func newCfgReader(cfg map[string]any) *cfgReader {
	return &cfgReader{
		cfg:  cfg,
		seen: make(map[string]bool, len(cfg)),
	}
}

func (r *cfgReader) fail(err error) {
	if r.err == nil {
		r.err = err
	}
}

func (r *cfgReader) lookup(key string) (any, bool) {
	r.seen[key] = true
	if r.err != nil {
		return nil, false
	}
	v, ok := r.cfg[key]
	if !ok || v == nil {
		return nil, false
	}
	return v, true
}

func (r *cfgReader) reqString(key string) string {
	v, ok := r.lookup(key)
	if r.err != nil {
		return ""
	}
	if !ok {
		r.fail(fmt.Errorf("missing required field %q", key))
		return ""
	}
	s, ok := v.(string)
	if !ok {
		r.fail(fmt.Errorf("%s must be a string, got %T", key, v))
		return ""
	}
	if s == "" {
		r.fail(fmt.Errorf("missing required field %q", key))
		return ""
	}
	return s
}

func (r *cfgReader) str(key string, apply func(string)) {
	v, ok := r.lookup(key)
	if !ok {
		return
	}
	s, ok := v.(string)
	if !ok {
		r.fail(fmt.Errorf("%s must be a string, got %T", key, v))
		return
	}
	apply(s)
}

func (r *cfgReader) nonEmptyStr(key string, apply func(string)) {
	r.str(key, func(s string) {
		if s != "" {
			apply(s)
		}
	})
}

func (r *cfgReader) boolVal(key string, apply func(bool)) {
	v, ok := r.lookup(key)
	if !ok {
		return
	}
	b, ok := v.(bool)
	if !ok {
		r.fail(fmt.Errorf("%s must be a bool, got %T", key, v))
		return
	}
	apply(b)
}

func (r *cfgReader) intVal(key string, apply func(int)) {
	v, ok := r.lookup(key)
	if !ok {
		return
	}
	n, err := conv.ToInt(v)
	if err != nil {
		r.fail(fmt.Errorf("%s: %w", key, err))
		return
	}
	apply(n)
}

const maxDurationSeconds = math.MaxInt64 / int64(time.Second)

func (r *cfgReader) duration(key string, apply func(time.Duration)) {
	v, ok := r.lookup(key)
	if !ok {
		return
	}
	switch d := v.(type) {
	case time.Duration:
		apply(d)
	case string:
		parsed, err := time.ParseDuration(d)
		if err != nil {
			r.fail(fmt.Errorf("%s: invalid duration %q: %w", key, d, err))
			return
		}
		apply(parsed)
	case int:
		if int64(d) < -maxDurationSeconds || int64(d) > maxDurationSeconds {
			r.fail(fmt.Errorf("%s: duration %d seconds overflows time.Duration", key, d))
			return
		}
		apply(time.Duration(d) * time.Second)
	case int64:
		if d < -maxDurationSeconds || d > maxDurationSeconds {
			r.fail(fmt.Errorf("%s: duration %d seconds overflows time.Duration", key, d))
			return
		}
		apply(time.Duration(d) * time.Second)
	case float64:
		if math.IsNaN(d) || math.IsInf(d, 0) {
			r.fail(fmt.Errorf("%s: invalid duration %v", key, d))
			return
		}
		if d < -float64(maxDurationSeconds) || d > float64(maxDurationSeconds) {
			r.fail(fmt.Errorf("%s: duration %v seconds overflows time.Duration", key, d))
			return
		}
		dur := time.Duration(d * float64(time.Second))
		if d > 0 && dur <= 0 {
			r.fail(fmt.Errorf("%s: duration %v seconds is smaller than 1ns", key, d))
			return
		}
		apply(dur)
	default:
		r.fail(fmt.Errorf("%s must be a duration string or seconds, got %T", key, v))
	}
}

func (r *cfgReader) raw(key string, apply func(any) error) {
	v, ok := r.lookup(key)
	if !ok {
		return
	}
	if err := apply(v); err != nil {
		r.fail(err)
	}
}

func (r *cfgReader) finish() error {
	for _, k := range slices.Sorted(maps.Keys(r.cfg)) {
		if !r.seen[k] {
			return fmt.Errorf("unknown config key %q", k)
		}
	}
	return r.err
}

func parseHookCaps(cfg map[string]any) (hook.Capability, bool, error) {
	v, ok := cfg["caps"]
	if !ok || v == nil {
		return hook.CapAll, false, nil
	}
	names, err := parseStringList("caps", v)
	if err != nil {
		return hook.CapNone, false, err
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

func parseListOrSingle[T any](v any, key string, parseOne func(any) (T, error)) ([]T, error) {
	if elems, ok := v.([]any); ok {
		out := make([]T, len(elems))
		for i, elem := range elems {
			parsed, err := parseOne(elem)
			if err != nil {
				return nil, fmt.Errorf("%s[%d]: %w", key, i, err)
			}
			out[i] = parsed
		}
		return out, nil
	}
	parsed, err := parseOne(v)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", key, err)
	}
	return []T{parsed}, nil
}

func parseStringList(key string, v any) ([]string, error) {
	switch val := v.(type) {
	case string:
		return []string{val}, nil
	case []string:
		return val, nil
	case []any:
		out := make([]string, len(val))
		for i, elem := range val {
			s, ok := elem.(string)
			if !ok {
				return nil, fmt.Errorf("%s[%d] must be a string, got %T", key, i, elem)
			}
			out[i] = s
		}
		return out, nil
	default:
		return nil, fmt.Errorf("%s must be a string or list of strings, got %T", key, v)
	}
}

func parsePortList(key string, v any) ([]uint16, error) {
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
		return val, nil
	case []int:
		out := make([]uint16, len(val))
		for i, n := range val {
			p, err := parseOne(n)
			if err != nil {
				return nil, fmt.Errorf("%s[%d]: %w", key, i, err)
			}
			out[i] = p
		}
		return out, nil
	default:
		return parseListOrSingle(val, key, parseOne)
	}
}

func parseProtoList(key string, v any) ([]proto.Proto, error) {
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
				return nil, fmt.Errorf("%s[%d]: %w", key, i, err)
			}
			out[i] = p
		}
		return out, nil
	default:
		return parseListOrSingle(val, key, parseOne)
	}
}

func parseFlowStateList(key string, v any) ([]flow.State, error) {
	names, err := parseStringList(key, v)
	if err != nil {
		return nil, err
	}
	out := make([]flow.State, len(names))
	for i, name := range names {
		st, err := flow.ParseState(name)
		if err != nil {
			return nil, fmt.Errorf("%s[%d]: %w", key, i, err)
		}
		out[i] = st
	}
	return out, nil
}

func parseFlowDirectionList(key string, v any) ([]flow.Direction, error) {
	names, err := parseStringList(key, v)
	if err != nil {
		return nil, err
	}
	out := make([]flow.Direction, len(names))
	for i, name := range names {
		dir, err := flow.ParseDirection(name)
		if err != nil {
			return nil, fmt.Errorf("%s[%d]: %w", key, i, err)
		}
		out[i] = dir
	}
	return out, nil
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
