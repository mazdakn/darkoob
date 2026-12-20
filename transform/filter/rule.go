package filter

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"sync/atomic"

	"github.com/mazdakn/darkoob/flow"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

type Action int

const (
	// Undecided is the zero value of Action, indicating that no verdict was
	// reached.
	Undecided Action = iota
	Accept
	Drop
)

// String returns the action's name, or "Undefined(n)" for an invalid value.
func (a Action) String() string {
	switch a {
	case Undecided:
		return "Undecided"
	case Accept:
		return "Accept"
	case Drop:
		return "Drop"
	default:
		return fmt.Sprintf("Undefined(%d)", a)
	}
}

func (a Action) Validate() error {
	switch a {
	case Accept, Drop:
		return nil
	default:
		return fmt.Errorf("undefined action %v", a)
	}
}

// ParseAction parses an action string into an Action type.
func ParseAction(s string) (Action, error) {
	switch strings.ToLower(s) {
	case "accept":
		return Accept, nil
	case "drop":
		return Drop, nil
	default:
		return Undecided, fmt.Errorf("unknown action: %s", s)
	}
}

// endpointFilter holds the inline match conditions for a single packet
// endpoint (source or destination) and polarity (positive or negated).
type endpointFilter struct {
	ips     *ipSet
	ports   portSet
	ipPorts *ipPortSet
	ifaces  ifaceSet
}

func (f *endpointFilter) match(ap netip.AddrPort, iface string, negate bool) bool {
	if f == nil {
		return true
	}
	if f.ips != nil && f.ips.match(ap.Addr()) == negate {
		return false
	}
	if f.ports != nil {
		matched := ap != (netip.AddrPort{}) && f.ports.match(ap.Port())
		if matched == negate {
			return false
		}
	}
	if f.ipPorts != nil && f.ipPorts.match(ap) == negate {
		return false
	}
	if f.ifaces != nil && f.ifaces.match(iface) == negate {
		return false
	}
	return true
}

// RuleConfig configures a firewall Rule. All specified criteria are ANDed
// together; multiple values within a slice are ORed.
type RuleConfig struct {
	Name            string
	Order           uint64
	Action          Action
	Protos          []proto.Proto
	NotProtos       []proto.Proto
	SrcPorts        []uint16
	NotSrcPorts     []uint16
	DstPorts        []uint16
	NotDstPorts     []uint16
	SrcNets         []string
	NotSrcNets      []string
	DstNets         []string
	NotDstNets      []string
	SrcAddrPorts    []string
	NotSrcAddrPorts []string
	DstAddrPorts    []string
	NotDstAddrPorts []string
	SrcIfaces       []string
	NotSrcIfaces    []string
	DstIfaces       []string
	NotDstIfaces    []string
	States          []flow.State
	NotStates       []flow.State
	Directions      []flow.Direction
	NotDirections   []flow.Direction
	Meta            map[string]any
	NotMeta         map[string]any
	FlowMeta        map[string]any
	NotFlowMeta     map[string]any
	Payload         string
}

func buildEndpoint(ports []uint16, nets, addrPorts, ifaces []string) (*endpointFilter, error) {
	if len(ports) == 0 && len(nets) == 0 && len(addrPorts) == 0 && len(ifaces) == 0 {
		return nil, nil
	}
	var err error
	ef := &endpointFilter{
		ports: newPortSet(ports),
	}
	if ef.ips, err = newIPSet(nets); err != nil {
		return nil, err
	}
	if ef.ipPorts, err = newIPPortSet(addrPorts); err != nil {
		return nil, err
	}
	if ef.ifaces, err = newIfaceSet(ifaces); err != nil {
		return nil, err
	}
	return ef, nil
}

func buildStateMask(states []flow.State) (uint8, error) {
	var mask uint8
	for _, s := range states {
		if s > flow.StateClosed {
			return 0, fmt.Errorf("invalid flow state %v", s)
		}
		mask |= uint8(1 << uint(s))
	}
	return mask, nil
}

func buildDirMask(dirs []flow.Direction) (uint8, error) {
	var mask uint8
	for _, d := range dirs {
		if d > flow.DirReverse {
			return 0, fmt.Errorf("invalid flow direction %v", d)
		}
		mask |= uint8(1 << uint(d))
	}
	return mask, nil
}

// NewRule constructs a Rule from cfg.
func NewRule(cfg RuleConfig) (*Rule, error) {
	if cfg.Action != Undecided {
		if err := cfg.Action.Validate(); err != nil {
			return nil, err
		}
	}

	r := &Rule{
		name:   cfg.Name,
		order:  cfg.Order,
		action: cfg.Action,
	}

	if cfg.Payload != "" {
		re, err := regexp.Compile(cfg.Payload)
		if err != nil {
			return nil, fmt.Errorf("invalid payload regex %q: %w", cfg.Payload, err)
		}
		r.payload = re
	}

	r.protos = newProtoSet(cfg.Protos)
	r.notProtos = newProtoSet(cfg.NotProtos)
	var err error
	if r.src, err = buildEndpoint(cfg.SrcPorts, cfg.SrcNets, cfg.SrcAddrPorts, cfg.SrcIfaces); err != nil {
		return nil, err
	}
	if r.notSrc, err = buildEndpoint(cfg.NotSrcPorts, cfg.NotSrcNets, cfg.NotSrcAddrPorts, cfg.NotSrcIfaces); err != nil {
		return nil, err
	}
	if r.dst, err = buildEndpoint(cfg.DstPorts, cfg.DstNets, cfg.DstAddrPorts, cfg.DstIfaces); err != nil {
		return nil, err
	}
	if r.notDst, err = buildEndpoint(cfg.NotDstPorts, cfg.NotDstNets, cfg.NotDstAddrPorts, cfg.NotDstIfaces); err != nil {
		return nil, err
	}
	if r.states, err = buildStateMask(cfg.States); err != nil {
		return nil, err
	}
	if r.notStates, err = buildStateMask(cfg.NotStates); err != nil {
		return nil, err
	}
	if r.dirs, err = buildDirMask(cfg.Directions); err != nil {
		return nil, err
	}
	if r.notDirs, err = buildDirMask(cfg.NotDirections); err != nil {
		return nil, err
	}
	if r.meta, err = newMetaMatcher(cfg.Meta); err != nil {
		return nil, err
	}
	if r.notMeta, err = newMetaMatcher(cfg.NotMeta); err != nil {
		return nil, err
	}
	if r.flowMeta, err = newMetaMatcher(cfg.FlowMeta); err != nil {
		return nil, err
	}
	if r.notFlowMeta, err = newMetaMatcher(cfg.NotFlowMeta); err != nil {
		return nil, err
	}
	return r, nil
}

// Rule is an immutable, compiled firewall matching rule safe for concurrent
// evaluation.
type Rule struct {
	name   string
	order  uint64
	action Action

	protos      *protoSet
	notProtos   *protoSet
	src         *endpointFilter
	notSrc      *endpointFilter
	dst         *endpointFilter
	notDst      *endpointFilter
	payload     *regexp.Regexp
	states      uint8
	notStates   uint8
	dirs        uint8
	notDirs     uint8
	meta        metaMatcher
	notMeta     metaMatcher
	flowMeta    metaMatcher
	notFlowMeta metaMatcher

	packetCount atomic.Uint64
	byteCount   atomic.Uint64
}

// Name returns the rule's optional identifier.
func (r *Rule) Name() string { return r.name }

// Order returns the rule's ascending evaluation priority.
func (r *Rule) Order() uint64 { return r.order }

// Action returns the rule's verdict (Accept, Drop, or Undecided).
func (r *Rule) Action() Action { return r.action }

func (r *Rule) Match(pkt *packet.Packet) bool {
	if pkt == nil {
		return false
	}
	return r.match(pkt)
}

func (r *Rule) match(pkt *packet.Packet) bool {
	if r.protos != nil && !r.protos.match(pkt.Proto) {
		return false
	}
	if r.notProtos != nil && r.notProtos.match(pkt.Proto) {
		return false
	}
	if !r.src.match(pkt.Src, pkt.IngressIface, false) {
		return false
	}
	if !r.notSrc.match(pkt.Src, pkt.IngressIface, true) {
		return false
	}
	if !r.dst.match(pkt.Dst, pkt.EgressIface, false) {
		return false
	}
	if !r.notDst.match(pkt.Dst, pkt.EgressIface, true) {
		return false
	}
	if r.payload != nil && !r.payload.Match(pkt.Payload) {
		return false
	}
	if r.states != 0 || r.notStates != 0 {
		if pkt.Flow == nil {
			if r.states != 0 {
				return false
			}
		} else {
			stateBit := uint8(1 << uint(pkt.Flow.State()))
			if r.states != 0 && (r.states&stateBit) == 0 {
				return false
			}
			if r.notStates != 0 && (r.notStates&stateBit) != 0 {
				return false
			}
		}
	}
	if r.dirs != 0 {
		if pkt.Flow == nil || (r.dirs&(1<<uint(pkt.Direction))) == 0 {
			return false
		}
	}
	if r.notDirs != 0 && pkt.Flow != nil && (r.notDirs&(1<<uint(pkt.Direction))) != 0 {
		return false
	}
	if !r.meta.matchPacket(pkt, false) {
		return false
	}
	if !r.notMeta.matchPacket(pkt, true) {
		return false
	}
	if !r.flowMeta.matchFlow(pkt.Flow, false) {
		return false
	}
	if !r.notFlowMeta.matchFlow(pkt.Flow, true) {
		return false
	}
	// All conditions passed - increment packet and byte counters
	r.packetCount.Add(1)
	r.byteCount.Add(uint64(pkt.Size))
	return true
}

func (r *Rule) PacketCount() uint64 {
	return r.packetCount.Load()
}

func (r *Rule) ByteCount() uint64 {
	return r.byteCount.Load()
}
