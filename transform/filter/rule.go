package filter

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"sync/atomic"

	"github.com/mazdakn/darkoob/net/flow"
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
	IPFlags         []packet.IPFlags
	NotIPFlags      []packet.IPFlags
	IPFragment      *bool
	TCPFlags        []packet.TCPFlags
	NotTCPFlags     []packet.TCPFlags
	ICMPTypes       []uint8
	NotICMPTypes    []uint8
	ICMPCodes       []uint8
	NotICMPCodes    []uint8
	Payload         string
}

type criteriaInput struct {
	protos       []proto.Proto
	srcPorts     []uint16
	srcNets      []string
	srcAddrPorts []string
	srcIfaces    []string
	dstPorts     []uint16
	dstNets      []string
	dstAddrPorts []string
	dstIfaces    []string
	states       []flow.State
	dirs         []flow.Direction
	meta         map[string]any
	flowMeta     map[string]any
	ipFlags      []packet.IPFlags
	tcpFlags     []packet.TCPFlags
	icmpTypes    []uint8
	icmpCodes    []uint8
}

// matchCriteria holds compiled match conditions for one polarity (either
// positive or negated).
type matchCriteria struct {
	protos    *byteSet[proto.Proto]
	src       *endpointFilter
	dst       *endpointFilter
	states    uint8
	dirs      uint8
	meta      metaMatcher
	flowMeta  metaMatcher
	ipFlags   flagSet[packet.IPFlags]
	tcpFlags  flagSet[packet.TCPFlags]
	icmpTypes *byteSet[uint8]
	icmpCodes *byteSet[uint8]
}

func compileCriteria(in criteriaInput) (matchCriteria, error) {
	var (
		c   matchCriteria
		err error
	)
	c.protos = newByteSet(in.protos)
	if c.src, err = buildEndpoint(in.srcPorts, in.srcNets, in.srcAddrPorts, in.srcIfaces); err != nil {
		return matchCriteria{}, err
	}
	if c.dst, err = buildEndpoint(in.dstPorts, in.dstNets, in.dstAddrPorts, in.dstIfaces); err != nil {
		return matchCriteria{}, err
	}
	if c.states, err = buildBitmask("flow state", in.states, flow.StateClosed); err != nil {
		return matchCriteria{}, err
	}
	if c.dirs, err = buildBitmask("flow direction", in.dirs, flow.DirReverse); err != nil {
		return matchCriteria{}, err
	}
	if c.meta, err = newMetaMatcher(in.meta); err != nil {
		return matchCriteria{}, err
	}
	if c.flowMeta, err = newMetaMatcher(in.flowMeta); err != nil {
		return matchCriteria{}, err
	}
	c.ipFlags = newFlagSet(in.ipFlags)
	c.tcpFlags = newFlagSet(in.tcpFlags)
	c.icmpTypes = newByteSet(in.icmpTypes)
	c.icmpCodes = newByteSet(in.icmpCodes)
	return c, nil
}

func (c *matchCriteria) match(pkt *packet.Packet, negate bool) bool {
	if c.protos != nil && c.protos.match(pkt.Proto) == negate {
		return false
	}
	if !c.src.match(pkt.Src, pkt.IngressIface, negate) {
		return false
	}
	if !c.dst.match(pkt.Dst, pkt.EgressIface, negate) {
		return false
	}
	if c.states != 0 {
		matched := pkt.Flow != nil && (c.states&(1<<uint(pkt.Flow.State()))) != 0
		if matched == negate {
			return false
		}
	}
	if c.dirs != 0 {
		matched := pkt.Flow != nil && (c.dirs&(1<<uint(pkt.Direction))) != 0
		if matched == negate {
			return false
		}
	}
	if c.ipFlags != nil {
		matched := pkt.IP != nil && c.ipFlags.match(pkt.IP.Flags)
		if matched == negate {
			return false
		}
	}
	if c.tcpFlags != nil {
		matched := pkt.TCP != nil && c.tcpFlags.match(pkt.TCP.Flags)
		if matched == negate {
			return false
		}
	}
	if c.icmpTypes != nil {
		matched := pkt.ICMP != nil && c.icmpTypes.match(pkt.ICMP.Type)
		if matched == negate {
			return false
		}
	}
	if c.icmpCodes != nil {
		matched := pkt.ICMP != nil && c.icmpCodes.match(pkt.ICMP.Code)
		if matched == negate {
			return false
		}
	}
	if !c.meta.matchPacket(pkt, negate) {
		return false
	}
	if !c.flowMeta.matchFlow(pkt.Flow, negate) {
		return false
	}
	return true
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

func buildBitmask[T ~uint8](kind string, vals []T, maxVal T) (uint8, error) {
	var mask uint8
	for _, v := range vals {
		if v > maxVal {
			return 0, fmt.Errorf("invalid %s %v", kind, v)
		}
		mask |= uint8(1 << uint(v))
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

	if cfg.IPFragment != nil {
		v := *cfg.IPFragment
		r.ipFragment = &v
	}

	if cfg.Payload != "" {
		re, err := regexp.Compile(cfg.Payload)
		if err != nil {
			return nil, fmt.Errorf("invalid payload regex %q: %w", cfg.Payload, err)
		}
		r.payload = re
	}

	var err error
	if r.pos, err = compileCriteria(criteriaInput{
		protos:       cfg.Protos,
		srcPorts:     cfg.SrcPorts,
		srcNets:      cfg.SrcNets,
		srcAddrPorts: cfg.SrcAddrPorts,
		srcIfaces:    cfg.SrcIfaces,
		dstPorts:     cfg.DstPorts,
		dstNets:      cfg.DstNets,
		dstAddrPorts: cfg.DstAddrPorts,
		dstIfaces:    cfg.DstIfaces,
		states:       cfg.States,
		dirs:         cfg.Directions,
		meta:         cfg.Meta,
		flowMeta:     cfg.FlowMeta,
		ipFlags:      cfg.IPFlags,
		tcpFlags:     cfg.TCPFlags,
		icmpTypes:    cfg.ICMPTypes,
		icmpCodes:    cfg.ICMPCodes,
	}); err != nil {
		return nil, err
	}
	if r.neg, err = compileCriteria(criteriaInput{
		protos:       cfg.NotProtos,
		srcPorts:     cfg.NotSrcPorts,
		srcNets:      cfg.NotSrcNets,
		srcAddrPorts: cfg.NotSrcAddrPorts,
		srcIfaces:    cfg.NotSrcIfaces,
		dstPorts:     cfg.NotDstPorts,
		dstNets:      cfg.NotDstNets,
		dstAddrPorts: cfg.NotDstAddrPorts,
		dstIfaces:    cfg.NotDstIfaces,
		states:       cfg.NotStates,
		dirs:         cfg.NotDirections,
		meta:         cfg.NotMeta,
		flowMeta:     cfg.NotFlowMeta,
		ipFlags:      cfg.NotIPFlags,
		tcpFlags:     cfg.NotTCPFlags,
		icmpTypes:    cfg.NotICMPTypes,
		icmpCodes:    cfg.NotICMPCodes,
	}); err != nil {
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

	pos        matchCriteria
	neg        matchCriteria
	ipFragment *bool
	payload    *regexp.Regexp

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
	if !r.pos.match(pkt, false) || !r.neg.match(pkt, true) {
		return false
	}
	if r.ipFragment != nil && pkt.IP.IsFragment() != *r.ipFragment {
		return false
	}
	if r.payload != nil && !r.payload.Match(pkt.Payload) {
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
