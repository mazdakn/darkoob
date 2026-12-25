package starlark

import (
	"fmt"

	"go.starlark.net/starlark"

	"github.com/mazdakn/darkoob/net/packet"
)

type ipHeaderView struct {
	hdr *packet.IPHeader
}

var (
	_ starlark.Value    = (*ipHeaderView)(nil)
	_ starlark.HasAttrs = (*ipHeaderView)(nil)
)

func (v *ipHeaderView) String() string {
	return fmt.Sprintf("ip_header(v=%d, ttl=%d)", v.hdr.Version, v.hdr.TTL)
}
func (v *ipHeaderView) Type() string          { return "ip_header" }
func (v *ipHeaderView) Freeze()               {}
func (v *ipHeaderView) Truth() starlark.Bool  { return starlark.True }
func (v *ipHeaderView) Hash() (uint32, error) { return 0, fmt.Errorf("unhashable type: ip_header") }

func (v *ipHeaderView) AttrNames() []string {
	return []string{
		"dscp", "ecn", "flags", "flags_str", "flow_label", "frag_offset",
		"has_flag", "header_len", "id", "is_fragment", "ttl", "version",
	}
}

func (v *ipHeaderView) Attr(name string) (starlark.Value, error) {
	h := v.hdr
	switch name {
	case "version":
		return starlark.MakeInt(int(h.Version)), nil
	case "ttl":
		return starlark.MakeInt(int(h.TTL)), nil
	case "dscp":
		return starlark.MakeInt(int(h.DSCP)), nil
	case "ecn":
		return starlark.MakeInt(int(h.ECN)), nil
	case "flags":
		return starlark.MakeInt(int(h.Flags)), nil
	case "flags_str":
		return starlark.String(h.Flags.String()), nil
	case "frag_offset":
		return starlark.MakeInt(int(h.FragOffset)), nil
	case "is_fragment":
		return starlark.Bool(h.IsFragment()), nil
	case "header_len":
		return starlark.MakeInt(int(h.HeaderLen)), nil
	case "id":
		return starlark.MakeUint64(uint64(h.ID)), nil
	case "flow_label":
		return starlark.MakeUint64(uint64(h.FlowLabel)), nil
	case "has_flag":
		return starlark.NewBuiltin("ip_header.has_flag", func(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			var expr string
			if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "flag", &expr); err != nil {
				return nil, err
			}
			want, err := packet.ParseIPFlags(expr)
			if err != nil {
				return nil, err
			}
			if want == 0 {
				return starlark.Bool(h.Flags == 0), nil
			}
			return starlark.Bool(h.Flags.Has(want)), nil
		}), nil
	default:
		return nil, starlark.NoSuchAttrError(fmt.Sprintf("ip_header has no attribute %q", name))
	}
}

type tcpHeaderView struct {
	hdr *packet.TCPHeader
}

var (
	_ starlark.Value    = (*tcpHeaderView)(nil)
	_ starlark.HasAttrs = (*tcpHeaderView)(nil)
)

func (v *tcpHeaderView) String() string {
	return fmt.Sprintf("tcp_header(flags=%q, seq=%d, ack=%d)", v.hdr.Flags.String(), v.hdr.Seq, v.hdr.Ack)
}
func (v *tcpHeaderView) Type() string          { return "tcp_header" }
func (v *tcpHeaderView) Freeze()               {}
func (v *tcpHeaderView) Truth() starlark.Bool  { return starlark.True }
func (v *tcpHeaderView) Hash() (uint32, error) { return 0, fmt.Errorf("unhashable type: tcp_header") }

func (v *tcpHeaderView) AttrNames() []string {
	return []string{
		"ack", "checksum", "data_offset", "flags", "flags_str",
		"has_flag", "mss", "seq", "urgent", "window",
	}
}

func (v *tcpHeaderView) Attr(name string) (starlark.Value, error) {
	h := v.hdr
	switch name {
	case "seq":
		return starlark.MakeUint64(uint64(h.Seq)), nil
	case "ack":
		return starlark.MakeUint64(uint64(h.Ack)), nil
	case "window":
		return starlark.MakeInt(int(h.Window)), nil
	case "checksum":
		return starlark.MakeInt(int(h.Checksum)), nil
	case "urgent":
		return starlark.MakeInt(int(h.Urgent)), nil
	case "mss":
		return starlark.MakeInt(int(h.MSS)), nil
	case "data_offset":
		return starlark.MakeInt(int(h.DataOffset)), nil
	case "flags":
		return starlark.MakeInt(int(h.Flags)), nil
	case "flags_str":
		return starlark.String(h.Flags.String()), nil
	case "has_flag":
		return starlark.NewBuiltin("tcp_header.has_flag", func(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
			var expr string
			if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "flag", &expr); err != nil {
				return nil, err
			}
			want, err := packet.ParseTCPFlags(expr)
			if err != nil {
				return nil, err
			}
			if want == 0 {
				return starlark.Bool(h.Flags == 0), nil
			}
			return starlark.Bool(h.Flags.Has(want)), nil
		}), nil
	default:
		return nil, starlark.NoSuchAttrError(fmt.Sprintf("tcp_header has no attribute %q", name))
	}
}

type icmpHeaderView struct {
	hdr *packet.ICMPHeader
}

var (
	_ starlark.Value    = (*icmpHeaderView)(nil)
	_ starlark.HasAttrs = (*icmpHeaderView)(nil)
)

func (v *icmpHeaderView) String() string {
	return fmt.Sprintf("icmp_header(type=%d, code=%d)", v.hdr.Type, v.hdr.Code)
}
func (v *icmpHeaderView) Type() string          { return "icmp_header" }
func (v *icmpHeaderView) Freeze()               {}
func (v *icmpHeaderView) Truth() starlark.Bool  { return starlark.True }
func (v *icmpHeaderView) Hash() (uint32, error) { return 0, fmt.Errorf("unhashable type: icmp_header") }

func (v *icmpHeaderView) AttrNames() []string {
	return []string{"checksum", "code", "id", "seq", "type"}
}

func (v *icmpHeaderView) Attr(name string) (starlark.Value, error) {
	h := v.hdr
	switch name {
	case "type":
		return starlark.MakeInt(int(h.Type)), nil
	case "code":
		return starlark.MakeInt(int(h.Code)), nil
	case "checksum":
		return starlark.MakeInt(int(h.Checksum)), nil
	case "id":
		return starlark.MakeInt(int(h.ID)), nil
	case "seq":
		return starlark.MakeInt(int(h.Seq)), nil
	default:
		return nil, starlark.NoSuchAttrError(fmt.Sprintf("icmp_header has no attribute %q", name))
	}
}
