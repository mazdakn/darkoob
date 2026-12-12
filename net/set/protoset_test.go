package set

import (
	"testing"

	"github.com/mazdakn/darkoob/net/proto"
)

func TestProtoSetAdd(t *testing.T) {
	ps := NewProtoSet()

	err := ps.Add(proto.TCP)
	if err != nil {
		t.Fatalf("ps.Add(TCP) unexpected error: %v", err)
	}
	if !ps.Match(proto.TCP) {
		t.Errorf("expected match for TCP")
	}
	if ps.Match(proto.UDP) {
		t.Errorf("expected no match for UDP")
	}
}

func TestProtoSetAddInvalid(t *testing.T) {
	ps := NewProtoSet()
	if err := ps.Add("not-a-protocol"); err == nil {
		t.Fatal("ps.Add(not-a-protocol) expected error, got nil")
	}
	if err := ps.Add(3.14); err == nil {
		t.Fatal("ps.Add(3.14) expected error, got nil")
	}
}

func TestProtoSetMatch(t *testing.T) {
	ps := NewProtoSet()

	if ps.Match(proto.TCP) {
		t.Errorf("expected no match on empty set")
	}

	err := ps.Add(proto.TCP)
	if err != nil {
		t.Fatalf("ps.Add(TCP) unexpected error: %v", err)
	}
	if !ps.Match(proto.TCP) {
		t.Errorf("expected match for TCP")
	}
	if ps.Match(proto.UDP) {
		t.Errorf("expected no match for UDP")
	}
}

func TestProtoSetStringOneProto(t *testing.T) {
	ps := NewProtoSet()
	err := ps.Add(proto.TCP)
	if err != nil {
		t.Fatalf("ps.Add(TCP) unexpected error: %v", err)
	}
	if got := ps.String(); got != "tcp" {
		t.Errorf("ps.String() = %q; want tcp", got)
	}
}

func TestProtoSetStringMultipleProtos(t *testing.T) {
	ps := NewProtoSet()
	err := ps.Add(proto.UDP)
	if err != nil {
		t.Fatalf("ps.Add(UDP) unexpected error: %v", err)
	}
	err = ps.Add(proto.TCP)
	if err != nil {
		t.Fatalf("ps.Add(TCP) unexpected error: %v", err)
	}
	if got := ps.String(); got != "{tcp,udp}" {
		t.Errorf("ps.String() = %q; want {tcp,udp}", got)
	}
}
