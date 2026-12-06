package conv_test

import (
	"math"
	"testing"

	"github.com/mazdakn/darkoob/internal/conv"
)

func TestToInt64(t *testing.T) {
	cases := []struct {
		in   any
		want int64
	}{
		{int(-5), -5},
		{int8(8), 8},
		{int16(-16), -16},
		{int32(32), 32},
		{int64(64), 64},
		{uint(7), 7},
		{uint8(8), 8},
		{uint16(16), 16},
		{uint32(32), 32},
		{uint64(64), 64},
	}
	for _, tc := range cases {
		got, err := conv.ToInt64(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("ToInt64(%T(%v)) = (%d, %v); want (%d, nil)", tc.in, tc.in, got, err, tc.want)
		}
	}

	for _, bad := range []any{"12", 1.5, uint64(math.MaxUint64), uint(math.MaxUint)} {
		if _, err := conv.ToInt64(bad); err == nil {
			t.Errorf("ToInt64(%T(%v)) expected error, got nil", bad, bad)
		}
	}
}

func TestToIntUint16Uint32(t *testing.T) {
	if got, err := conv.ToInt(float64(42)); err != nil || got != 42 {
		t.Fatalf("ToInt(42.0) = (%d, %v); want (42, nil)", got, err)
	}
	if _, err := conv.ToInt(3.14); err == nil {
		t.Error("ToInt(3.14) expected error, got nil")
	}

	if got, err := conv.ToUint16(65535); err != nil || got != 65535 {
		t.Fatalf("ToUint16(65535) = (%d, %v); want (65535, nil)", got, err)
	}
	if _, err := conv.ToUint16(-1); err == nil {
		t.Error("ToUint16(-1) expected error, got nil")
	}
	if _, err := conv.ToUint16(65536); err == nil {
		t.Error("ToUint16(65536) expected error, got nil")
	}

	if got, err := conv.ToUint32(uint64(math.MaxUint32)); err != nil || got != math.MaxUint32 {
		t.Fatalf("ToUint32(MaxUint32) = (%d, %v); want (%d, nil)", got, err, uint32(math.MaxUint32))
	}
	if _, err := conv.ToUint32(-1); err == nil {
		t.Error("ToUint32(-1) expected error, got nil")
	}
	if _, err := conv.ToUint32(int64(math.MaxUint32) + 1); err == nil {
		t.Error("ToUint32(MaxUint32+1) expected error, got nil")
	}
}
