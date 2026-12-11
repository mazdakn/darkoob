// Package conv provides shared numeric conversion helpers used across darkoob
// packages (config, hooks, and transformers).
package conv

import (
	"fmt"
	"math"
)

// ToInt64 converts any signed or unsigned integer Go value to int64.
// Returns an error if val is not an integer type or overflows int64.
func ToInt64(val any) (int64, error) {
	switch v := val.(type) {
	case int:
		return int64(v), nil
	case int8:
		return int64(v), nil
	case int16:
		return int64(v), nil
	case int32:
		return int64(v), nil
	case int64:
		return v, nil
	case uint:
		if uint64(v) > math.MaxInt64 {
			return 0, fmt.Errorf("value %d overflows int64", v)
		}
		return int64(v), nil
	case uint8:
		return int64(v), nil
	case uint16:
		return int64(v), nil
	case uint32:
		return int64(v), nil
	case uint64:
		if v > math.MaxInt64 {
			return 0, fmt.Errorf("value %d overflows int64", v)
		}
		return int64(v), nil
	default:
		return 0, fmt.Errorf("expected integer, got %T", val)
	}
}

// ToInt converts an integer or integral float64 value to int.
func ToInt(val any) (int, error) {
	if f, ok := val.(float64); ok {
		if math.IsNaN(f) || math.IsInf(f, 0) || math.Trunc(f) != f {
			return 0, fmt.Errorf("must be an integer, got %v", f)
		}
		const maxIntPlusOne = float64(uint64(math.MaxInt) + 1)
		if f < float64(math.MinInt) || f >= maxIntPlusOne {
			return 0, fmt.Errorf("integer overflow: %v", f)
		}
		return int(f), nil
	}
	n, err := ToInt64(val)
	if err != nil {
		return 0, err
	}
	if n < math.MinInt || n > math.MaxInt {
		return 0, fmt.Errorf("integer overflow: %d", n)
	}
	return int(n), nil
}

// ToUint16 converts an integer Go value to uint16, validating [0, 65535].
func ToUint16(val any) (uint16, error) {
	n, err := ToInt64(val)
	if err != nil {
		return 0, err
	}
	if n < 0 || n > math.MaxUint16 {
		return 0, fmt.Errorf("value %d out of range [0, 65535]", n)
	}
	return uint16(n), nil
}

// ToUint32 converts an integer Go value to uint32, validating [0, MaxUint32].
func ToUint32(val any) (uint32, error) {
	n, err := ToInt64(val)
	if err != nil {
		return 0, err
	}
	if n < 0 || n > math.MaxUint32 {
		return 0, fmt.Errorf("value %d out of uint32 range", n)
	}
	return uint32(n), nil
}
