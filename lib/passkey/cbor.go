// Package passkey implements a pure-Go WebAuthn signing core supporting
// ES256 (ECDSA P-256) and Ed25519 with fmt="none" attestation and strict
// rpId-to-origin validation. It has zero external production dependencies.
package passkey

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"sort"
)

// ErrInvalidCBOR reports malformed, truncated, non-canonical, or unsupported CBOR.
var ErrInvalidCBOR = errors.New("passkey: invalid CBOR")

// maxCBORItems bounds decoded array/map lengths to prevent memory exhaustion.
const maxCBORItems = 256

// maxCBORDepth bounds nested decoding depth.
const maxCBORDepth = 8

// maxCBORBytes bounds a single decoded byte/text string.
const maxCBORBytes = 64 << 10

type cborEntry struct {
	keyBytes []byte
	valBytes []byte
}

func appendCBORHead(dst []byte, major byte, n uint64) []byte {
	mt := major << 5
	switch {
	case n < 24:
		return append(dst, mt|byte(n))
	case n <= math.MaxUint8:
		return append(dst, mt|24, byte(n))
	case n <= math.MaxUint16:
		return binary.BigEndian.AppendUint16(append(dst, mt|25), uint16(n))
	case n <= math.MaxUint32:
		return binary.BigEndian.AppendUint32(append(dst, mt|26), uint32(n))
	default:
		return binary.BigEndian.AppendUint64(append(dst, mt|27), n)
	}
}

func appendCBORUint(dst []byte, n uint64) []byte {
	return appendCBORHead(dst, 0, n)
}

func appendCBORInt(dst []byte, n int64) []byte {
	if n >= 0 {
		return appendCBORHead(dst, 0, uint64(n))
	}
	return appendCBORHead(dst, 1, uint64(-1-n))
}

func appendCBORBytes(dst []byte, b []byte) []byte {
	dst = appendCBORHead(dst, 2, uint64(len(b)))
	return append(dst, b...)
}

func appendCBORText(dst []byte, s string) []byte {
	dst = appendCBORHead(dst, 3, uint64(len(s)))
	return append(dst, s...)
}

// appendCBORMap encodes entries in RFC 8949 / CTAP2 deterministic canonical
// order: shorter encoded key first, then bytewise lexicographical.
func appendCBORMap(dst []byte, entries []cborEntry) []byte {
	sorted := make([]cborEntry, len(entries))
	copy(sorted, entries)
	sort.Slice(sorted, func(i, j int) bool {
		if len(sorted[i].keyBytes) != len(sorted[j].keyBytes) {
			return len(sorted[i].keyBytes) < len(sorted[j].keyBytes)
		}
		return bytes.Compare(sorted[i].keyBytes, sorted[j].keyBytes) < 0
	})
	dst = appendCBORHead(dst, 5, uint64(len(sorted)))
	for _, e := range sorted {
		dst = append(dst, e.keyBytes...)
		dst = append(dst, e.valBytes...)
	}
	return dst
}

// encodeCBORCanonical encodes a minimal Go value tree into deterministic CBOR.
// Supported types: int, int64, uint64, []byte, string, bool, nil,
// map[int]any, map[string]any, []any.
func encodeCBORCanonical(v any) ([]byte, error) {
	return appendCBORValue(nil, v)
}

func appendCBORValue(dst []byte, v any) ([]byte, error) {
	switch x := v.(type) {
	case nil:
		return append(dst, 0xf6), nil
	case bool:
		if x {
			return append(dst, 0xf5), nil
		}
		return append(dst, 0xf4), nil
	case int:
		return appendCBORInt(dst, int64(x)), nil
	case int64:
		return appendCBORInt(dst, x), nil
	case uint64:
		return appendCBORUint(dst, x), nil
	case []byte:
		return appendCBORBytes(dst, x), nil
	case string:
		return appendCBORText(dst, x), nil
	case map[int]any:
		entries := make([]cborEntry, 0, len(x))
		for k, val := range x {
			vb, err := appendCBORValue(nil, val)
			if err != nil {
				return nil, err
			}
			entries = append(entries, cborEntry{
				keyBytes: appendCBORInt(nil, int64(k)),
				valBytes: vb,
			})
		}
		return appendCBORMap(dst, entries), nil
	case map[string]any:
		entries := make([]cborEntry, 0, len(x))
		for k, val := range x {
			vb, err := appendCBORValue(nil, val)
			if err != nil {
				return nil, err
			}
			entries = append(entries, cborEntry{
				keyBytes: appendCBORText(nil, k),
				valBytes: vb,
			})
		}
		return appendCBORMap(dst, entries), nil
	case []any:
		dst = appendCBORHead(dst, 4, uint64(len(x)))
		for _, elem := range x {
			var err error
			dst, err = appendCBORValue(dst, elem)
			if err != nil {
				return nil, err
			}
		}
		return dst, nil
	default:
		return nil, ErrInvalidCBOR
	}
}

// decodeCBOR decodes a single CBOR item and rejects trailing bytes,
// indefinite-length items, non-canonical integer widths, and duplicate map keys.
func decodeCBOR(data []byte) (any, error) {
	if len(data) == 0 {
		return nil, ErrInvalidCBOR
	}
	dec := cborDecoder{data: data}
	v, err := dec.readItem(0)
	if err != nil {
		return nil, err
	}
	if dec.pos != len(dec.data) {
		return nil, ErrInvalidCBOR
	}
	return v, nil
}

type cborDecoder struct {
	data []byte
	pos  int
}

func (d *cborDecoder) readArg(ai byte) (uint64, error) {
	switch {
	case ai < 24:
		return uint64(ai), nil
	case ai == 24:
		if d.pos+1 > len(d.data) {
			return 0, ErrInvalidCBOR
		}
		n := uint64(d.data[d.pos])
		d.pos++
		if n < 24 {
			return 0, ErrInvalidCBOR
		}
		return n, nil
	case ai == 25:
		if d.pos+2 > len(d.data) {
			return 0, ErrInvalidCBOR
		}
		n := uint64(binary.BigEndian.Uint16(d.data[d.pos : d.pos+2]))
		d.pos += 2
		if n <= math.MaxUint8 {
			return 0, ErrInvalidCBOR
		}
		return n, nil
	case ai == 26:
		if d.pos+4 > len(d.data) {
			return 0, ErrInvalidCBOR
		}
		n := uint64(binary.BigEndian.Uint32(d.data[d.pos : d.pos+4]))
		d.pos += 4
		if n <= math.MaxUint16 {
			return 0, ErrInvalidCBOR
		}
		return n, nil
	case ai == 27:
		if d.pos+8 > len(d.data) {
			return 0, ErrInvalidCBOR
		}
		n := binary.BigEndian.Uint64(d.data[d.pos : d.pos+8])
		d.pos += 8
		if n <= math.MaxUint32 {
			return 0, ErrInvalidCBOR
		}
		return n, nil
	default:
		// Indefinite length (31) and reserved values (28-30) are rejected.
		return 0, ErrInvalidCBOR
	}
}

func (d *cborDecoder) readItem(depth int) (any, error) {
	if depth > maxCBORDepth || d.pos >= len(d.data) {
		return nil, ErrInvalidCBOR
	}
	b := d.data[d.pos]
	d.pos++
	major := b >> 5
	ai := b & 0x1f

	switch major {
	case 0: // unsigned integer
		n, err := d.readArg(ai)
		if err != nil {
			return nil, err
		}
		if n > math.MaxInt64 {
			return n, nil
		}
		return int64(n), nil
	case 1: // negative integer
		n, err := d.readArg(ai)
		if err != nil || n > math.MaxInt64 {
			return nil, ErrInvalidCBOR
		}
		return int64(-1) - int64(n), nil
	case 2: // byte string
		n, err := d.readArg(ai)
		if err != nil || n > maxCBORBytes || n > uint64(len(d.data)-d.pos) {
			return nil, ErrInvalidCBOR
		}
		out := make([]byte, n)
		copy(out, d.data[d.pos:d.pos+int(n)])
		d.pos += int(n)
		return out, nil
	case 3: // text string
		n, err := d.readArg(ai)
		if err != nil || n > maxCBORBytes || n > uint64(len(d.data)-d.pos) {
			return nil, ErrInvalidCBOR
		}
		out := string(d.data[d.pos : d.pos+int(n)])
		d.pos += int(n)
		return out, nil
	case 4: // array
		n, err := d.readArg(ai)
		if err != nil || n > maxCBORItems {
			return nil, ErrInvalidCBOR
		}
		out := make([]any, 0, int(n))
		for range n {
			elem, err := d.readItem(depth + 1)
			if err != nil {
				return nil, err
			}
			out = append(out, elem)
		}
		return out, nil
	case 5: // map
		n, err := d.readArg(ai)
		if err != nil || n > maxCBORItems {
			return nil, ErrInvalidCBOR
		}
		out := make(map[any]any, int(n))
		seenRaw := make(map[string]struct{}, int(n))
		for range n {
			keyStart := d.pos
			k, err := d.readItem(depth + 1)
			if err != nil {
				return nil, err
			}
			rawKey := string(d.data[keyStart:d.pos])
			if _, dup := seenRaw[rawKey]; dup {
				return nil, ErrInvalidCBOR
			}
			seenRaw[rawKey] = struct{}{}
			switch k.(type) {
			case int64, uint64, string, bool:
			default:
				return nil, ErrInvalidCBOR
			}
			val, err := d.readItem(depth + 1)
			if err != nil {
				return nil, err
			}
			out[k] = val
		}
		return out, nil
	case 7: // simple values
		switch ai {
		case 20:
			return false, nil
		case 21:
			return true, nil
		case 22:
			return nil, nil
		default:
			return nil, ErrInvalidCBOR
		}
	default:
		return nil, ErrInvalidCBOR
	}
}
