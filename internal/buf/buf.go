// SPDX-FileCopyrightText: 2026 Agus Ibrahim
// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: Apache-2.0

// Package buf provides length-prefixed slice utilities used throughout the
// APK Signing Block format. Java apksig calls these via ByteBuffer; we reuse a
// stateful Reader for the same effect.
package buf

import (
	"encoding/binary"
	"fmt"
)

// Reader walks a little-endian byte slice, consuming length-prefixed regions.
type Reader struct {
	Buf []byte
	Off int
}

// New returns a Reader at the start of b.
func New(b []byte) *Reader { return &Reader{Buf: b} }

// Remaining returns the number of bytes that are left to read.
func (r *Reader) Remaining() int { return len(r.Buf) - r.Off }

// U32 reads a little-endian uint32.
func (r *Reader) U32() (uint32, error) {
	if r.Off+4 > len(r.Buf) {
		return 0, fmt.Errorf("u32 underflow at %d", r.Off)
	}
	v := binary.LittleEndian.Uint32(r.Buf[r.Off : r.Off+4])
	r.Off += 4
	return v, nil
}

// LengthPrefixedSlice returns a sub-Reader of length read from a uint32 prefix.
func (r *Reader) LengthPrefixedSlice() (*Reader, error) {
	n, err := r.U32()
	if err != nil {
		return nil, err
	}
	if int(n) > r.Remaining() {
		return nil, fmt.Errorf("length-prefixed slice overflow: want %d have %d", n, r.Remaining())
	}
	sub := r.Buf[r.Off : r.Off+int(n)]
	r.Off += int(n)
	return &Reader{Buf: sub}, nil
}

// LengthPrefixedBytes reads a uint32 length and returns the raw bytes.
func (r *Reader) LengthPrefixedBytes() ([]byte, error) {
	sub, err := r.LengthPrefixedSlice()
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(sub.Buf))
	copy(out, sub.Buf)
	return out, nil
}
