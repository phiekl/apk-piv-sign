// SPDX-FileCopyrightText: 2026 Agus Ibrahim
// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: Apache-2.0

// Package datasource provides a random-access view over APK bytes.
package datasource

import (
	"errors"
	"fmt"
	"io"
)

// DataSource is a random-access, sliceable view of APK bytes.
type DataSource interface {
	Size() int64
	ReadAt(p []byte, off int64) (int, error)
	Slice(off, length int64) DataSource
}

// Bytes is an in-memory DataSource.
type Bytes struct {
	b   []byte
	off int64
	n   int64
}

// NewBytes returns a DataSource of b, which it does not copy.
func NewBytes(b []byte) *Bytes { return &Bytes{b: b, off: 0, n: int64(len(b))} }

// Size returns the number of bytes in the view.
func (s *Bytes) Size() int64 { return s.n }

// ReadAt implements io.ReaderAt with offsets from the start of the view.
func (s *Bytes) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || off > s.n {
		return 0, fmt.Errorf("datasource: read off=%d out of bounds (size=%d)", off, s.n)
	}
	avail := s.n - off
	if int64(len(p)) > avail {
		n := copy(p, s.b[s.off+off:s.off+s.n])
		return n, io.EOF
	}
	n := copy(p, s.b[s.off+off:s.off+off+int64(len(p))])
	return n, nil
}

// Slice returns a view of part of s. It panics if the range is out of bounds.
func (s *Bytes) Slice(off, length int64) DataSource {
	if off < 0 || length < 0 || off+length > s.n {
		panic(fmt.Sprintf("datasource: slice out of range off=%d len=%d size=%d", off, length, s.n))
	}
	return &Bytes{b: s.b, off: s.off + off, n: length}
}

// Copy writes the whole of ds to w and returns the number of bytes written.
func Copy(w io.Writer, ds DataSource) (int64, error) {
	return io.Copy(w, io.NewSectionReader(ds, 0, ds.Size()))
}

// ReadAll loads the entire DataSource into a byte slice.
func ReadAll(ds DataSource) ([]byte, error) {
	if ds.Size() > (1 << 31) {
		return nil, errors.New("datasource: too large to read all")
	}
	buf := make([]byte, ds.Size())
	_, err := ds.ReadAt(buf, 0)
	if err != nil && err != io.EOF {
		return nil, err
	}
	return buf, nil
}
