// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"errors"
	"fmt"
)

// RangeSource is a byte string that a read by range reads in ranges (P7 section 3.9).
// A holder implements it over a file, a store or a network resource; the reads of one
// answer are reads of one byte string.
type RangeSource interface {
	// Len is the length of the byte string.
	Len() uint64
	// ReadRange returns the length bytes at offset, which lie inside the byte string.
	// A read that fails returns an error and no byte.
	ReadRange(offset, length uint64) ([]byte, error)
}

// ErrRangeRead is the error that a source returns for a range that it cannot read.
var ErrRangeRead = errors.New("v2: the range cannot be read")

// ByteRanges is a RangeSource over a byte slice that records the ranges read, in
// order, as [offset, length] pairs, and that fails the reads that overlap the bytes
// of a failed read.
type ByteRanges struct {
	data   []byte
	failed *ReadFailure
	// Ranges holds the ranges read so far, in order.
	Ranges [][2]uint64
}

// NewByteRanges returns the source over data. A non-nil failure makes every read that
// overlaps the bytes it names fail with ErrRangeRead.
func NewByteRanges(data []byte, failure *ReadFailure) *ByteRanges {
	return &ByteRanges{data: data, failed: failure}
}

// Len returns the length of the byte slice.
func (b *ByteRanges) Len() uint64 { return uint64(len(b.data)) }

// ReadRange records the range and returns a view of the bytes at it. The view borrows
// the slice.
func (b *ByteRanges) ReadRange(offset, length uint64) ([]byte, error) {
	b.Ranges = append(b.Ranges, [2]uint64{offset, length})
	if offset > uint64(len(b.data)) || length > uint64(len(b.data))-offset {
		return nil, fmt.Errorf("%w: [%d, %d] is outside the %d bytes", ErrRangeRead, offset, length, len(b.data))
	}
	if f := b.failed; f != nil && f.Length != 0 && offset < f.Offset+f.Length && f.Offset < offset+length {
		return nil, fmt.Errorf("%w: [%d, %d] overlaps the failed read [%d, %d]", ErrRangeRead, offset, length, f.Offset, f.Length)
	}
	return b.data[offset : offset+length], nil
}
