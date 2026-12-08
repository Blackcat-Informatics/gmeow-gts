// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"errors"
	"slices"
	"sort"
)

// This file holds the byte-range layer of a read by range (P7 section 3.9, CHARGES):
// every range is charged before it is read, a range that has been read is kept and is
// not read or charged again, a failed read and a refused charge end the read, and a
// CBOR item is walked by its heads, one range for the first byte of a head and one for
// its argument.

// rangeStop is the error that ends a read by range with a reason: a failed read or a
// refusal by a capacity.
type rangeStop RangeReason

func (s rangeStop) Error() string {
	if RangeReason(s) == RangeCapacity {
		return "v2: a capacity refuses the next range"
	}
	return "v2: a read of a range fails"
}

const (
	stopCapacity = rangeStop(RangeCapacity)
	stopRead     = rangeStop(RangeRead)
)

var (
	// errUndelimited says that bytes cannot be delimited as an item, or that a walk
	// reaches the end of the input.
	errUndelimited = errors.New("v2: the bytes cannot be delimited")
	// errBeyond says that a head or a string declares more bytes than remain in the
	// bound of the item being read.
	errBeyond = errors.New("v2: the item declares more bytes than its range holds")
)

// keptRun is a run of bytes that the read has taken.
type keptRun struct {
	offset uint64
	data   []byte
}

// rangeReader reads a RangeSource for one answer.
type rangeReader struct {
	src      RangeSource
	length   uint64
	capacity ReadCapacity
	// total is the total decoded length charged so far (P7 section 3.9, CHARGES).
	total uint64
	kept  []keptRun
	// bound is the end of the range inside which every read is made: the length of the
	// input, or the end of the item that the offsets item gives for the item being read.
	bound uint64
}

func newRangeReader(src RangeSource, capacity ReadCapacity) *rangeReader {
	return &rangeReader{src: src, length: src.Len(), capacity: capacity, bound: src.Len()}
}

// charge debits n bytes against decoded_bytes_per_read.
func (r *rangeReader) charge(n uint64) error {
	if n > r.capacity.DecodedBytesPerRead || r.total > r.capacity.DecodedBytesPerRead-n {
		return stopCapacity
	}
	r.total += n
	return nil
}

// take returns the n bytes at offset, charging and reading the part of them that has not
// been read. A range outside the bound of the item gives errBeyond and no charge.
func (r *rangeReader) take(offset, n uint64) ([]byte, error) {
	if n == 0 {
		return nil, nil
	}
	if offset >= r.bound || n > r.bound-offset {
		return nil, errBeyond
	}
	for _, gap := range r.gaps(offset, offset+n) {
		if err := r.charge(gap[1] - gap[0]); err != nil {
			return nil, err
		}
		data, err := r.src.ReadRange(gap[0], gap[1]-gap[0])
		if err != nil || uint64(len(data)) != gap[1]-gap[0] {
			return nil, stopRead
		}
		r.keep(gap[0], data)
	}
	return r.view(offset, n), nil
}

// gaps lists the parts of [from, to) that no kept run covers, in order.
func (r *rangeReader) gaps(from, to uint64) [][2]uint64 {
	var out [][2]uint64
	at := from
	first := sort.Search(len(r.kept), func(i int) bool { return r.kept[i].offset+uint64(len(r.kept[i].data)) > from })
	for _, run := range r.kept[first:] {
		if run.offset >= to {
			break
		}
		if run.offset > at {
			out = append(out, [2]uint64{at, run.offset})
		}
		at = max(at, run.offset+uint64(len(run.data)))
	}
	if at < to {
		out = append(out, [2]uint64{at, to})
	}
	return out
}

// keep inserts a run of bytes that has been read.
func (r *rangeReader) keep(offset uint64, data []byte) {
	at := sort.Search(len(r.kept), func(i int) bool { return r.kept[i].offset > offset })
	r.kept = slices.Insert(r.kept, at, keptRun{offset, data})
}

// view returns the n bytes at offset, all of which have been kept.
func (r *rangeReader) view(offset, n uint64) []byte {
	first := sort.Search(len(r.kept), func(i int) bool { return r.kept[i].offset+uint64(len(r.kept[i].data)) > offset })
	if run := r.kept[first]; run.offset <= offset && offset+n <= run.offset+uint64(len(run.data)) {
		return run.data[offset-run.offset : offset-run.offset+n]
	}
	out := make([]byte, 0, n)
	for _, run := range r.kept[first:] {
		if uint64(len(out)) == n {
			break
		}
		from := max(offset+uint64(len(out)), run.offset) - run.offset
		to := min(offset+n-run.offset, uint64(len(run.data)))
		out = append(out, run.data[from:to]...)
	}
	return out
}

// viewFilled returns the n bytes at offset with a zero byte in place of each byte that
// has not been read, for a judgement that depends on the shape of the bytes and not on
// the content of the strings that were skipped.
func (r *rangeReader) viewFilled(offset, n uint64) []byte {
	out := make([]byte, n)
	for _, run := range r.kept {
		from, to := max(offset, run.offset), min(offset+n, run.offset+uint64(len(run.data)))
		if from < to {
			copy(out[from-offset:], run.data[from-run.offset:to-run.offset])
		}
	}
	return out
}

// rhead is a CBOR head read at an offset: end is the offset after its argument.
type rhead struct {
	major      byte
	value      uint64
	indefinite bool
	shortest   bool
	at, end    uint64
}

// head reads the CBOR head at offset: its first byte as one range and, when it has
// one, its argument as a second range.
func (r *rangeReader) head(offset uint64) (rhead, error) {
	first, err := r.take(offset, 1)
	if err != nil {
		return rhead{}, err
	}
	buf := []byte{first[0]}
	if info := first[0] & 31; info >= 24 && info <= 27 {
		arg, err := r.take(offset+1, 1<<(info-24))
		if err != nil {
			return rhead{}, err
		}
		buf = append(buf, arg...)
	}
	h, reason := readHead(buf, 0)
	if reason != "" {
		return rhead{}, errUndelimited
	}
	return rhead{h.major, h.value, h.indefinite, h.shortest, offset, offset + uint64(len(buf))}, nil
}

// walkFrame is a container that a walk has opened.
type walkFrame struct {
	major      byte
	remaining  uint64
	indefinite bool
	needsValue bool
	next       uint64
}

// walk walks the item at offset by its heads and returns its end. The content of a
// byte or text string is skipped by its declared length unless readString says that the
// walk reads it; path holds the index of the string among the children of each open
// container, outermost first, and at and length the place of its content. The ranges are those of CHARGES: the heads, and the
// content of the strings that are read, each as one range, in order.
func (r *rangeReader) walk(offset uint64, readString func(path []uint64, at, length uint64) bool) (uint64, error) {
	open := []walkFrame{{remaining: 1}}
	path := func() []uint64 {
		out := make([]uint64, 0, len(open)-1)
		for _, f := range open[1:] {
			out = append(out, f.next-1)
		}
		return out
	}
	for len(open) != 0 {
		parent := &open[len(open)-1]
		if !parent.indefinite && parent.remaining == 0 {
			open = open[:len(open)-1]
			continue
		}
		h, err := r.head(offset)
		if err != nil {
			return 0, err
		}
		if h.major == 7 && h.indefinite {
			// The break byte 0xff closes an indefinite container.
			if !parent.indefinite || parent.needsValue {
				return 0, errUndelimited
			}
			open = open[:len(open)-1]
			offset = h.end
			continue
		}
		if parent.indefinite && (parent.major == 2 || parent.major == 3) && (h.major != parent.major || h.indefinite) {
			return 0, errUndelimited
		}
		offset = h.end
		if parent.major == 5 {
			parent.needsValue = !parent.needsValue
		}
		if !parent.indefinite && !parent.needsValue {
			parent.remaining--
		}
		parent.next++
		switch {
		case h.indefinite:
			open = append(open, walkFrame{major: h.major, indefinite: true})
		case h.major == 2 || h.major == 3:
			if h.value > r.bound || offset > r.bound-h.value {
				return 0, errBeyond
			}
			if readString != nil && readString(path(), offset, h.value) {
				if _, err := r.take(offset, h.value); err != nil {
					return 0, err
				}
			}
			offset += h.value
		case h.major == 4 || h.major == 5:
			open = append(open, walkFrame{major: h.major, remaining: h.value})
		case h.major == 6:
			open = append(open, walkFrame{remaining: 1})
		}
	}
	return offset, nil
}
