// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package labelling

import (
	"math"
	"math/bits"
)

// MaxUnits is the largest unsigned 64-bit value: the largest charge, credit and
// work limit.
const MaxUnits = math.MaxUint64

// wide is a non-negative quantity that records whether it exceeds 2^64-1. Every
// sum and product of a charge is computed in it, so a charge above the 64-bit
// range is detected exactly instead of wrapping.
type wide struct {
	v    uint64
	over bool
}

func wv(v uint64) wide { return wide{v: v} }

func wi(n int) wide { return wide{v: uint64(n)} }

func (a wide) add(b wide) wide {
	if a.over || b.over {
		return wide{over: true}
	}
	sum, carry := bits.Add64(a.v, b.v, 0)
	if carry != 0 {
		return wide{over: true}
	}
	return wide{v: sum}
}

func (a wide) mul(b wide) wide {
	if a.over || b.over {
		// A zero factor still gives zero.
		if (!a.over && a.v == 0) || (!b.over && b.v == 0) {
			return wide{}
		}
		return wide{over: true}
	}
	hi, lo := bits.Mul64(a.v, b.v)
	if hi != 0 {
		return wide{over: true}
	}
	return wide{v: lo}
}

// sat returns the value saturated at 2^64-1.
func (a wide) sat() uint64 {
	if a.over {
		return MaxUnits
	}
	return a.v
}

func (a wide) isZero() bool { return !a.over && a.v == 0 }

// blocksW returns ceil(a / 8). A value above 2^64-1 stays above the range: sizes
// that large name more bytes than any input holds.
func (a wide) blocksW() wide {
	if a.over {
		return a
	}
	return wide{v: blocks(a.v)}
}

// Blocks returns ceil(length / 8): the number of 8-byte blocks of a logical size.
func Blocks(length uint64) uint64 { return blocks(length) }

func blocks(length uint64) uint64 {
	n := length / 8
	if length%8 != 0 {
		n++
	}
	return n
}

// Rounds returns R(items): ceil(log2 items) for items >= 2 and 0 below, the
// number of rounds of a merge sort of that many items (L1 8.6, THE SORT BOUND).
func Rounds(items uint64) uint64 { return rounds(items) }

func rounds(items uint64) uint64 {
	if items < 2 {
		return 0
	}
	return uint64(bits.Len64(items - 1))
}

// sortAcc accumulates the charge of one merge sort: R(k) times the sum of
// (1 + ceil(size / 8)) over the k items.
type sortAcc struct {
	count uint64
	total wide
}

func (s *sortAcc) add(size wide) {
	s.count++
	s.total = s.total.add(wv(1).add(size.blocksW()))
}

func (s *sortAcc) charge() wide { return wv(rounds(s.count)).mul(s.total) }

// SortCharge returns the charge of one merge sort of items of the given logical
// sizes (L1 8.6, THE SORT BOUND): R(k) * sum(1 + ceil(size / 8)). The second
// result is false when the charge exceeds 2^64-1; the debit then fails.
func SortCharge(sizes []uint64) (uint64, bool) {
	var acc sortAcc
	for _, size := range sizes {
		acc.add(wv(size))
	}
	c := acc.charge()
	return c.v, !c.over
}

// uint64BE appends the eight big-endian bytes of v.
func uint64BE(dst []byte, v uint64) []byte {
	return append(dst, byte(v>>56), byte(v>>48), byte(v>>40), byte(v>>32), byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}
