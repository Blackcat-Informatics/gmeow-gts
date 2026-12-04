// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"encoding/binary"
	"sync"

	"github.com/zeebo/blake3"
)

// This file ports python/src/gts/v2/chunker.py, the canonical chunker of P4 section 2.

const (
	chunkWindow = 64
	chunkMin    = 1 << 14
	chunkScale  = 1 << 16
	chunkMax    = 1 << 18
	chunkStrict = 1 << 46
	chunkLoose  = 1 << 50
)

var (
	gearOnce  sync.Once
	gearTable [256]uint64
)

// gear is the table of 256 values that the BLAKE3 key derivation of the context
// "gts2 gear table" gives as its first 2048 output bytes, read as big-endian words.
func gear() *[256]uint64 {
	gearOnce.Do(func() {
		var raw [2048]byte
		_, _ = blake3.NewDeriveKey("gts2 gear table").Digest().Read(raw[:])
		for index := range gearTable {
			gearTable[index] = binary.BigEndian.Uint64(raw[8*index:])
		}
	})
	return &gearTable
}

// chunksOf splits data into its non-empty canonical chunks, as spans of data.
func chunksOf(data []byte) [][]byte {
	table := gear()
	var out [][]byte
	start := 0
	for len(data)-start > chunkMin {
		first := start + chunkMin - 1
		limit := min(start+chunkMax, len(data))
		var fingerprint uint64
		for position := first - chunkWindow + 1; position < first; position++ {
			fingerprint = fingerprint<<1 + table[data[position]]
		}
		end := limit
		for position := first; position < limit; position++ {
			fingerprint = fingerprint<<1 + table[data[position]]
			end = position + 1
			if end == limit {
				break
			}
			threshold := uint64(chunkLoose)
			if end-start < chunkScale {
				threshold = chunkStrict
			}
			if fingerprint < threshold {
				break
			}
		}
		out = append(out, data[start:end])
		start = end
	}
	if start < len(data) {
		out = append(out, data[start:])
	}
	return out
}
