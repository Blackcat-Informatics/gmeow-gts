// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"math/bits"
)

// This file reads the parity frame of geometry 1 (P5 sections 6.2 to 6.4): the layout
// of its shards, the content that states its span and the table of shard digests that
// its payload holds (python/src/gts/v2/parity.py).

const (
	paritySpanBytes  = 4194304
	parityDataColumn = 64
	parityRows       = 4
)

// parityPattern is the bytes that open every parity frame of geometry 1 whatever its
// content: an array of eleven, the item kind frame, the frame type 16, the critical
// flag false and the transparent flag true.
var parityPattern = []byte{0x8b, 0x02, 0x10, 0xf4, 0xf5}

// parityLayout is the layout of the shards of a span: the number of data shards, of
// parity shards and the length of one shard (P5 section 6.2).
type parityLayout struct {
	dataShards, parityShards, shardLength int
}

// layoutOf is the layout of a span of length bytes, 1 to the span length.
func layoutOf(length int) parityLayout {
	shardLength := max(64, min(4096, 1<<bits.Len(uint((length-1)/64))))
	dataShards := (length + shardLength - 1) / shardLength
	return parityLayout{dataShards, parityRows * ((dataShards + parityDataColumn - 1) / parityDataColumn), shardLength}
}

func (l parityLayout) parityBytes() int { return l.parityShards * l.shardLength }

// headSize is the length of the shortest head of an unsigned value.
func headSize(value int) int {
	switch {
	case value < 24:
		return 1
	case value < 256:
		return 2
	case value < 65536:
		return 3
	}
	return 5
}

// payloadLength is the length of the payload of a frame with this layout.
func (l parityLayout) payloadLength() int {
	return 1 + headSize(l.dataShards) + 17*l.dataShards + headSize(l.parityShards) + 17*l.parityShards +
		headSize(l.parityBytes()) + l.parityBytes()
}

// cborCursor reads definite items in their shortest form, and refuses any other.
type cborCursor struct {
	data []byte
	at   int
	bad  bool
}

// head reads a head of the major type in its shortest form.
func (c *cborCursor) head(major byte) uint64 {
	h, reason := readHead(c.data, c.at)
	if c.bad || reason != "" || h.major != major || h.indefinite || !h.shortest {
		c.bad = true
		return 0
	}
	c.at = h.end
	return h.value
}

func (c *cborCursor) record(count uint64) {
	if c.head(4) != count {
		c.bad = true
	}
}

func (c *cborCursor) uint() uint64 { return c.head(0) }

// bytes reads a byte string of length n (n < 0: any length).
func (c *cborCursor) bytes(n int) []byte {
	length := c.head(2)
	if c.bad || (n >= 0 && length != uint64(n)) || length > uint64(len(c.data)-c.at) {
		c.bad = true
		return nil
	}
	out := c.data[c.at : c.at+int(length)]
	c.at += int(length)
	return out
}

// parityFrameContent is the content of a parity frame: [geometry, first, end, anchor, table].
type parityFrameContent struct {
	geometry, first, end uint64
	anchor               Digest
	table                [32]byte
}

// readParityContent reads the content record that starts at c.at.
func readParityContent(c *cborCursor) (parityFrameContent, bool) {
	var content parityFrameContent
	c.record(5)
	content.geometry, content.first, content.end = c.uint(), c.uint(), c.uint()
	copy(content.anchor[:], c.bytes(32))
	copy(content.table[:], c.bytes(32))
	return content, !c.bad
}

// validTable reports whether the payload of a parity frame is the table of shard
// digests and the parity shards of the layout, and whether its digest is the table
// digest that the content states (P5 section 6.4).
func validTable(payload []byte, layout parityLayout, opener Digest, table [32]byte) bool {
	c := cborCursor{data: payload}
	c.record(3)
	firstList := c.at
	for _, count := range [...]int{layout.dataShards, layout.parityShards} {
		c.record(uint64(count))
		for range count {
			c.bytes(16)
		}
	}
	lastList := c.at
	c.bytes(layout.parityBytes())
	if c.bad || c.at != len(payload) {
		return false
	}
	digest := hash("gts2 parity table", []byte{0x83, 0x58, 0x20}, opener[:], payload[firstList:lastList])
	return bytes.Equal(digest[:], table[:])
}

// parityShardDigest is the 16 byte digest of a shard.
func parityShardDigest(shard []byte) []byte {
	digest := hash("gts2 shard", shard)
	return digest[:16]
}
