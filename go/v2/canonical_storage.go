// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"encoding/binary"

	"github.com/zeebo/blake3"
)

// This file ports python/src/gts/v2/canonical_storage.py, parity_write.py and the
// storage choice of _zstd.py: the storage level of the canonical check (P7 section 4.4),
// which compares every stored form of a segment with the canonical bytes of steps 13 to
// 15 of 4.3.

const (
	storageSpanLength  = 1 << 22
	storageDataShards  = 64
	storageParityShard = 4
)

var noSignatures = []byte{0x80}

// The reference encoder of P7 section 4.4 is libzstd 1.5.7 at level 12 with window log 26
// on x86-64 (zstd_reference_cgo.go); a read that holds it states the storage level. The
// storage choice (P7 section 4.2): a payload below compressionFloor octets is stored
// plain; a larger payload is stored compressed when the encoder's frame has the
// prescribed header and saves at least 16 octets, and plain otherwise.
const compressionFloor = 64

// canonicalStoredFrame writes one frame with the storage choice for its decoded payload.
func canonicalStoredFrame(fields [][]byte, decoded, signatures []byte, encode storageEncoder) ([]byte, error) {
	out := []byte{0x8b, 0x02}
	for _, field := range fields[:6] {
		out = append(out, field...)
	}
	compressed, err := compressedPayload(decoded, encode)
	if err != nil {
		return nil, err
	}
	if compressed != nil {
		sum := blake3.NewDeriveKey("gts2 stored")
		_, _ = sum.Write([]byte{0x81, 0x01})
		_, _ = sum.Write(compressed)
		out = append(out, 0x83, 0x02, 0x01)
		out = appendByteString(out, sum.Sum(nil)[:16])
		out = appendByteString(out, compressed)
	} else {
		out = append(out, 0x81, 0x01)
		out = appendByteString(out, decoded)
	}
	out = append(out, fields[8]...)
	return append(out, signatures...), nil
}

// compressedPayload is the compressed form that the storage choice admits for a decoded
// payload, or nil when it stores the payload plain.
func compressedPayload(decoded []byte, encode storageEncoder) ([]byte, error) {
	if encode == nil || len(decoded) < compressionFloor {
		return nil, nil
	}
	encoded, err := encode(decoded)
	if err != nil {
		return nil, err
	}
	if len(encoded)+16 < len(decoded) && bytes.HasPrefix(encoded, zstdHeader(uint64(len(decoded)))) {
		return encoded, nil
	}
	return nil, nil
}

// storageShardLength is the length of a shard of a span (P5 section 6.4).
func storageShardLength(n int) int {
	if n >= 262144 {
		return 4096
	}
	z := 64
	for z < (n+63)/64 {
		z *= 2
	}
	return z
}

func storageShardDigest(shard []byte) []byte {
	digest := hash("gts2 shard", shard)
	return digest[:16]
}

// parityFrame is the plain parity frame of the span [first, first+len(span)) of the
// stream of the segment whose opener identifier is opener, anchored at anchor (P5
// section 6; python parity_write._encode_span).
func parityFrame(span []byte, first uint64, opener, anchor Digest) []byte {
	z := storageShardLength(len(span))
	shards := (len(span) + z - 1) / z
	depth := (shards + storageDataShards - 1) / storageDataShards
	dataShard := func(g int) []byte {
		shard := make([]byte, z)
		if g < shards {
			copy(shard, span[g*z:min((g+1)*z, len(span))])
		}
		return shard
	}
	dataDigests := make([][]byte, shards)
	for g := range dataDigests {
		dataDigests[g] = storageShardDigest(dataShard(g))
	}
	var parity []byte
	var parityDigests [][]byte
	for s := range depth {
		rows := make([][]byte, storageParityShard)
		for i := range rows {
			rows[i] = make([]byte, z)
		}
		for j := range storageDataShards {
			shard := dataShard(s + j*depth)
			for i := range rows {
				scaled := gfScale(shard, gfCoefficient(i, j))
				xorInto(rows[i], scaled)
			}
		}
		for _, row := range rows {
			parity = append(parity, row...)
			parityDigests = append(parityDigests, storageShardDigest(row))
		}
	}
	list := func(entries [][]byte) []byte {
		out := arrayHead(uint64(len(entries)))
		for _, entry := range entries {
			out = appendByteString(out, entry)
		}
		return out
	}
	table := append(arrayHead(3), appendByteString(nil, opener[:])...)
	table = append(table, list(dataDigests)...)
	table = append(table, list(parityDigests)...)
	tableDigest := hash("gts2 parity table", table)
	payload := append(arrayHead(3), list(dataDigests)...)
	payload = append(payload, list(parityDigests)...)
	payload = appendByteString(payload, parity)
	content := appendHead(arrayHead(5), 0, 1)
	content = appendHead(content, 0, first)
	content = appendHead(content, 0, first+uint64(len(span)))
	content = appendByteString(content, anchor[:])
	content = appendByteString(content, tableDigest[:])

	identity := appendHead(nil, 0, parityType)
	identity = append(identity, boolByte(false), boolByte(true))
	identity = append(identity, content...)
	identity = appendHead(identity, 0, uint64(len(payload)))
	payloadID := hash("gts2 payload", payload)
	identity = appendByteString(identity, payloadID[:])
	id := frameID(anchor, identity)
	out := append([]byte{0x8b, 0x02}, identity...)
	out = append(out, 0x81, 0x01)
	out = appendByteString(out, payload)
	out = appendByteString(out, id[:])
	return append(out, noSignatures...)
}

// placeParity returns the stored items with the parity frames of P5 placed over them and
// the new position of the closing index (python parity_write._place_parity).
func placeParity(items [][]byte, anchors []Digest, opener Digest, closing int) ([][]byte, int) {
	result := [][]byte{items[0]}
	pending := append([]byte(nil), items[0]...)
	var first uint64
	index := -1
	shortWritten := false
	for position := 1; position < len(items); position++ {
		item := items[position]
		if position == closing {
			index = len(result)
		}
		result = append(result, item)
		if shortWritten {
			continue
		}
		for offset := 0; offset < len(item); {
			end := min(len(item), offset+storageSpanLength-len(pending))
			pending = append(pending, item[offset:end]...)
			offset = end
			if len(pending) == storageSpanLength {
				result = append(result, parityFrame(pending, first, opener, anchors[position]))
				first += storageSpanLength
				pending = pending[:0]
			}
		}
		if position == closing && len(pending) != 0 {
			result = append(result, parityFrame(pending, first, opener, anchors[position]))
			pending = pending[:0]
			shortWritten = true
		}
	}
	return result, index
}

// storageLevel reports whether every stored form of segment ordinal equals its canonical
// bytes (P7 section 4.4): each frame's storage and payload, the parity frames, the offsets
// item and the locator. The last commit frame keeps its stored signatures and every other
// frame has an empty list. A frame whose payload is not verified has no decoded payload
// to encode, so the level does not hold. The reader holds the reference encoder.
func (b *resultBuild) storageLevel(ordinal int) (bool, error) {
	canonical, err := b.storageBytes(ordinal)
	if err != nil || canonical == nil {
		return false, err
	}
	s := b.wire.Segments[ordinal]
	last := s.Items[len(s.Items)-1]
	return bytes.Equal(b.wire.data[s.Items[0].Offset:last.End], canonical), nil
}

// storageBytes is the canonical bytes of the segment, or nil when it has none.
func (b *resultBuild) storageBytes(ordinal int) ([]byte, error) {
	s := b.wire.Segments[ordinal]
	if len(s.Items) == 0 || s.Items[0].Kind != HeaderItem || s.Opener.ID == nil {
		return nil, nil
	}
	lastCommit := -1
	for position, item := range s.Items {
		if frame := item.Frame; frame != nil && envelopeHolds(frame) && b.kindOfFrame(item) == commitType {
			lastCommit = position
		}
	}
	data := b.wire.data
	items := [][]byte{data[s.Items[0].Offset:s.Items[0].End]}
	anchors := []Digest{{}}
	closing := -1
	for position := 1; position < len(s.Items); position++ {
		item := s.Items[position]
		switch item.Kind {
		case OffsetsItem, LocatorItem:
			continue
		case FrameItem:
		default:
			return nil, nil
		}
		frame := item.Frame
		if frame == nil || !envelopeHolds(frame) {
			return nil, nil
		}
		if b.kindOfFrame(item) == parityType {
			continue
		}
		if frame.Payload.State != Verified || frame.Payload.Decoded == nil {
			return nil, nil
		}
		if b.kindOfFrame(item) == indexType {
			closing = len(items)
		}
		values := itemValues{remaining: data[item.Offset:item.End][2:]}
		fields := make([][]byte, 0, 10)
		for len(values.remaining) != 0 {
			fields = append(fields, values.next())
		}
		if len(fields) != 10 {
			return nil, nil
		}
		signatures := noSignatures
		if position == lastCommit {
			signatures = fields[9]
		}
		encoded, err := canonicalStoredFrame(fields, frame.Payload.Decoded, signatures, b.encoder)
		if err != nil {
			return nil, err
		}
		items = append(items, encoded)
		anchor := frame.EffectiveID
		if frame.StoredID != nil {
			anchor = frame.StoredID
		}
		if anchor == nil {
			return nil, nil
		}
		anchors = append(anchors, *anchor)
	}
	if closing < 0 {
		return nil, nil
	}
	placed, index := placeParity(items, anchors, *s.Opener.ID, closing)
	if index < 0 {
		return nil, nil
	}
	return assembleFile(placed, index), nil
}

// assembleFile appends the offsets item and the locator (step 15) to the placed items, the
// locator reaching back to the item at index, and returns the bytes of the file.
func assembleFile(placed [][]byte, index int) []byte {
	offsets := appendHead(arrayHead(2), 0, 4)
	offsets = append(offsets, arrayHead(uint64(len(placed)))...)
	for _, item := range placed {
		offsets = appendHead(offsets, 0, uint64(len(item)))
	}
	distance := uint64(len(offsets))
	for _, item := range placed[index:] {
		distance += uint64(len(item))
	}
	locator := binary.BigEndian.AppendUint64([]byte{0x82, 0x03, 0x1b}, distance)
	return bytes.Join(append(placed, offsets, locator), nil)
}
