// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"math"
	"slices"

	"github.com/zeebo/blake3"
)

// The framer already judges wire structure. byteBody strips its original heads
// from a byte string, including the chunks of an indefinite string for the
// stored check and the stored identifier. Determinism is judged separately.
type byteBody struct {
	head                      partialHead
	first                     head
	started, chunks, finished bool
	left, length              uint64
}

func (b *byteBody) feed(data []byte, visit func([]byte)) {
	for len(data) != 0 && !b.finished {
		if b.left != 0 {
			n := int(min(b.left, uint64(len(data))))
			visit(data[:n])
			data = data[n:]
			b.left -= uint64(n)
			b.length += uint64(n)
			if b.left == 0 && !b.chunks {
				b.finished = true
			}
			continue
		}
		n, h, reason := b.head.read(data)
		data = data[n:]
		if reason != "" {
			return
		}
		if !b.started {
			b.started, b.first = true, h
			if h.major != 2 {
				b.finished = true
				return
			}
			if h.indefinite {
				b.chunks = true
				continue
			}
		} else if h.major == 7 { // the break ending an indefinite string
			b.finished = true
			return
		}
		b.left = h.value
		if b.left == 0 && !b.chunks {
			b.finished = true
		}
	}
}

func (b *byteBody) typed() Reason {
	if b.first.major <= 4 && !b.first.shortest {
		return NotDeterministic
	}
	if b.first.major != 2 {
		return WrongType
	}
	return ""
}

// keepPrefix reserves only bytes that have arrived, up to the stated ceiling.
func keepPrefix(out, part []byte, limit uint64) []byte {
	length := uint64(len(out))
	n := min(uint64(len(part)), limit-length)
	if n == 0 {
		return out
	}
	needed := length + n
	if needed > uint64(cap(out)) {
		size := min(uint64(math.MaxInt), limit, max(needed, uint64(cap(out))*2+1))
		next := make([]byte, len(out), int(size))
		copy(next, out)
		out = next
	}
	return append(out, part[:n]...)
}

type computedID struct {
	predecessor, id Digest
}

type forwardHash struct {
	predecessor Digest
	hash        *blake3.Hasher
}

type frameCapture struct {
	capacity, segment, reader uint64
	fields                    frameFields
	check                     frameReasons
	small                     []byte
	size                      uint64
	shape                     contentShape
	framingShape              *contentShape // The shape for registry version 1 where it differs.
	largeSignatures           *signatureList
	payload, identifier       byteBody
	id                        Digest
	hashes                    []forwardHash
	stored                    *blake3.Hasher
}

func newFrameCapture(capacity, segment, reader uint64, predecessors [3]*Digest) *frameCapture {
	c := &frameCapture{capacity: capacity, segment: segment, reader: reader}
	for _, p := range predecessors {
		if p == nil || slices.ContainsFunc(c.hashes, func(h forwardHash) bool { return h.predecessor == *p }) {
			continue
		}
		h := blake3.NewDeriveKey("gts2 frame")
		_, _ = h.Write([]byte{0x87, 0x58, 0x20})
		_, _ = h.Write(p[:])
		c.hashes = append(c.hashes, forwardHash{*p, h})
	}
	return c
}

// feed receives a fragment of one of the ten fields after the frame kind.
func (c *frameCapture) feed(piece forwardPiece) {
	part, data := piece.part, piece.bytes
	if c.size == 0 {
		switch part {
		case contentPart:
			c.shape = shapeFor(c.fields.Type, c.reader)
			if versionedShape(c.fields.Type, c.reader) {
				framing := shapeOf(c.fields.Type)
				c.framingShape = &framing
			}
		case storagePart:
			c.shape = shapeOf(0)
		}
	}
	if part <= digestPart {
		for _, state := range c.hashes {
			_, _ = state.hash.Write(data)
		}
	}
	previous := c.size
	c.size += uint64(len(data))
	switch part {
	case contentPart:
		c.shape.feed(data)
		if c.framingShape != nil {
			c.framingShape.feed(data)
		}
		// The largest structural index content has an array head,
		// a nine-byte count and a 32-byte head with two length bytes.
		c.small = keepPrefix(c.small, data, max(44, c.capacity))
	case storagePart:
		c.shape.feed(data)
		c.small = keepPrefix(c.small, data, 64)
	case signaturesPart:
		if c.size <= c.capacity {
			c.small = keepPrefix(c.small, data, c.capacity)
		} else {
			if c.largeSignatures == nil {
				c.largeSignatures = &signatureList{newer: c.segment > 1}
				c.largeSignatures.feed(c.small)
				c.small = nil
			}
			c.largeSignatures.feed(data)
		}
	case payloadPart:
		c.payload.feed(data, func(body []byte) {
			c.fields.storedPayload = keepPrefix(c.fields.storedPayload, body, c.capacity)
			if c.stored != nil {
				_, _ = c.stored.Write(body)
			}
		})
	case identifierPart:
		c.identifier.feed(data, func(body []byte) {
			if offset := c.identifier.length; offset < 32 {
				copy(c.id[offset:], body)
			}
		})
	default:
		c.small = keepPrefix(c.small, data, 64)
	}
	if !piece.fieldDone {
		return
	}
	c.finishField(part, previous == 0 && len(data) == 1 && data[0] == 0x80)
	c.small = nil
	c.size = 0
}

func (c *frameCapture) finishField(part wirePart, emptyList bool) {
	f, r := &c.fields, &c.check
	switch part {
	case frameTypePart:
		f.Type, r.kind = uintValue(c.small)
		f.typeKnown = r.kind == ""
		if !f.typeKnown {
			f.Type = 0
		}
	case criticalPart:
		f.Critical, r.critical = boolValue(c.small)
	case transparentPart:
		f.Transparent, r.transparent = boolValue(c.small)
		f.flagsKnown = r.critical == "" && r.transparent == ""
	case contentPart:
		r.content = c.shape.verdict()
		r.framingContent = r.content
		if c.framingShape != nil {
			r.framingContent = c.framingShape.verdict()
		}
		f.contentSize = c.size
		if c.size <= c.capacity || (f.Type == structuralIndexType || f.Type == stringIndexType) && min(c.segment, c.reader) >= 3 {
			f.Content = c.small
		}
		if f.Type == sealedType {
			head, reason := typedHead(c.small, 4)
			if reason == "" && head.value != 0 {
				index, reason := uintValue(c.small[head.end:])
				if reason == "" {
					f.wireKeyIndex = &index
				}
			}
		}
	case lengthPart:
		f.DecodedLength, r.length = uintValue(c.small)
	case digestPart:
		f.payloadDigest, r.digest = byteValue(c.small, 32)
		if f.wellTyped = r.identity(r.content) == ""; r.identity(r.framingContent) == "" {
			for _, state := range c.hashes {
				var sum Digest
				state.hash.Sum(sum[:0])
				f.ids = append(f.ids, computedID{state.predecessor, sum})
			}
		}
	case storagePart:
		f.storage, r.storage = storagePrefix(c.small, c.segment > 1, c.reader >= 3)
		if r.storage == "" && f.storage.tag > 2 && !f.storage.reference {
			r.storage = c.shape.verdict()
		}
		r.framingStorage = f.storage.framingReason(r.storage, c.shape.verdict(), c.segment > 1)
		f.storedPlain = r.storage == "" && f.storage.tag == 1
		if f.storage.check != nil {
			c.stored = blake3.NewDeriveKey("gts2 stored")
			_, _ = c.stored.Write([]byte{0x81})
			_, _ = c.stored.Write(f.storage.encodedCodec)
		}
	case payloadPart:
		r.payload, f.storedSize = c.payload.typed(), c.payload.length
		if r.payload != "" || f.storedSize > c.capacity {
			f.storedPayload = nil
		}
		if c.stored != nil && c.payload.first.major == 2 {
			sum := c.stored.Sum(nil)
			matches := bytes.Equal(sum[:16], f.storage.check)
			f.StoredMatches = &matches
		}
	case identifierPart:
		r.id = c.identifier.typed()
		if c.identifier.first.major == 2 && c.identifier.length == 32 {
			id := c.id
			f.StoredID = &id
		} else if r.id == "" {
			r.id = WrongLength
		}
	case signaturesPart:
		f.signaturesSize = c.size
		list := c.largeSignatures
		if list == nil {
			list = &signatureList{newer: c.segment > 1}
			f.records = list.decode(c.small, !f.Transparent)
		}
		r.signatures = list.verdict()
		f.completeEnvelope(c.segment, c.reader, !emptyList, list.sawUnassigned, *r)
		if f.contentSize > c.capacity {
			f.Content = nil
		}
	}
}
