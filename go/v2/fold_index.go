// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "math"

// This file ports the grammar check of an index payload (python/src/gts/v2/index.py,
// check_index_payload; P5): the frame-type runs, the graph directory, the statistics,
// the range root, the content digest and the pack members. The claims of an index
// against the fold are judged elsewhere; the fold needs only the grammar to give the
// frame its opaque reason and findings.

const indexRecord = 6
const structuralRecord = 4

func indexArity(structural bool) uint64 {
	if structural {
		return structuralRecord
	}
	return indexRecord
}

func lastIndexType(registry uint64) uint64 {
	switch registry {
	case 0, 1:
		return lastRegisteredFrame
	case 2:
		return sealedType
	default:
		return 24
	}
}

// checkIndexPayload checks the grammar of an index payload, whether or not an earlier
// frame of the segment stopped the fold (P5 section 4.3).
func checkIndexPayload(payload []byte, registry, reader uint64, structural bool) *contentFailure {
	c := newPayloadCursor(payload)
	last := lastIndexType(min(registry, reader))
	frameType := func() {
		code := c.uintBetween(1, math.MaxUint64, UnregisteredValue)
		if code > last && c.reason == "" {
			if reason, decided := unknownCode(registry, reader, frameTypeSince(code)); decided {
				c.reason = reason
			} else {
				c.reason, c.unknown = UnregisteredValue, true
			}
		}
	}
	c.record(indexArity(structural))
	runs := c.list()
	for index := uint64(0); index < runs && c.reason == ""; index++ {
		c.record(2)
		frameType()
		c.uint()
	}
	graphs := c.list()
	for index := uint64(0); index < graphs && c.reason == ""; index++ {
		c.record(2)
		readRowGraph(c, registry > reader)
		ranges := c.list()
		for r := uint64(0); r < ranges && c.reason == ""; r++ {
			c.record(4)
			frameType()
			c.uint()
			c.uint()
			c.uint()
		}
	}
	if !structural {
		c.record(4)
		c.uint()
		c.uint()
		c.uint()
		predicates := c.list()
		for index := uint64(0); index < predicates && c.reason == ""; index++ {
			c.record(2)
			c.uint()
			c.uint()
		}
	}
	c.bytesOf(32)
	if !structural {
		c.option(func() { c.bytesOf(32) })
	}
	members := c.list()
	for index := uint64(0); index < members && c.reason == ""; index++ {
		c.record(3)
		c.bytesOf(32)
		c.uint()
		c.uint()
	}
	return c.done()
}

// indexFrame judges an index frame of the segment content: a payload that passes the
// grammar is folded unless the fold has stopped, and one that fails gives the frame a
// finding and an opaque reason.
func (b *resultBuild) indexFrame(ordinal, position int, decoded []byte, hasDecoded bool, registry uint64, structural, stopped bool, out *segmentContent, note func(OpaqueReason), findings *[]contentFinding) {
	if !hasDecoded {
		return
	}
	failure := checkIndexPayload(decoded, registry, b.registry, structural)
	switch {
	case failure == nil:
		if !stopped {
			delete(out.opaque, position)
		}
		return
	case failure.unknown:
		if !stopped {
			*findings = append(*findings, b.frameFinding(ordinal, position, FindingUnknownEnumerationValue, ReasonUnknownFrameType))
		}
		note(OpaqueUnknownFrameType)
	default:
		b.recordContentError(failure, ordinal, position, findings)
		note(failure.opaqueReason())
	}
	if out.firstIneligible < 0 {
		out.firstIneligible = position
	}
}
