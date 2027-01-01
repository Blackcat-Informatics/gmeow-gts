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

// lastIndexType is the last frame type that an index may name at a registry version (P2-57, P2-62).
func lastIndexType(registry uint64) uint64 {
	switch registry {
	case 0, 1:
		return lastRegisteredFrame
	case 2:
		return sealedType
	default:
		return lastKnownFrameType
	}
}

// checkIndexPayload checks the grammar of an index payload. afterStop is true when an
// earlier frame of the segment stopped the fold: a frame type of the payload is then
// any positive integer in a registry version above the reader’s.
func checkIndexPayload(payload []byte, registry, reader uint64, structural, afterStop bool) *contentFailure {
	c := newPayloadCursor(payload)
	last := lastIndexType(min(registry, reader))
	frameType := func() {
		code := c.uintBetween(1, math.MaxUint64, UnregisteredValue)
		if code > last && c.reason == "" && (!afterStop || registry <= reader) {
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
		indexGraph(c, registry > reader, afterStop)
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

// indexGraph reads one graph entry of the directory: the graph name, [1] or [2, id].
// After a stop, a graph kind that the reader does not know is skipped whole.
func indexGraph(c *foldCursor, future, afterStop bool) {
	start := c.pos
	size := c.list()
	c.check(size != 0, WrongLength)
	tag := c.uintBetween(1, 2, UnregisteredValue)
	if tag > 2 && c.reason == UnregisteredValue {
		c.unknown = future
	}
	c.check(size == tag, WrongLength)
	if tag == 2 {
		c.uint()
	}
	if !c.unknown || !afterStop {
		return
	}
	c.reason, c.unknown, c.pos = "", false, start
	fields := c.list()
	c.uint()
	for field := uint64(1); field < fields && c.reason == ""; field++ {
		end, reason := itemEnd(c.data, c.pos)
		if reason != "" {
			c.reason, c.short = reason, reason == TornTail
			return
		}
		c.pos = end
	}
}

// indexFrame judges an index frame of the segment content: a payload that passes the
// grammar is folded unless the fold has stopped, and one that fails gives the frame a
// finding and an opaque reason.
func (b *resultBuild) indexFrame(ordinal, position int, decoded []byte, hasDecoded bool, registry uint64, structural, stopped bool, out *segmentContent, note func(OpaqueReason), findings *[]contentFinding) {
	if !hasDecoded {
		return
	}
	failure := checkIndexPayload(decoded, registry, b.registry, structural, stopped)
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
