// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "github.com/zeebo/blake3"

// metadataCapture checks the header, offsets and locator grammar as the
// physical walker receives each head. An unknown hash may give a perfectly
// typed header an arbitrarily long lineage digest. Its body has no use once
// the hash algorithm is unavailable.
type metadataCapture struct {
	head   partialHead
	phase  metaPhase
	kind   Kind
	opener Opener
	reason Reason // The violation for a reader of registry version 1, which ends the walk.
	// refused is the earlier violation that only this reader finds, and refusedAt the
	// fields read before it.
	refused   Reason
	refusedAt Opener
	lengths   []uint64
	reader    uint64
	match     bool
	ordinal   int
	left      uint64
	store     int
	lineage   Digest
	option    uint64
	selector  metaPhase
	sum       *blake3.Hasher
	distance  uint64
}

type metaPhase uint8

const (
	metaOuter metaPhase = iota
	metaKind
	metaGeneration
	metaRegistry
	metaAlgorithm
	metaProfile
	metaCanonical
	metaLineage
	metaTag
	metaOptionValue
	metaPrevious
	metaOrdinal
	metaOffsets
	metaLength
	metaDistance
	metaDone
)

func (m *metadataCapture) feed(data []byte) {
	if m.phase == metaDone || m.reason != "" {
		return
	}
	// A non-frame with a valid header starts 87 01. Retaining the
	// first head until its kind arrives costs one octet in this case.
	if m.sum != nil {
		_, _ = m.sum.Write(data)
	}
	for len(data) > 0 && m.reason == "" && m.phase != metaDone {
		if m.left != 0 {
			n := int(min(uint64(len(data)), m.left))
			if m.store > 0 {
				m.store -= copy(m.lineage[len(m.lineage)-m.store:], data[:n])
			}
			m.left -= uint64(n)
			data = data[n:]
			continue
		}
		n, h, reason := m.head.read(data)
		data = data[n:]
		if reason == TornTail {
			return
		}
		if reason != "" {
			m.reason = reason
			return
		}
		if m.phase == metaKind && m.kind == HeaderItem && h.major == 0 && h.value == 1 && h.shortest {
			m.sum = blake3.NewDeriveKey("gts2 header")
			_, _ = m.sum.Write([]byte{0x87, 1})
			_, _ = m.sum.Write(data)
		}
		m.reason = m.take(h)
	}
}

// take receives one complete head. The item walker independently establishes
// boundaries for erroneous values and for indefinite arrays.
func (m *metadataCapture) take(h head) Reason {
	if m.phase == metaOuter {
		switch {
		case h.major == 4 && h.shortest && h.value == 7:
			m.kind = HeaderItem
		case h.major == 4 && h.shortest && h.value == 2:
			m.kind = OpaqueItem
		default:
			m.phase = metaDone
			return ""
		}
		m.phase = metaKind
		return ""
	}
	if m.phase != metaDistance && h.major <= 4 && !h.shortest {
		return NotDeterministic
	}
	uintField := func() bool { return h.major == 0 }
	switch m.phase {
	case metaKind:
		if !uintField() {
			return WrongType
		}
		switch {
		case m.kind == HeaderItem && h.value == 1:
			m.phase = metaGeneration
		case m.kind == OpaqueItem && h.value == 4:
			m.kind, m.phase = OffsetsItem, metaOffsets
		case m.kind == OpaqueItem && h.value == 3:
			m.kind, m.phase = LocatorItem, metaDistance
		case m.kind == OpaqueItem && h.value == 6:
			m.kind, m.phase = SnapshotLocatorItem, metaDistance
		default:
			m.kind, m.phase = OpaqueItem, metaDone
		}
	case metaGeneration:
		if !uintField() {
			return WrongType
		}
		if h.value != 2 {
			return OutOfRange
		}
		m.phase = metaRegistry
	case metaRegistry:
		if !uintField() {
			return WrongType
		}
		if h.value == 0 {
			return OutOfRange
		}
		m.opener.Registry = h.value
		m.phase = metaAlgorithm
	case metaAlgorithm:
		if !uintField() {
			return WrongType
		}
		if reason := m.enumeration(h.value); reason != "" {
			return reason
		}
		m.opener.HashAlgorithm = h.value
		if h.value != 1 {
			m.sum = nil
		}
		m.phase = metaProfile
	case metaProfile, metaCanonical, metaLineage:
		if h.major != 4 {
			return WrongType
		}
		if h.value == 0 {
			return WrongLength
		}
		m.selector, m.option, m.phase = m.phase, h.value, metaTag
	case metaTag:
		if !uintField() {
			return WrongType
		}
		if h.value != 1 && h.value != 2 {
			return UnregisteredValue
		}
		if h.value != m.option {
			return WrongLength
		}
		if h.value == 1 {
			m.nextOption()
		} else {
			m.phase = metaOptionValue
		}
	case metaOptionValue:
		if m.selector == metaLineage {
			if h.major != 4 {
				return WrongType
			}
			if h.value != 2 {
				return WrongLength
			}
			m.phase = metaPrevious
		} else {
			if !uintField() {
				return WrongType
			}
			if m.selector == metaProfile {
				if h.value == 0 {
					return UnregisteredValue
				}
				m.opener.Profile = h.value
			} else {
				if reason := m.enumeration(h.value); reason != "" {
					return reason
				}
				m.opener.Canonical = h.value
			}
			m.nextOption()
		}
	case metaPrevious:
		if h.major != 2 {
			return WrongType
		}
		if m.opener.HashAlgorithm == 1 && h.value != 32 {
			return WrongLength
		}
		if h.value == 32 {
			m.store = 32
		}
		m.left, m.phase = h.value, metaOrdinal
	case metaOrdinal:
		if !uintField() {
			return WrongType
		}
		if h.value == 0 {
			return OutOfRange
		}
		m.opener.Lineage = &Lineage{Ordinal: h.value}
		if m.opener.HashAlgorithm == 1 {
			m.opener.Lineage.PreviousHead = m.lineage[:]
		}
		m.phase = metaDone
	case metaOffsets:
		if h.major != 4 {
			return WrongType
		}
		m.match = h.value == uint64(len(m.lengths))
		m.phase = metaLength
	case metaLength:
		if !uintField() {
			return WrongType
		}
		if m.match && (m.ordinal >= len(m.lengths) || m.lengths[m.ordinal] != h.value) {
			m.match = false
		}
		m.ordinal++
	case metaDistance:
		if !uintField() {
			if h.major <= 4 && !h.shortest {
				return NotDeterministic
			}
			return WrongType
		}
		if m.head.bytes[0] != 0x1b {
			return NotDeterministic
		}
		m.distance, m.phase = h.value, metaDone
	}
	return ""
}

// enumeration judges a hash algorithm or a canonical form, whose one code of registry
// version 1 is 1 (P1 section 2.7). It returns the reason of a reader of that version and
// keeps the refusal that only this reader makes.
func (m *metadataCapture) enumeration(code uint64) Reason {
	switch {
	case code == 0 || code != 1 && !newerSegment(m.opener.Registry, 1):
		return UnregisteredValue
	case code != 1 && m.refused == "" && !newerSegment(m.opener.Registry, m.reader):
		m.refused, m.refusedAt = UnregisteredValue, m.opener
	}
	return ""
}

func (m *metadataCapture) nextOption() {
	switch m.selector {
	case metaProfile:
		m.phase = metaCanonical
	case metaCanonical:
		m.phase = metaLineage
	case metaLineage:
		m.phase = metaDone
	}
}

func (m *metadataCapture) header() (Opener, Reason) {
	var id *Digest
	if m.reason == "" && m.sum != nil {
		id = new(Digest)
		m.sum.Sum(id[:0])
	}
	o, reason := m.opener, m.reason
	if m.refused != "" {
		o, reason = m.refusedAt, m.refused
	} else {
		o.ID = id
	}
	o.opens, o.framing = m.reason == "", id
	return o, reason
}

// Only the final offsets item and the locator immediately following it can
// still change placement, and a snapshot locator at position 3 until another
// item follows it. A later item replaces their earlier claim or grammar finding
// with the P1-17 finding at the original position and withdraws a publication.
type forwardClosing struct {
	offsets, locator, snapshot          *closingPosition
	sawOffsets, sawLocator, sawSnapshot bool
	// evidence holds the opener and the items at positions 1 and 2 for the close
	// check of P1 section 2.6a; kept holds the complete bytes of the items received
	// for it, by offset, because an item can be observed after the one that follows it.
	evidence publicationClose
	kept     map[int][]byte
	// distance is the distance of the last snapshot locator whose grammar held.
	distance uint64
}

type closingPosition struct {
	position, start, end int
}

// keep retains the complete bytes of an item while the segment can still be a
// publication close, which occupies at most closeLimit bytes before its locator.
func (c *forwardClosing) keep(o *wireObservation) {
	if len(c.evidence.items) < 2 && o.keptWhole() && o.end-uint64(c.evidence.start) <= closeLimit {
		if c.kept == nil {
			c.kept = map[int][]byte{}
		}
		c.kept[int(o.start)] = append([]byte(nil), o.prefix...)
	}
}

func (c *forwardClosing) observe(item Item, position int, batch *forwardBatch) Item {
	displace := func(old *closingPosition) {
		note := at(FindingMalformedValue, ReasonUnorderedOrRepeated, old.position, old.start, old.end, 4)
		batch.events = append(batch.events, forwardEvent{note: &note, replaceClosing: true})
	}
	if c.offsets != nil && (item.Kind != LocatorItem || c.sawLocator) {
		displace(c.offsets)
		c.offsets = nil
	}
	if c.locator != nil {
		displace(c.locator)
		c.locator = nil
	}
	if c.snapshot != nil {
		displace(c.snapshot)
		batch.events = append(batch.events, forwardEvent{publish: true})
		c.snapshot = nil
	}
	if position == 1 || position == 2 {
		c.evidence.add(item, c.kept[item.Offset])
	}
	switch item.Kind {
	case OffsetsItem:
		if c.sawOffsets || c.sawLocator || c.sawSnapshot {
			item.Reason, item.ClosingClaimFailure = UnorderedOrRepeated, ""
		} else {
			c.offsets = &closingPosition{position, item.Offset, item.End}
		}
		c.sawOffsets = true
	case LocatorItem:
		if c.sawLocator || c.sawSnapshot {
			item.Reason, item.ClosingClaimFailure = UnorderedOrRepeated, ""
		} else {
			c.locator = &closingPosition{position, item.Offset, item.End}
		}
		c.sawLocator = true
	case SnapshotLocatorItem:
		if position != 3 || c.sawOffsets || c.sawLocator || c.sawSnapshot {
			item.Reason, item.ClosingClaimFailure = UnorderedOrRepeated, ""
		} else {
			if item.Reason == "" {
				var pin *Digest
				item.ClosingClaimFailure, pin = c.evidence.claim(item.Offset, c.distance)
				if pin != nil {
					batch.events = append(batch.events, forwardEvent{publish: true, publication: pin})
				}
			}
			c.snapshot = &closingPosition{position, item.Offset, item.End}
		}
		c.sawSnapshot = true
	}
	return item
}
