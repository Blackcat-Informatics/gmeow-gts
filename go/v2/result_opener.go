// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"math/bits"
)

// This file fills the opener of a segment result and the header fields that stand
// beside it (P7 section 1.2, `segment_result`: ordinal, offset, length, opener,
// header_identifier, registry_version, hash_algorithm, profile). It ports
// python/src/gts/v2/segment_result.py (`opener_outcome`, `_opener`, `_past`,
// `_PastCount`) for the access whole.

// headerOutcome is the outcome of the opener of a segment (P1 section 2.4).
type headerOutcome int

const (
	openerReadable headerOutcome = iota
	openerUnreadable
	openerLinksUnavailable
)

func (s Segment) headerOutcome() headerOutcome {
	switch {
	case s.Items[0].Reason != "":
		return openerUnreadable
	case s.Opener.ID == nil:
		return openerLinksUnavailable
	}
	return openerReadable
}

// pastCount keeps the bytes hashed for the past checks apart from every total of
// the read (P7 section 1.2, THE PAST COUNT): the charge of an item is the number of
// bytes of its range that the range of no earlier checked item with the same first
// byte holds.
type pastCount struct {
	limit     uint64
	total     uint64
	reach     map[uint64]uint64
	exhausted bool
}

func newPastCount(limit uint64) pastCount {
	return pastCount{limit: limit, reach: make(map[uint64]uint64)}
}

// admit charges the range [start, place) and reports false, for this item and every
// later one, once the charge would bring the count above its limit.
func (p *pastCount) admit(start, place uint64) bool {
	if p.exhausted {
		return false
	}
	covered := max(p.reach[start], start)
	charge := place - min(covered, place)
	if charge > p.limit-p.total {
		p.exhausted = true
		return false
	}
	p.total += charge
	p.reach[start] = max(covered, place)
	return true
}

// opener fills the opener of segment index.
func (b *resultBuild) opener(index int) OpenerResult {
	s := b.wire.Segments[index]
	item := s.Items[0]
	if item.Kind != ResyncItem {
		return OpenerResult{Tag: OpenerTagHeader}
	}
	reached := ReachWalked
	if s.Scanned {
		reached = ReachScanned
	}
	opener := OpenerResult{Tag: OpenerTagResync, Reached: reached, Past: PastAbsent}
	if s.headerOutcome() == openerUnreadable || s.Opener.Resync == nil {
		// No past and no mark of an item that breaks its grammar is judged; the item
		// is displaced unless its `offset` field was read and equals its place.
		stated, read := b.statedResyncOffset(item)
		opener.Displaced = !read || stated != uint64(item.Offset)
		return opener
	}
	opener.Displaced = s.Opener.Resync.Displaced
	opener.Past = b.pastState(s)
	opener.MarksIgnored = marksIgnored(s.Opener.Resync, b.registry)
	return opener
}

// statedResyncOffset reads the `offset` field of a resync item that breaks its grammar,
// when the grammar before that field held and the field is a uint in its one form
// (P7 section 1.2, `opener`).
func (b *resultBuild) statedResyncOffset(item Item) (uint64, bool) {
	body := b.wire.data[item.Offset:item.End]
	values, reason := array(body, 11)
	if reason != "" {
		return 0, false
	}
	if kind, reason := uintValue(values.next()); reason != "" || kind != 5 {
		return 0, false
	}
	if generation, reason := uintValue(values.next()); reason != "" || generation != 2 {
		return 0, false
	}
	if marker, reason := byteValue(values.next(), -1); reason != "" || !bytes.Equal(marker, resyncMarker[:]) {
		return 0, false
	}
	var opener Opener
	if _, reason := readOpenerMetadata(&opener, &values, len(body), true, b.registry); reason != "" {
		return 0, false
	}
	if len(body)-len(values.remaining) >= resyncMax {
		return 0, false
	}
	offset, reason := uintValue(values.next())
	return offset, reason == ""
}

// pastState is the check of the bytes before a resync item against its `past` field
// (P7 section 1.2, `opener.past`) for the access whole.
func (b *resultBuild) pastState(s Segment) PastState {
	resync := s.Opener.Resync
	if resync.Past == nil {
		return PastAbsent
	}
	place := uint64(s.Items[0].Offset)
	if s.headerOutcome() == openerLinksUnavailable || place < resync.Offset {
		return PastNotChecked
	}
	start := place - resync.Offset
	if !b.past.admit(start, place) {
		return PastNotChecked
	}
	if digest := hash("gts2 unit", b.wire.data[start:place]); bytes.Equal(digest[:], resync.Past) {
		return PastMatches
	}
	return PastDiffers
}

// The codes that a mark may name: the capacity_field codes follow the nine fields of
// the capacity record that a mark can strain (P1 section 2.4b), and the finding codes
// and reasons are those of the reader's registry version (P2 sections 5.1 and 6.1, P8
// sections 3.4 and 3.5, and the log of P2 "Registry versions").
const (
	markCapacityFields = 9
	markMax            = 64
)

func registryFindings(registry uint64) (findings, reasons uint64) {
	if registry >= 3 {
		return 53, 104
	}
	if registry >= 2 {
		return 53, 98
	}
	return 48, 92
}

// marksIgnored is the number of marks of a resync item that are not applicable to
// the reader (P1 section 2.4a, THE MARKS, AS GRAMMAR; P1-96). The list is already
// within the closed grammar, since the opener was read; a mark is ignored when its tag
// is not a mark of the reader, its shape is not that of its tag, a code that it holds
// is unknown to the reader or 0, a byte target has length 0 or ends past the stated
// offset of the item, a scope target stands on an observed_defect or filler mark, or
// its measures are unordered or repeated. A mark that is applicable and stands below
// its offset is not counted. It ports python/src/gts/v2/resync.py (`_read_marks`,
// `_applicable_mark`).
func marksIgnored(resync *Resync, registry uint64) uint64 {
	list, reason := typedHead(resync.Marks, 4)
	if reason != "" {
		return 0
	}
	findings, reasons := registryFindings(registry)
	marks := itemValues{remaining: resync.Marks[list.end:]}
	var ignored uint64
	for len(marks.remaining) != 0 {
		if !markApplicable(marks.next(), resync.Offset, findings, reasons) {
			ignored++
		}
	}
	return ignored
}

// markApplicable reports whether one mark, a complete item of the closed grammar, is
// applicable to a reader whose registry holds findings codes 1..findings and reasons
// 1..reasons, for a resync item that states `stated` as its offset.
func markApplicable(encoded []byte, stated, findings, reasons uint64) bool {
	h, _ := readHead(encoded, 0)
	fields := itemValues{remaining: encoded[h.end:]}
	tag, reason := uintValue(fields.next())
	if reason != "" || tag < 1 || tag > 3 || h.value != [...]uint64{4, 5, 2}[tag-1] {
		return false
	}
	scope, ok := markTarget(&fields, stated)
	if !ok {
		return false
	}
	if tag == 1 {
		return markStrains(&fields)
	}
	if scope {
		return false
	}
	if tag == 2 {
		return markFinding(&fields, findings, reasons)
	}
	return true
}

// markTarget reads a mark_target: the scope [1] (reported as scope) or a byte target
// [2, offset, length] with length at least 1 that ends at or below `stated`.
func markTarget(fields *itemValues, stated uint64) (scope, ok bool) {
	item := fields.next()
	h, reason := typedHead(item, 4)
	if reason != "" {
		return false, false
	}
	inner := itemValues{remaining: item[h.end:]}
	tag, reason := uintValue(inner.next())
	switch {
	case reason != "":
		return false, false
	case h.value == 1 && tag == 1:
		return true, true
	case h.value == 3 && tag == 2:
		offset, offsetReason := uintValue(inner.next())
		length, lengthReason := uintValue(inner.next())
		end, carry := bits.Add64(offset, length, 0)
		return false, offsetReason == "" && lengthReason == "" && length >= 1 && carry == 0 && end <= stated
	}
	return false, false
}

// markStrains reads the strains and the ascending measures of a hostile mark.
func markStrains(fields *itemValues) bool {
	strains, reason := uintValue(fields.next())
	if reason != "" || strains < 1 || strains > markCapacityFields {
		return false
	}
	item := fields.next()
	h, reason := typedHead(item, 4)
	if reason != "" {
		return false
	}
	measures := itemValues{remaining: item[h.end:]}
	var last uint64
	for range h.value {
		measure, reason := array(measures.next(), 2)
		if reason != "" {
			return false
		}
		field, reason := uintValue(measure.next())
		if reason != "" || field <= last || field > markCapacityFields {
			return false
		}
		if _, reason := uintValue(measure.next()); reason != "" {
			return false
		}
		last = field
	}
	return true
}

// markFinding reads the finding, optional reason and count of an observed_defect mark.
func markFinding(fields *itemValues, findings, reasons uint64) bool {
	finding, reason := uintValue(fields.next())
	if reason != "" || finding < 1 || finding > findings {
		return false
	}
	value, reason := option(fields.next())
	if reason != "" {
		return false
	}
	if value != nil {
		if code, reason := uintValue(value); reason != "" || code < 1 || code > reasons {
			return false
		}
	}
	_, reason = uintValue(fields.next())
	return reason == ""
}

// openerHeader fills registry_version, hash_algorithm and profile of the segment
// result: the opener's fields as read, absent when the opener is unreadable, and
// profile absent when the opener's profile is.
func openerHeader(s Segment) (registry, hashAlgorithm, profile *uint64) {
	if s.headerOutcome() == openerUnreadable {
		return nil, nil, nil
	}
	registry, hashAlgorithm = uintPointer(s.Opener.Registry), uintPointer(s.Opener.HashAlgorithm)
	if s.Opener.Profile != 0 {
		profile = uintPointer(s.Opener.Profile)
	}
	return registry, hashAlgorithm, profile
}
