// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"errors"
	"math/bits"
	"slices"

	"go.blackcatinformatics.ca/gts/v2/labelling"
)

// This file judges the folds that an honoured hostile mark covers against the limits of
// the reader (P7 section 2.1, WHAT A BYTE TARGET JUDGES and TARGET scope): the own fold of
// a covered segment and the fold of the file are refused when their size exceeds the
// labelled lines of the limits (refusal_size) or the unmetered walk of L1 passes the
// labelling units of the limits (refusal_limit). The limits of the frames and of the
// totals are those of the payload check and are not judged here.

// markScope is what the honoured hostile marks of a read cover.
type markScope struct {
	limits *Limits
	// segments are the readable segments whose own folds a mark covers; judged is true
	// when any mark is honoured, which covers the fold of the file.
	segments map[int]bool
	judged   bool
}

// hostileTarget reads the target of one applicable hostile mark: the scope, or the
// range [offset, offset+length) of the file in which the item is written.
func hostileTarget(encoded []byte) (scope bool, offset, length uint64, ok bool) {
	h, _ := readHead(encoded, 0)
	fields := itemValues{remaining: encoded[h.end:]}
	if tag, reason := uintValue(fields.next()); reason != "" || tag != 1 {
		return false, 0, 0, false
	}
	item := fields.next()
	th, reason := typedHead(item, 4)
	if reason != "" {
		return false, 0, 0, false
	}
	inner := itemValues{remaining: item[th.end:]}
	kind, _ := uintValue(inner.next())
	if kind == 1 {
		return true, 0, 0, true
	}
	offset, _ = uintValue(inner.next())
	length, _ = uintValue(inner.next())
	return false, offset, length, true
}

// hostileMark is one applicable hostile mark of a resync item: the scope the item opens
// or the range [offset, offset+length) of the file in which the item is written.
type hostileMark struct {
	scope          bool
	offset, length uint64
}

// hostileMarks lists the applicable hostile marks of the opener of s (P1 section 2.4b), in
// order, for a reader of the given registry version. A segment whose opener is not a
// readable resync item has none.
func (s *Segment) hostileMarks(registry uint64) []hostileMark {
	if s.headerOutcome() == openerUnreadable || s.Opener.Resync == nil {
		return nil
	}
	resync := s.Opener.Resync
	list, reason := typedHead(resync.Marks, 4)
	if reason != "" {
		return nil
	}
	findings, reasons := registryFindings(registry)
	var out []hostileMark
	marks := itemValues{remaining: resync.Marks[list.end:]}
	for len(marks.remaining) != 0 {
		mark := marks.next()
		if !markApplicable(mark, resync.Offset, findings, reasons) {
			continue
		}
		if scope, offset, length, hostile := hostileTarget(mark); hostile {
			out = append(out, hostileMark{scope: scope, offset: offset, length: length})
		}
	}
	return out
}

// scopeMarked reports whether an applicable hostile mark of the opener of s targets the
// scope it opens, for a reader of the given registry version whose input marks is present.
func (s *Segment) scopeMarked(registry uint64) bool {
	return slices.ContainsFunc(s.hostileMarks(registry), func(m hostileMark) bool { return m.scope })
}

// honouredMarks finds the segments that the hostile marks of the read cover when the
// reader honours marks (python has no counterpart: the reader that ignores marks is
// the reference).
func (b *resultBuild) honouredMarks() *markScope {
	if b.inputs.Marks == nil {
		return nil
	}
	covered := &markScope{limits: b.inputs.Marks, segments: make(map[int]bool)}
	for ordinal := range b.wire.Segments {
		s := &b.wire.Segments[ordinal]
		place := uint64(s.Items[0].Offset)
		for _, mark := range s.hostileMarks(b.registry) {
			if mark.scope {
				covered.judged = true
				if s.headerOutcome() == openerReadable {
					covered.segments[ordinal] = true
				}
				continue
			}
			if place < s.Opener.Resync.Offset {
				continue
			}
			covered.judged = true
			distance := place - s.Opener.Resync.Offset
			start, carry := bits.Add64(mark.offset, distance, 0)
			end, carryEnd := bits.Add64(start, mark.length, 0)
			if carry != 0 || carryEnd != 0 {
				continue
			}
			for covering, other := range b.wire.Segments {
				if other.headerOutcome() != openerReadable {
					continue
				}
				for _, item := range other.Items {
					if uint64(item.Offset) < end && start < uint64(item.End) {
						covered.segments[covering] = true
						break
					}
				}
			}
		}
	}
	if !covered.judged {
		return nil
	}
	return covered
}

// refusedByLimits reports why the limits of an honoured mark refuse the labelling of
// fold: its size above the labelled lines (refusal_size), or an unmetered walk that
// passes the labelling units (refusal_limit); 0 when they admit it.
func (m *markScope) refusedByLimits(fold *contentFold) FindingReason {
	if fold == nil || fold.labelled == nil {
		return 0
	}
	if fold.size > m.limits.LabelledLines {
		return ReasonRefusalSize
	}
	var refused *labelling.LimitRefused
	if _, _, err := labelling.LabelLimited(fold.labelled.Input, m.limits.LabellingUnits); errors.As(err, &refused) {
		return ReasonRefusalLimit
	}
	return 0
}

// hostileScope is the budget of the limits of an honoured hostile mark of the scope that
// s opens, kept over the frames of the scope alone, or nil when the reader honours no
// mark or none targets the scope. The decision is made once for the segment.
func (s *Segment) hostileScope(budget *payloadBudget) *payloadBudget {
	if !s.scoped {
		s.scoped = true
		if budget.marks != nil && s.scopeMarked(budget.reader) {
			limits := budget.marks
			s.scope = &payloadBudget{capacity: ReadCapacity{
				StoredBytesPerFrame:  limits.StoredBytesPerFrame,
				DecodedBytesPerFrame: limits.DecodedBytesPerFrame,
				DecodedBytesPerRead:  limits.DecodedBytesPerRead,
			}, reader: budget.reader}
		}
	}
	return s.scope
}
