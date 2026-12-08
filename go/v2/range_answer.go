// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// This file holds the typed records of a read by range (P7 section 3.9): the query
// that the read is asked and the answer that it returns in the place of a
// read_result, with the enumerations of P2 that they use and the deterministic
// encoding of the answer. A read by range is ReadByRange (range_read.go).

// QueryTarget is the tag of the variant query_target (P2): what a read by range is
// asked.
type QueryTarget uint64

// The tags of query_target.
const (
	// TargetGraph asks for the rows of one graph: the default graph when Query.Graph is
	// nil, otherwise the graph named by the IRI whose text Query.Graph holds.
	TargetGraph QueryTarget = 1
	// TargetUnit asks for the units of one digest.
	TargetUnit QueryTarget = 2
)

// Query is the query of a read by range (P7 section 3.9, THE QUERY).
type Query struct {
	// SegmentEnd is the offset of the end of the segment asked: the length of the file
	// for its last segment, the offset of a segment's header for the segment before it.
	SegmentEnd uint64
	Target     QueryTarget
	// Graph is the text of the IRI that names the graph asked, for TargetGraph; nil asks
	// for the default graph.
	Graph *string
	// Digest is the digest of the unit asked, for TargetUnit.
	Digest []byte
	// Suppression says that the suppression entries of the segment are applied to the
	// rows of the answer.
	Suppression bool
}

// AnswerOutcome is a value of answer_outcome (P2).
type AnswerOutcome uint64

// The values of answer_outcome.
const (
	Answered AnswerOutcome = 1
	Unknown  AnswerOutcome = 2
)

// RangeReason is a value of range_reason (P2): the failure at which a read by range
// stops.
type RangeReason uint64

// The values of range_reason.
const (
	RangeLocator       RangeReason = 1
	RangeIndexItem     RangeReason = 2
	RangeOffsets       RangeReason = 3
	RangeHeader        RangeReason = 4
	RangeIdentifier    RangeReason = 5
	RangePayload       RangeReason = 6
	RangeIndexClaims   RangeReason = 7
	RangeSealed        RangeReason = 8
	RangeFrameType     RangeReason = 9
	RangeContradiction RangeReason = 10
	RangeCapacity      RangeReason = 11
	RangeQuery         RangeReason = 12
	RangeValue         RangeReason = 13
	RangePlacement     RangeReason = 14
	RangeRead          RangeReason = 15
)

// ItemVisibility is a value of item_visibility (P2): the visibility of one row of an
// answer whose query applies suppression.
type ItemVisibility uint64

// The values of item_visibility.
const (
	ItemVisible ItemVisibility = 1
	ItemHidden  ItemVisibility = 2
)

// AnswerScope is the answer_scope record: the offset of the header of the segment
// answered, the offset of the index that the locator names and the frame_count that
// the index claims, nil when the checks of that index failed first.
type AnswerScope struct {
	HeaderOffset uint64
	IndexOffset  uint64
	FrameCount   *uint64
}

// AnswerItem is the answer_item record: a row of the target graph or a unit of the
// target digest in a frame that the read fetched. Member is the index of the member
// in the directory of a pack frame, nil for any other frame. Visibility is nil when
// the query applies no suppression.
type AnswerItem struct {
	Position    uint64
	Member      *uint64
	Index       uint64
	ByReference bool
	Visibility  *ItemVisibility
	// Value is the value that the item is delivered with beside the record (P7 section
	// 3.9, THE ANSWER): for a row its typed line with each term by reference as its
	// block names it, for a unit its bytes. It is no part of the encoding.
	Value ItemValue
}

// ItemValue is the value of an answer item. For a row, Line holds the terms of its
// typed line in the order subject, predicate, object and graph, each in the plain
// form of Term; for a unit, Unit holds its bytes.
type ItemValue struct {
	// Kind is "quad", "reifier_binding", "annotation" or "empty_graph" for a row, and
	// "unit" for a unit.
	Kind  string
	Terms []string
	Count uint64
	Unit  []byte
}

// Answer is the answer record of P7 section 3.9, returned in the place of a
// read_result by a read with the access sparse.
type Answer struct {
	RegistryVersion uint64
	Capacity        ReadCapacity
	Query           Query
	Outcome         AnswerOutcome
	// Reason is the reason of an unknown outcome; zero for an answered one.
	Reason RangeReason
	Scope  *AnswerScope
	Items  []AnswerItem
}

// Encode returns the deterministic CBOR encoding of the answer: a definite array of
// seven fields, with an option written [1] for absent and [2, v] for present.
func (a Answer) Encode() []byte {
	out := arrayHead(7)
	out = appendUint(out, a.RegistryVersion)
	out = a.Capacity.appendRecord(out)
	out = a.Query.appendRecord(out)
	out = appendUint(out, uint64(a.Outcome))
	var reason *uint64
	if a.Reason != 0 {
		reason = new(uint64)
		*reason = uint64(a.Reason)
	}
	out = appendUintOption(out, reason)
	out = appendOption(out, a.Scope, recordOf[AnswerScope])
	return appendList(out, a.Items, recordOf[AnswerItem])
}

func (q Query) appendRecord(out []byte) []byte {
	out = appendUint(append(out, arrayHead(3)...), q.SegmentEnd)
	out = append(out, arrayHead(2)...)
	out = appendUint(out, uint64(q.Target))
	switch q.Target {
	case TargetGraph:
		out = appendOption(out, q.Graph, appendText)
	default:
		out = appendBytes(out, q.Digest)
	}
	return appendBool(out, q.Suppression)
}

func (s AnswerScope) appendRecord(out []byte) []byte {
	out = append(out, arrayHead(3)...)
	out = appendUint(appendUint(out, s.HeaderOffset), s.IndexOffset)
	return appendUintOption(out, s.FrameCount)
}

func (i AnswerItem) appendRecord(out []byte) []byte {
	out = append(out, arrayHead(5)...)
	out = appendUint(out, i.Position)
	out = appendUintOption(out, i.Member)
	out = appendUint(out, i.Index)
	out = appendBool(out, i.ByReference)
	var visibility *uint64
	if i.Visibility != nil {
		visibility = new(uint64)
		*visibility = uint64(*i.Visibility)
	}
	return appendUintOption(out, visibility)
}
