// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"math"
	"slices"
)

// This file holds the arrival listing of a stream read (P7 section 3.8, THE ARRIVAL
// LISTING): the items that the frames of a file deliver, with their status and
// finality, and the item boundary at which each frame is decided.

// ArrivalKind is a value of arrival_kind (P2).
type ArrivalKind uint64

// The values of arrival_kind.
const (
	ArrivalTerm        ArrivalKind = 1
	ArrivalRow         ArrivalKind = 2
	ArrivalBinding     ArrivalKind = 3
	ArrivalEntry       ArrivalKind = 4
	ArrivalDeclaration ArrivalKind = 5
	ArrivalUnit        ArrivalKind = 6
	ArrivalIndexClaim  ArrivalKind = 7
	ArrivalFrame       ArrivalKind = 8
)

// ArrivalStatus is a value of arrival_status (P2).
type ArrivalStatus uint64

// The values of arrival_status.
const (
	ArrivalFolded      ArrivalStatus = 1
	ArrivalHeld        ArrivalStatus = 2
	ArrivalDropped     ArrivalStatus = 3
	ArrivalUnreadable  ArrivalStatus = 4
	ArrivalByReference ArrivalStatus = 5
	ArrivalUnverified  ArrivalStatus = 6
)

// OpenKind is a value of open_kind (P2): what a later item can still change.
type OpenKind uint64

// The values of open_kind.
const (
	OpenName       OpenKind = 1
	OpenReferent   OpenKind = 2
	OpenHiding     OpenKind = 3
	OpenCount      OpenKind = 4
	OpenEmptyGraph OpenKind = 5
	OpenBlobEntry  OpenKind = 6
)

// ArrivalItem is an arrival_item of P7 section 3.8: an item that a frame delivers when
// it is decided. Open is empty for the finality settled and holds the kinds, ascending,
// for the finality open. The value of the item is the content of its frame, which the
// read with the access whole delivers beside the read_result.
type ArrivalItem struct {
	Kind     ArrivalKind
	Segment  uint64
	Position uint64
	Index    uint64
	Status   ArrivalStatus
	Open     []OpenKind
}

// arrivalSink collects the items of the graph frames of the content fold.
type arrivalSink struct {
	graphs map[[2]int][]ArrivalItem
}

func newArrivalSink() *arrivalSink { return &arrivalSink{graphs: make(map[[2]int][]ArrivalItem)} }

// byReference reports whether the term of the dictionary is named by a value that the
// declarations provide, directly or inside a triple.
func byReference(dictionary *termDictionary, id uint64) bool {
	entry := dictionary.entry(id)
	if entry == nil || entry.resolved < 0 {
		return false
	}
	switch entry.wire.kind {
	case 5, 7:
		return true
	case 4:
		return slices.ContainsFunc(entry.wire.triple[:], func(component uint64) bool { return byReference(dictionary, component) })
	}
	return false
}

// graph records the items of the terms or the rows of one graph frame, as the fold of
// the frame resolved them.
func (s *arrivalSink) graph(segment int, event graphAt, dictionary *termDictionary) {
	key := [2]int{segment, event.position}
	if _, done := s.graphs[key]; done {
		return
	}
	var items []ArrivalItem
	item := func(kind ArrivalKind, index int, status ArrivalStatus, open ...OpenKind) {
		items = append(items, ArrivalItem{
			Kind: kind, Segment: uint64(segment), Position: uint64(event.position),
			Index: uint64(index), Status: status, Open: open,
		})
	}
	switch {
	case event.frame.terms != nil:
		batch := event.frame.terms
		for index := range batch.terms {
			entry := dictionary.entry(batch.idBase + uint64(index))
			switch {
			case entry == nil || entry.resolved < 0:
				item(ArrivalTerm, index, ArrivalUnreadable)
			case byReference(dictionary, batch.idBase+uint64(index)):
				item(ArrivalTerm, index, ArrivalByReference)
			default:
				item(ArrivalTerm, index, ArrivalFolded)
			}
		}
	case event.frame.rows != nil:
		for index, source := range event.frame.rows.rows {
			_, ok, problem := dictionary.row(source, event.hiddenBefore, event.inDoubt)
			status := ArrivalFolded
			switch {
			case !ok && problem&findOpaqueTerm != 0:
				status = ArrivalHeld
			case !ok:
				status = ArrivalDropped
			case rowByReference(dictionary, source):
				status = ArrivalByReference
			}
			if status == ArrivalHeld || status == ArrivalDropped {
				item(ArrivalRow, index, status)
				continue
			}
			switch source.kind {
			case rowAnnotation:
				item(ArrivalRow, index, status, OpenHiding, OpenCount)
			case rowEmptyGraph:
				item(ArrivalRow, index, status, OpenHiding, OpenEmptyGraph)
			default:
				item(ArrivalRow, index, status, OpenHiding)
			}
		}
	}
	s.graphs[key] = items
}

// rowByReference reports whether the row names a term that is named by reference.
func rowByReference(dictionary *termDictionary, row sourceRow) bool {
	ids := []uint64{row.a}
	switch row.kind {
	case rowQuad, rowAnnotation:
		ids = append(ids, row.b, row.c)
	case rowReifierBinding:
		ids = append(ids, row.b)
	}
	if row.hasGraph {
		ids = append(ids, row.graph)
	}
	return slices.ContainsFunc(ids, func(id uint64) bool { return byReference(dictionary, id) })
}

// holdsBlank reports whether the leaf holds a blank pair [frame, label].
func holdsBlank(l leaf) bool {
	return slices.ContainsFunc(l, func(node leafNode) bool { return node.kind == 2 })
}

// arrivalFrame is the items of one ordinary frame and the item boundary at which it is
// decided.
type arrivalFrame struct {
	segment, position int
	decidedAt         int
	items             []ArrivalItem
}

// arrivalFrames lists the arrival items of every ordinary frame of the read, with the
// boundary at which each is decided, in the order of delivery. b is the builder of the
// read, which collected the graph items in sink.
//
// A frame is decided at its own end, but for a frame that fails the framing test (an
// envelope that is malformed or a link that does not hold), which waits for the scan of
// its run until the later of the end of the item after it and resync_max bytes after its
// end, the frames after it that end before that point, which wait with it, a healed frame,
// which waits for its witness, and a keys frame of registry version 2, which waits for
// the next item of its segment that is not a transparent frame.
func arrivalFrames(b *resultBuild, sink *arrivalSink, result ReadResult) []arrivalFrame {
	if b == nil || len(b.wire.Segments) != len(result.File.Segments) {
		return nil
	}
	content := b.content()
	var ends []int
	for _, segment := range b.wire.Segments {
		for _, it := range segment.Items {
			ends = append(ends, it.End)
		}
	}
	slices.Sort(ends)
	boundaryFrom := func(point int) int {
		if i, ok := slices.BinarySearch(ends, point); ok || i < len(ends) {
			return ends[i]
		}
		return math.MaxInt
	}
	var frames []arrivalFrame
	held := 0
	for ordinal, segment := range b.wire.Segments {
		if ordinal > 0 {
			// A complete item that fails the framing test, in which the opener of this
			// segment is found, holds what follows until the scan of its run is decided.
			if gap := b.wire.Segments[ordinal-1].FramingGap; gap != nil && gap.Reason == TornTail && len(segment.Items) > 0 {
				if end, reason := itemEnd(b.wire.data, gap.Offset); reason == "" {
					held = max(held, boundaryFrom(max(segment.Items[0].End, end+resyncMax)))
				}
			}
		}
		folds := make(map[int]FrameResult, len(result.File.Segments[ordinal].Frames))
		for _, f := range result.File.Segments[ordinal].Frames {
			folds[int(f.Position)] = f
		}
		var records map[int][]recordEntry
		if sc := content.segments[ordinal]; sc != nil {
			records = make(map[int][]recordEntry, len(sc.records))
			for _, r := range sc.records {
				records[r.location.position] = r.entries
			}
		}
		for position, it := range segment.Items {
			frame := it.Frame
			if frame == nil {
				continue
			}
			decided := max(it.End, held)
			fr, known := folds[position]
			if frame.Malformed != "" || frame.Link == Broken {
				point := max(nextItemEnd(b, ordinal, position), it.End+resyncMax)
				if nextItemEnd(b, ordinal, position) == math.MaxInt {
					point = math.MaxInt
				}
				if point != math.MaxInt {
					point = boundaryFrom(point)
				}
				decided = max(decided, point)
				held = max(held, point)
			}
			if frame.Link == Healed {
				decided = max(decided, nextItemEnd(b, ordinal, position))
			}
			if b.registry > 1 && b.kindOfFrame(it) == keysType && known && singleKeyEntry(frame) && len(frame.Signatures) == 0 &&
				(fr.Fold.Tag == FoldTagFolded || pendingKeys(fr)) {
				decided = max(decided, nextOrdinaryEnd(b, ordinal, position))
			}
			if frame.Transparent || frame.EffectiveID == nil {
				continue
			}
			arrival := arrivalFrame{segment: ordinal, position: position, decidedAt: decided}
			arrival.items = append(arrival.items, ArrivalItem{
				Kind: ArrivalFrame, Segment: uint64(ordinal), Position: uint64(position), Status: ArrivalFolded,
			})
			if known && (fr.Link == LinkStateHealed || fr.Link == LinkStateLinked) {
				if fr.Fold.Tag == FoldTagFolded {
					arrival.items = append(arrival.items, b.contentItems(sink, &segment, it, ordinal, position, records[position])...)
				}
				if b.kindOfFrame(it) == indexFrameKind && fr.Payload.Tag == PayloadTagVerified {
					arrival.items = append(arrival.items, indexClaimItems(ordinal, position)...)
				}
			}
			frames = append(frames, arrival)
		}
	}
	slices.SortStableFunc(frames, func(a, b arrivalFrame) int { return compareUints(uint64(a.decidedAt), uint64(b.decidedAt)) })
	return frames
}

// nextItemEnd is the end of the item after the item at position of the segment, or of
// the opener that follows the segment, or the largest int when there is none.
func nextItemEnd(b *resultBuild, ordinal, position int) int {
	segment := b.wire.Segments[ordinal]
	if position+1 < len(segment.Items) {
		return segment.Items[position+1].End
	}
	if ordinal+1 < len(b.wire.Segments) && len(b.wire.Segments[ordinal+1].Items) > 0 {
		return b.wire.Segments[ordinal+1].Items[0].End
	}
	return math.MaxInt
}

// nextOrdinaryEnd is the end of the next item of the segment that is not a transparent
// frame, or of the opener that follows the segment, or the largest int when there is
// none.
func nextOrdinaryEnd(b *resultBuild, ordinal, position int) int {
	segment := b.wire.Segments[ordinal]
	for _, it := range segment.Items[position+1:] {
		if it.Frame == nil || !it.Frame.Transparent {
			return it.End
		}
	}
	if ordinal+1 < len(b.wire.Segments) && len(b.wire.Segments[ordinal+1].Items) > 0 {
		return b.wire.Segments[ordinal+1].Items[0].End
	}
	return math.MaxInt
}

// contentItems are the items other than the frame item that a folded frame delivers.
func (b *resultBuild) contentItems(sink *arrivalSink, segment *Segment, it Item, ordinal, position int, records []recordEntry) []ArrivalItem {
	item := func(kind ArrivalKind, index int, status ArrivalStatus, open ...OpenKind) ArrivalItem {
		return ArrivalItem{Kind: kind, Segment: uint64(ordinal), Position: uint64(position), Index: uint64(index), Status: status, Open: open}
	}
	var out []ArrivalItem
	kind := b.kindOfFrame(it)
	frame := it.Frame
	if kind == sealedType {
		// The items of an opened sealed frame are those of its inner frame, at the
		// position of the sealed frame.
		if segment.opening == nil || segment.opening.inner[position] == nil {
			return nil
		}
		frame = segment.opening.inner[position]
		kind = frame.Type
	}
	switch {
	case kind >= 1 && kind <= 5:
		out = append(out, sink.graphs[[2]int{ordinal, position}]...)
	case kind == 6 || kind == 7:
		for index, entry := range records {
			named := slices.ContainsFunc(entry.leaves(), holdsBlank)
			switch {
			case !entry.suppression && named:
				out = append(out, item(ArrivalBinding, index, ArrivalFolded, OpenName, OpenReferent, OpenHiding))
			case !entry.suppression:
				out = append(out, item(ArrivalBinding, index, ArrivalFolded, OpenReferent, OpenHiding))
			case named:
				out = append(out, item(ArrivalEntry, index, ArrivalFolded, OpenName))
			default:
				out = append(out, item(ArrivalEntry, index, ArrivalFolded))
			}
		}
	case kind >= 8 && kind <= 13:
		out = append(out, b.blobItems(frame, kind, ordinal, position)...)
	}
	return out
}

// indexClaimItems are the items of the claims of an index frame that a forward read does
// not compare: type_runs, graph_directory, statistics, content_digest and pack_members.
func indexClaimItems(ordinal, position int) []ArrivalItem {
	var out []ArrivalItem
	for _, claim := range []uint64{2, 3, 4, 6, 7} {
		out = append(out, ArrivalItem{
			Kind: ArrivalIndexClaim, Segment: uint64(ordinal), Position: uint64(position),
			Index: claim, Status: ArrivalUnverified,
		})
	}
	return out
}

// blobItems are the declarations and the verified units of a frame of the blob family.
func (b *resultBuild) blobItems(frame *Frame, kind uint64, ordinal, position int) []ArrivalItem {
	if frame.Payload.State != Verified {
		return nil
	}
	content, failure := decodeBlobContent(kind, frame.Content, frame.Payload.Decoded, frame.DecodedLength, b.registry)
	if failure != nil {
		return nil
	}
	var members []packMember
	switch {
	case content.isPack:
		members = content.pack
	case content.member != nil:
		members = []packMember{*content.member}
	case content.external != nil:
		return []ArrivalItem{{
			Kind: ArrivalDeclaration, Segment: uint64(ordinal), Position: uint64(position),
			Status: ArrivalFolded, Open: []OpenKind{OpenHiding, OpenBlobEntry},
		}}
	}
	var out []ArrivalItem
	for index, member := range members {
		item := func(kind ArrivalKind, status ArrivalStatus, open ...OpenKind) {
			out = append(out, ArrivalItem{
				Kind: kind, Segment: uint64(ordinal), Position: uint64(position),
				Index: uint64(index), Status: status, Open: open,
			})
		}
		verified := member.body != nil && hash(unitContext, member.body) == member.digest
		switch member.kind {
		case memberChunk:
			if verified {
				item(ArrivalUnit, ArrivalFolded)
			}
		case memberValue:
			item(ArrivalDeclaration, ArrivalFolded)
			if verified {
				item(ArrivalUnit, ArrivalFolded)
			}
		default:
			item(ArrivalDeclaration, ArrivalFolded, OpenHiding, OpenBlobEntry)
			if verified && member.kind == memberBlob {
				item(ArrivalUnit, ArrivalFolded)
			}
		}
	}
	return out
}

// listingAt is the arrival listing at the item boundary b: the items of the frames
// decided at or before b, in the order of delivery.
func listingAt(frames []arrivalFrame, boundary int) []ArrivalItem {
	var out []ArrivalItem
	for _, f := range frames {
		if f.decidedAt > boundary {
			break
		}
		out = append(out, f.items...)
	}
	return out
}

// indexFrameKind is the frame type of an index frame.
const indexFrameKind = 15

// pendingKeys reports whether the result of a keys frame states the malformed_value that a
// keys frame has while no item follows it (P8-61): the frame is decided when one does.
func pendingKeys(fr FrameResult) bool {
	return fr.Fold.Tag == FoldTagOpaque && fr.Fold.Reason == OpaqueMalformed &&
		slices.ContainsFunc(fr.Findings, func(f Finding) bool {
			return f.Code == FindingMalformedValue && f.Reason == ReasonUnorderedOrRepeated
		})
}

// singleKeyEntry reports whether a keys frame holds exactly one key entry, the frames
// whose layout depends on the next item (P8-61).
func singleKeyEntry(frame *Frame) bool {
	entries, _, reason := keysCounts(frame.Content)
	return reason == "" && entries == 1
}
