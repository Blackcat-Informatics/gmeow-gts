// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"slices"
)

// The layout of a sealed member index (P8-62) is judged as its frame is folded, by both accesses,
// from a fixed amount of state for each key index. Its claims and the runs of the packs (P8-44 and
// P8-45) are judged by a whole read once the segment is folded.

// runMembers is Nr, the count constant of the entry frames (P7 section 4.2).
const runMembers = 1 << 20

// layoutNeighbour is the ordinary frame before the next one of its segment (P8-62). A frame
// that no member index can follow has only an ordinal, or none.
type layoutNeighbour struct {
	ordinal      uint64
	unattributed bool
	// underKey marks a pack or an unresolved sealed frame under keyIndex.
	underKey bool
	keyIndex uint64
}

// memberLayout is the state that P8-62 holds for one key index. An ordinal is 0 when there is
// none, except start, whose meaning candidate gives.
type memberLayout struct {
	admitted uint64 // A
	// start is C when candidate is true and A otherwise; packs and members count from it.
	start     uint64
	candidate bool
	packs     uint64 // n, at most 2
	members   uint64 // s, at most Nr + 1
	uncounted bool   // S
}

// restart makes the frame at ordinal the candidate of the key index.
func (l *memberLayout) restart(ordinal uint64) {
	l.start, l.candidate, l.packs, l.members = ordinal, true, 0, 0
}

// breaks reports whether a member index whose first is given breaks the layout.
func (l *memberLayout) breaks(first, keyIndex uint64, neighbour layoutNeighbour) bool {
	switch {
	case first > 0 && first == neighbour.ordinal,
		!l.candidate && first != l.admitted,
		l.candidate && (first < l.admitted || first > l.start),
		!neighbour.unattributed && (!neighbour.underKey || neighbour.keyIndex != keyIndex),
		l.packs >= 2 && l.members > runMembers:
		return true
	}
	return !l.candidate && !l.uncounted && l.packs == 0
}

// layoutFrame is what P8-62 reads of an ordinary frame. identified is false without an effective
// identifier, and the frame then has no ordinal. keyIndex is nil for an unattributed sealed frame,
// innerType is 0 for an unresolved one, units is the count of the members of a pack when they are
// counted, and first is that of a member index that passes P8-43.
type layoutFrame struct {
	ordinal            uint64
	identified, sealed bool
	keyIndex           *uint64
	innerType          uint64
	units, first       *uint64
}

// passLayout brings the state of P8-62 past an ordinary frame and reports whether the frame is a
// member index that breaks the layout.
func (table *segmentKeyTable) passLayout(frame layoutFrame) bool {
	neighbour := table.neighbour
	table.neighbour = layoutNeighbour{}
	if !frame.identified {
		return false
	}
	table.neighbour.ordinal = frame.ordinal
	switch {
	case !frame.sealed:
		return false
	case frame.keyIndex == nil:
		table.neighbour.unattributed, table.unattributed = true, frame.ordinal
		return false
	}
	keyIndex := *frame.keyIndex
	use, _ := table.uses.get(keyIndex)
	layout := &use.layout
	if table.unattributed > layout.start {
		layout.restart(table.unattributed)
	}
	broken := false
	switch {
	case frame.innerType == 0:
		layout.restart(frame.ordinal)
	case frame.innerType == sealedPack && frame.units != nil:
		layout.packs = min(layout.packs+1, 2)
		layout.members = min(layout.members+*frame.units, runMembers+1)
	case frame.innerType == sealedPack:
		layout.uncounted = true
	case frame.first != nil:
		if broken = layout.breaks(*frame.first, keyIndex, neighbour); !broken {
			*layout = memberLayout{admitted: frame.ordinal, start: frame.ordinal}
		}
	}
	if frame.innerType == 0 || frame.innerType == sealedPack {
		table.neighbour.underKey, table.neighbour.keyIndex = true, keyIndex
	}
	table.uses.set(keyIndex, use)
	return broken
}

// breaksMemberLayout reports whether the folded frame is a member index that breaks the layout.
func (r *segmentFold) breaksMemberLayout(wireFrame frameAt, ordinal uint64) bool {
	position, wire := wireFrame.position, wireFrame.frame
	if r.table == nil || wire.Transparent {
		return false
	}
	frame := layoutFrame{
		ordinal: ordinal, identified: wire.EffectiveID != nil, sealed: wire.Type == sealedType,
		innerType: r.opened.innerTypes[position],
	}
	if keyIndex, attributed := sealedKeyIndex(Item{Frame: wire}); attributed {
		frame.keyIndex = &keyIndex
	}
	if member := r.opened.members[position]; member != nil {
		frame.first = &member.first
	}
	if pack := r.out.packAt(position); frame.innerType == sealedPack && pack != nil {
		units := pack.unitCount()
		frame.units = &units
	}
	return r.table.passLayout(frame)
}

// packAt is the content of the folded pack at position, the last frame that the segment folded.
func (c *segmentContent) packAt(position int) *blobContent {
	if n := len(c.blobs); n != 0 && c.blobs[n-1].position == position && c.blobs[n-1].content.isPack {
		return c.blobs[n-1].content
	}
	return nil
}

// isUnit reports whether a member of a pack is one that a member index lists: a chunk or a blob.
func (m foldPackMember) isUnit() bool { return m.kind == memberChunk || m.kind == memberBlob }

func (c *blobContent) unitCount() (count uint64) {
	for _, m := range c.pack {
		if m.isUnit() {
			count++
		}
	}
	return count
}

// memberView is what the claims of P8-44 and the runs of P8-45 need of an ordinary frame.
// innerType is 0 for a frame that is no resolved sealed frame. packUnits is set for a pack
// whose members are counted (P8-62): it maps the member index of each chunk and blob member to
// its unit digest. member is an admitted member index.
type memberView struct {
	position  int
	ordinal   *uint64
	sealed    bool
	keyIndex  *uint64
	innerType uint64
	packUnits map[int][32]byte
	member    *memberIndex
}

// keyMembers is what one key index has in a segment: its packs with counted members and its
// admitted indexes, and whether one of its sealed frames is unresolved.
type keyMembers struct {
	packs      []*memberView
	indexes    []*memberIndex
	unresolved bool
}

// judgeMemberClaims judges, for each key index whose sealed frames all resolved, its runs
// (P8-45) and its claims (P8-44), and gives the position of each index_claim_failed with the
// reason sealed_members. The frames are the ordinary frames of the segment in order.
func judgeMemberClaims(frames []*memberView) (claims []int) {
	keys := make(map[uint64]*keyMembers)
	var order []uint64
	for _, frame := range frames {
		if !frame.sealed || frame.ordinal == nil || frame.keyIndex == nil {
			continue
		}
		state := keys[*frame.keyIndex]
		if state == nil {
			state = &keyMembers{}
			keys[*frame.keyIndex] = state
			order = append(order, *frame.keyIndex)
		}
		switch {
		case frame.innerType == 0:
			state.unresolved = true
		case frame.packUnits != nil:
			state.packs = append(state.packs, frame)
		case frame.member != nil:
			state.indexes = append(state.indexes, frame.member)
		}
	}
	for _, keyIndex := range order {
		if state := keys[keyIndex]; !state.unresolved {
			claims = append(append(claims, judgeRuns(keyIndex, frames, state)...), judgeClaims(state)...)
		}
	}
	return claims
}

// judgeRuns forms the runs of P8-45 and reports each run whose last pack has no index
// after it. Only the packs whose members are counted form runs: a pack whose inner frame
// fails the fold has no members to weigh or to claim.
func judgeRuns(keyIndex uint64, frames []*memberView, state *keyMembers) (claims []int) {
	packs := state.packs
	var runs []*memberView
	for start := 0; start < len(packs); {
		total, end := 0, start
		for end < len(packs) {
			weight := len(packs[end].packUnits)
			if end > start && total+weight > runMembers {
				break
			}
			total += weight
			end++
		}
		runs = append(runs, packs[end-1])
		start = end
	}
	if len(runs) == 0 {
		return nil
	}
	following := make(map[int]*memberView, len(frames))
	for at, frame := range frames[1:] {
		following[frames[at].position] = frame
	}
	for _, last := range runs {
		after := following[last.position]
		if after == nil || after.innerType != sealedMembersInner || after.keyIndex == nil || *after.keyIndex != keyIndex {
			claims = append(claims, last.position)
		}
	}
	return claims
}

// judgeClaims compares the admitted chain of member indexes with its packs (P8-44).
func judgeClaims(state *keyMembers) (claims []int) {
	if len(state.indexes) == 0 {
		return nil
	}
	byOrdinal := make(map[uint64]*memberIndex, len(state.indexes))
	current := state.indexes[0]
	for _, index := range state.indexes {
		byOrdinal[index.ordinal] = index
		if index.ordinal > current.ordinal {
			current = index
		}
	}
	for {
		low, high := current.first, current.ordinal-1
		var covered []*memberView
		for _, pack := range state.packs {
			if low <= *pack.ordinal && *pack.ordinal <= high {
				covered = append(covered, pack)
			}
		}
		type unit struct{ pack, member uint64 }
		listed := make(map[unit]bool, len(current.entries))
		for _, entry := range current.entries {
			listed[unit{entry.packOrdinal, entry.memberOrdinal}] = true
			bearsOut := slices.ContainsFunc(covered, func(pack *memberView) bool {
				digest, held := pack.packUnits[int(entry.memberOrdinal)]
				return *pack.ordinal == entry.packOrdinal && held && digest == entry.digest
			})
			if !bearsOut {
				claims = append(claims, current.position)
			}
		}
		for _, pack := range covered {
			for memberOrdinal := range pack.packUnits {
				if !listed[unit{*pack.ordinal, uint64(memberOrdinal)}] {
					claims = append(claims, current.position)
				}
			}
		}
		if current.first == 0 {
			return claims
		}
		previous := byOrdinal[current.first]
		if previous == nil {
			return append(claims, current.position)
		}
		current = previous
	}
}

// openedMember validates the count, deterministic payload, and strict order
// before the fold uses the index's claims (P8-43).
func openedMember(content, payload []byte, ordinal uint64) sealedFrameOutcome {
	record := newFoldCursor(content)
	record.record(2)
	result := &memberIndex{first: record.uint(), ordinal: ordinal}
	count := record.uint()
	if failure := record.done(); failure != nil {
		return malformedInner(reasonCode(failure.reason))
	}
	// The entries name no item as deep as the nesting limit, so one that is too deep
	// fails here first.
	list := newPayloadCursor(payload)
	result.entries = foldColumn(list, func() (entry sealedMember) {
		list.record(3)
		copy(entry.digest[:], list.bytesOf(32))
		entry.packOrdinal, entry.memberOrdinal = list.uint(), list.uint()
		return entry
	})
	if failure := list.done(); failure != nil {
		return malformedInner(reasonCode(failure.reason))
	}
	if count != uint64(len(result.entries)) {
		return malformedInner(ReasonInconsistentCounts)
	}
	if result.first >= ordinal {
		return malformedInner(ReasonOutOfRange)
	}
	for index := 1; index < len(result.entries); index++ {
		a, b := result.entries[index-1], result.entries[index]
		order := bytes.Compare(a.digest[:], b.digest[:])
		if order > 0 || order == 0 && (a.packOrdinal > b.packOrdinal || a.packOrdinal == b.packOrdinal && a.memberOrdinal >= b.memberOrdinal) {
			return malformedInner(ReasonUnorderedOrRepeated)
		}
	}
	return sealedFrameOutcome{member: result}
}
