// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"slices"
)

// This file ports python/src/gts/v2/sealed_members.py: the layout, claims and runs of the
// sealed member index (P8 section 8.3). The layout of a member index is judged by P8-62
// from the frames of the segment in order, and its claims and the runs of its packs by
// P8-44 and P8-45 once the packs of the segment are folded: a pack counts its members
// only when its inner frame passes the fold.

// runMembers is Nr, the count constant of the entry frames (P7 section 4.2).
const runMembers = 1 << 20

// memberView is what the judgement of P8-62 to P8-45 needs of one frame of a segment.
// ordinal is nil for a frame without an effective identifier. A sealed frame is
// resolved when it opened to an inner frame or to a member index. packUnits is set for
// a resolved pack whose members are counted (P8-62): it maps the member index of each
// chunk and blob member to its unit digest. member is a resolved member index that
// passed P8-43; isMemberIndex marks every resolved member index.
type memberView struct {
	position      int
	ordinal       *uint64
	transparent   bool
	sealed        bool
	keyIndex      *uint64
	resolved      bool
	isPack        bool
	packUnits     map[int][32]byte
	isMemberIndex bool
	member        *memberIndex
}

// memberJudgement is the outcome of the member indexes of one segment: the reason of
// the malformed_value of each member index that P8-62 refuses, by position, and the
// position of each index_claim_failed with the reason sealed_members (P8-44 and P8-45),
// in the order they are found.
type memberJudgement struct {
	broken map[int]Reason
	claims []int
}

// keyState is the run state of one key index: A, U, S, its packs and its admitted
// indexes.
type keyState struct {
	admittedOrdinal   uint64  // A
	unresolvedOrdinal *uint64 // U
	uncountedAfter    bool    // S
	packs             []*memberView
	indexes           []*memberIndex
	hasUnresolved     bool
}

// judgeMemberIndexes judges the member indexes of a segment whose frames are given in
// segment order. The layout of each member index is judged first (P8-62), then, for each
// key index whose sealed frames all resolved, its claims (P8-44) and its runs (P8-45).
func judgeMemberIndexes(frames []*memberView) memberJudgement {
	judgement := memberJudgement{broken: make(map[int]Reason)}
	keys := make(map[uint64]*keyState)
	var order []uint64
	var unattributed *uint64 // L
	var neighbour *memberView
	for _, frame := range frames {
		if frame.transparent {
			continue
		}
		if !frame.sealed || frame.ordinal == nil {
			neighbour = frame
			continue
		}
		if frame.keyIndex == nil {
			unattributed = frame.ordinal
			neighbour = frame
			continue
		}
		state := keys[*frame.keyIndex]
		if state == nil {
			state = &keyState{}
			keys[*frame.keyIndex] = state
			order = append(order, *frame.keyIndex)
		}
		switch {
		case !frame.resolved:
			state.unresolvedOrdinal, state.hasUnresolved = frame.ordinal, true
		case frame.isPack:
			state.packs = append(state.packs, frame)
			if frame.packUnits == nil && *frame.ordinal > state.admittedOrdinal {
				state.uncountedAfter = true
			}
		case frame.member != nil:
			// A member index that fails P8-43 has no layout to judge and no state.
			judgeLayout(frame, neighbour, unattributed, state, &judgement)
		}
		neighbour = frame
	}
	for _, keyIndex := range order {
		state := keys[keyIndex]
		if state.hasUnresolved {
			continue
		}
		judgeRuns(keyIndex, frames, state, &judgement)
		judgeClaims(state, &judgement)
	}
	return judgement
}

// judgeLayout applies P8-62 to a member index, updating the state of its key when it is
// admitted.
func judgeLayout(frame, neighbour *memberView, unattributed *uint64, state *keyState, judgement *memberJudgement) {
	member := frame.member
	first, admitted := member.first, state.admittedOrdinal
	// C: the later of U and L when L is above A, or none.
	var candidate *uint64
	if unattributed != nil && *unattributed > admitted {
		latest := *unattributed
		if state.unresolvedOrdinal != nil && *state.unresolvedOrdinal > latest {
			latest = *state.unresolvedOrdinal
		}
		candidate = &latest
	}
	threshold := admitted
	if candidate != nil {
		threshold = *candidate
	}
	var counted []*memberView
	for _, pack := range state.packs {
		if pack.packUnits != nil && pack.ordinal != nil && *pack.ordinal > threshold {
			counted = append(counted, pack)
		}
	}
	n := min(len(counted), 2)
	s := 0
	for _, pack := range counted {
		s = min(s+len(pack.packUnits), runMembers+1)
	}
	var neighbourOK bool
	switch {
	case neighbour == nil:
	case neighbour.sealed && neighbour.keyIndex == nil:
		neighbourOK = neighbour.ordinal != nil // an unattributed sealed frame
	case neighbour.sealed && *neighbour.keyIndex == member.keyIndex:
		neighbourOK = neighbour.isPack || !neighbour.resolved
	}
	breaks := (first > 0 && neighbour != nil && neighbour.ordinal != nil && *neighbour.ordinal == first) ||
		(candidate == nil && first != admitted) ||
		(candidate != nil && (first < admitted || first > *candidate)) ||
		!neighbourOK ||
		(n >= 2 && s >= runMembers+1) ||
		(candidate == nil && !state.uncountedAfter && n == 0)
	if breaks {
		judgement.broken[frame.position] = UnorderedOrRepeated
		return
	}
	state.admittedOrdinal = *frame.ordinal
	state.unresolvedOrdinal = nil
	state.uncountedAfter = false
	state.indexes = append(state.indexes, member)
}

// judgeRuns forms the runs of P8-45 and reports each run whose last pack has no index
// after it. Only the packs whose members are counted form runs: a pack whose inner frame
// fails the fold has no members to weigh or to claim.
func judgeRuns(keyIndex uint64, frames []*memberView, state *keyState, judgement *memberJudgement) {
	var packs []*memberView
	for _, pack := range state.packs {
		if pack.packUnits != nil {
			packs = append(packs, pack)
		}
	}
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
		return
	}
	var ordered []*memberView
	for _, frame := range frames {
		if !frame.transparent {
			ordered = append(ordered, frame)
		}
	}
	following := make(map[int]*memberView, len(ordered))
	for at, frame := range ordered {
		if at+1 < len(ordered) {
			following[frame.position] = ordered[at+1]
		}
	}
	for _, last := range runs {
		after := following[last.position]
		if after == nil || !after.isMemberIndex || after.keyIndex == nil || *after.keyIndex != keyIndex {
			judgement.claims = append(judgement.claims, last.position)
		}
	}
}

// judgeClaims compares the admitted chain of member indexes with its packs (P8-44).
func judgeClaims(state *keyState, judgement *memberJudgement) {
	if len(state.indexes) == 0 {
		return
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
			if pack.packUnits != nil && pack.ordinal != nil && low <= *pack.ordinal && *pack.ordinal <= high {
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
				judgement.claims = append(judgement.claims, current.position)
			}
		}
		for _, pack := range covered {
			for memberOrdinal := range pack.packUnits {
				if !listed[unit{*pack.ordinal, uint64(memberOrdinal)}] {
					judgement.claims = append(judgement.claims, current.position)
				}
			}
		}
		if current.first == 0 {
			return
		}
		previous := byOrdinal[current.first]
		if previous == nil {
			judgement.claims = append(judgement.claims, current.position)
			return
		}
		current = previous
	}
}

// openedMember validates the count, deterministic payload, and strict order
// before the fold uses the index's claims (P8-43).
func openedMember(content, payload []byte) sealedFrameOutcome {
	refuse := func(reason FindingReason) sealedFrameOutcome {
		out := malformedInner(reason)
		out.isMember = true
		return out
	}
	fields, reason := array(content, 2)
	if reason != "" {
		return refuse(reasonCode(reason))
	}
	first, _ := uintValue(fields.next())
	count, _ := uintValue(fields.next())
	end, reason := itemEnd(payload, 0)
	if reason != "" || end != len(payload) {
		return refuse(ReasonWrongLength)
	}
	if reason := grammar(payload); reason != "" {
		return refuse(reasonCode(reason))
	}
	h, reason := typedHead(payload, 4)
	if reason != "" {
		return refuse(reasonCode(reason))
	}
	members := itemValues{remaining: payload[h.end:]}
	result := &memberIndex{first: first}
	for range h.value {
		row, reason := array(members.next(), 3)
		if reason != "" {
			return refuse(reasonCode(reason))
		}
		digest, a := byteValue(row.next(), 32)
		pack, b := uintValue(row.next())
		index, c := uintValue(row.next())
		if reason := firstReason(a, b, c); reason != "" {
			return refuse(reasonCode(reason))
		}
		result.entries = append(result.entries, sealedMember{digest: [32]byte(digest), packOrdinal: pack, memberOrdinal: index})
	}
	if count != h.value {
		return refuse(ReasonInconsistentCounts)
	}
	for index := 1; index < len(result.entries); index++ {
		a, b := result.entries[index-1], result.entries[index]
		order := bytes.Compare(a.digest[:], b.digest[:])
		if order > 0 || order == 0 && (a.packOrdinal > b.packOrdinal || a.packOrdinal == b.packOrdinal && a.memberOrdinal >= b.memberOrdinal) {
			return refuse(ReasonUnorderedOrRepeated)
		}
	}
	return sealedFrameOutcome{isMember: true, member: result}
}
