// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"slices"
	"sort"
)

// This file ports python/src/gts/v2/blobs.py: the units, blobs and values that the
// folded frames of P4 declare, the rebuild of each declaration, and the blob set.

// findingSealScopeViolated is the code of a clear frame that names a unit that only
// sealed packs hold (P8 section 3.4).
const findingSealScopeViolated FindingCode = 53

// blobState is the state of a blob declaration.
type blobState uint8

// The states of a blob declaration.
const (
	blobComplete blobState = iota + 1
	blobIncomplete
	blobUnchecked
	blobExternal
)

// blobLocation is the place of a declaration: the segment, the position of its frame
// and, for a pack member, the index of the member in the directory.
type blobLocation struct {
	segment, position int
	member            int
	hasMember         bool
}

// blobDeclaration is a declaration of a blob: its name, its length, its media type, its
// state and the units that hold it when complete.
type blobDeclaration struct {
	location  blobLocation
	name      blobRef
	length    uint64
	mediaType string
	hasMedia  bool
	state     blobState
	payload   [][]byte
}

// bytes delivers the bytes of the declaration when its unit or rebuild verified.
func (d blobDeclaration) bytes() ([]byte, bool) {
	if d.payload == nil {
		return nil, false
	}
	return bytes.Join(d.payload, nil), true
}

// blobFinding is a finding of the blob frames of a segment.
type blobFinding struct {
	location blobLocation
	code     FindingCode
	reason   FindingReason
	count    uint64
	hasCount bool
}

// blobRebuild is the rebuild charged to one declaration of a recipe or value.
type blobRebuild struct {
	location blobLocation
	outcome  rebuildOutcome
}

// blobSegment is what the blob frames of one segment give: the declarations, the
// rebuilds charged and the findings.
type blobSegment struct {
	declarations []blobDeclaration
	rebuilds     []blobRebuild
	findings     []blobFinding
}

// blobFrameAt is the decoded content of the blob frame at a position.
type blobFrameAt struct {
	position int
	content  *blobContent
}

type valueKey struct {
	digest Digest
	length uint64
}

type valueCandidate struct {
	location blobLocation
	outcome  rebuildOutcome
}

// valueCandidates are the declarations of one value, by segment. Declared and verified
// keep the first of each segment; refused keeps every refusal.
type valueCandidates struct {
	declared, verified, refused []valueCandidate
}

func appendFirst(list []valueCandidate, candidate valueCandidate) []valueCandidate {
	if len(list) == 0 || list[len(list)-1].location.segment != candidate.location.segment {
		return append(list, candidate)
	}
	return list
}

func (v *valueCandidates) add(location blobLocation, outcome rebuildOutcome) {
	candidate := valueCandidate{location, outcome}
	v.declared = appendFirst(v.declared, candidate)
	switch outcome.kind {
	case rebuildVerified:
		v.verified = appendFirst(v.verified, candidate)
	case rebuildRefused:
		v.refused = append(v.refused, candidate)
	}
}

func lessPair(segment, position int, boundary [2]int) bool {
	return segment < boundary[0] || (segment == boundary[0] && position < boundary[1])
}

// before is the first candidate of a segment at or after firstSegment when it stands
// before the boundary.
func candidateBefore(list []valueCandidate, firstSegment int, boundary [2]int) *valueCandidate {
	at := sort.Search(len(list), func(i int) bool { return list[i].location.segment >= firstSegment })
	if at == len(list) {
		return nil
	}
	if where := list[at].location; lessPair(where.segment, where.position, boundary) {
		return &list[at]
	}
	return nil
}

// stateValueScope reuses projected value outcomes across the terms of one graph state.
type stateValueScope struct {
	firstSegment int
	commit       [2]int
	firstRefused map[valueKey]*blobLocation
}

// valueSelection is the outcome of looking for a value before a frame.
type valueSelection struct {
	declared bool
	rebuilt  *rebuildOutcome
	refused  bool
}

// blobRead collects P4 data with one rebuild budget over all segments of a read.
type blobRead struct {
	budget      rebuildBudget
	values      map[valueKey]*valueCandidates
	refused     map[blobLocation]refusedUnits
	stateEnd    map[blobLocation]stateEnd
	stateScopes int
}

type refusedUnits struct {
	units   *unitIndex
	entries []unitEntry
}

type stateEnd struct {
	end   int
	known bool
}

func newBlobRead(rebuiltBytesPerRead uint64) *blobRead {
	return &blobRead{
		budget:   rebuildBudget{limit: rebuiltBytesPerRead},
		values:   make(map[valueKey]*valueCandidates),
		refused:  make(map[blobLocation]refusedUnits),
		stateEnd: make(map[blobLocation]stateEnd),
	}
}

func (r *blobRead) refusedInState(location blobLocation, commit [2]int) bool {
	cached, done := r.stateEnd[location]
	if !done {
		held := r.refused[location]
		end, known := 0, true
		for _, entry := range held.entries {
			position, ok := held.units.firstPosition(entry.digest)
			if !ok {
				known = false
				break
			}
			end = max(end, position)
		}
		cached = stateEnd{end, known}
		r.stateEnd[location] = cached
	}
	return cached.known && lessPair(location.segment, cached.end, commit)
}

// stateDeclaration projects an included blob declaration onto a committed prefix.
func (r *blobRead) stateDeclaration(declaration blobDeclaration, commit [2]int) blobDeclaration {
	if _, refused := r.refused[declaration.location]; refused && !r.refusedInState(declaration.location, commit) {
		declaration.state = blobIncomplete
	}
	return declaration
}

func (r *blobRead) firstStateRefusal(candidates *valueCandidates, state *stateValueScope) *blobLocation {
	at := sort.Search(len(candidates.refused), func(i int) bool { return candidates.refused[i].location.segment >= state.firstSegment })
	for ; at < len(candidates.refused); at++ {
		location := candidates.refused[at].location
		if !lessPair(location.segment, location.position, state.commit) {
			break
		}
		if r.refusedInState(location, state.commit) {
			return &location
		}
	}
	return nil
}

// valueBefore selects an already rebuilt value in the requested segment run. It
// reports whether any candidate was declared and whether any rebuild was refused; in
// a graph state a refusal with missing units becomes incomplete.
func (r *blobRead) valueBefore(digest Digest, length uint64, segment, position, firstSegment int, state *stateValueScope) valueSelection {
	key := valueKey{digest, length}
	candidates := r.values[key]
	if candidates == nil {
		return valueSelection{}
	}
	before := [2]int{segment, position}
	if state != nil {
		firstSegment = state.firstSegment
	}
	declared := candidateBefore(candidates.declared, firstSegment, before)
	verified := candidateBefore(candidates.verified, firstSegment, before)
	selection := valueSelection{declared: declared != nil}
	if verified != nil {
		outcome := verified.outcome
		selection.rebuilt = &outcome
	}
	if state == nil {
		selection.refused = candidateBefore(candidates.refused, firstSegment, before) != nil
		return selection
	}
	first, cached := state.firstRefused[key]
	if !cached {
		first = r.firstStateRefusal(candidates, state)
		state.firstRefused[key] = first
	}
	selection.refused = first != nil && lessPair(first.segment, first.position, before)
	return selection
}

// foldSegment collects the folded P4 frames of a segment in item order; segments are
// processed in file order. sealedPositions are the positions of the sealed frames
// that opened: a clear recipe, value or pack member that names a unit held only in a
// sealed pack gets seal_scope_violated once for its frame (P8 section 8.2).
func (r *blobRead) foldSegment(segment int, frames []blobFrameAt, algorithm uint64, sealedPositions map[int]struct{}) *blobSegment {
	units := newUnitIndex()
	out := &blobSegment{}
	type record struct {
		location blobLocation
		external *externalBlob
		member   *foldPackMember
	}
	var records []record
	for _, frame := range frames {
		switch {
		case frame.content.isPack:
			for index := range frame.content.pack {
				records = append(records, record{location: blobLocation{segment, frame.position, index, true}, member: &frame.content.pack[index]})
			}
		case frame.content.external != nil:
			records = append(records, record{location: blobLocation{segment: segment, position: frame.position}, external: frame.content.external})
		default:
			records = append(records, record{location: blobLocation{segment: segment, position: frame.position}, member: frame.content.member})
		}
	}
	type chunk struct {
		digest   Digest
		location blobLocation
	}
	var chunks []chunk
	referenced := make(map[Digest]struct{})
	verifiedBlobs := make(map[blobLocation][]byte)
	for _, rec := range records {
		if rec.external != nil || rec.member.kind > memberBlob {
			continue
		}
		verified := units.add(rec.location.position, rec.member.digest, rec.member.body)
		if !verified {
			out.findings = append(out.findings, blobFinding{location: rec.location, code: FindingDamagedFrame, reason: ReasonPayloadDigest})
		}
		if rec.member.kind == memberChunk {
			chunks = append(chunks, chunk{rec.member.digest, rec.location})
			continue
		}
		referenced[rec.member.digest] = struct{}{}
		if verified {
			verifiedBlobs[rec.location] = rec.member.body
		}
	}
	for _, rec := range records {
		if rec.external != nil {
			out.declarations = append(out.declarations, blobDeclaration{
				location: rec.location, name: rec.external.name, length: rec.external.length,
				mediaType: rec.external.mediaType, hasMedia: rec.external.hasMedia, state: blobExternal,
			})
			continue
		}
		member := rec.member
		switch member.kind {
		case memberChunk:
			continue
		case memberBlob:
			declaration := blobDeclaration{
				location: rec.location, name: blobRef{algorithm, member.digest}, length: member.totalLength,
				mediaType: member.mediaType, hasMedia: member.hasMedia, state: blobIncomplete,
			}
			if stored, ok := verifiedBlobs[rec.location]; ok {
				declaration.state = blobComplete
				declaration.payload = [][]byte{stored}
			}
			out.declarations = append(out.declarations, declaration)
			continue
		}
		for _, entry := range member.entries {
			referenced[entry.digest] = struct{}{}
		}
		outcome := r.budget.rebuild(units, rec.location.position, member.digest, member.totalLength, member.entries, member.kind == memberRecipe)
		out.rebuilds = append(out.rebuilds, blobRebuild{rec.location, outcome})
		if outcome.kind == rebuildRefused {
			r.refused[rec.location] = refusedUnits{units, member.entries}
		}
		state := rebuildState(rec.location, outcome, &out.findings)
		if member.kind == memberRecipe {
			declaration := blobDeclaration{
				location: rec.location, name: blobRef{algorithm, member.digest}, length: member.totalLength,
				mediaType: member.mediaType, hasMedia: member.hasMedia, state: state,
			}
			if outcome.kind == rebuildVerified {
				declaration.payload = outcome.parts
				if declaration.payload == nil {
					declaration.payload = [][]byte{}
				}
			}
			out.declarations = append(out.declarations, declaration)
			continue
		}
		key := valueKey{member.digest, member.totalLength}
		candidates := r.values[key]
		if candidates == nil {
			candidates = &valueCandidates{}
			r.values[key] = candidates
		}
		candidates.add(rec.location, outcome)
	}
	// A clear recipe, value or pack member that names a unit only sealed frames hold.
	heldClear, heldSealed := make(map[Digest]struct{}), make(map[Digest]struct{})
	for _, rec := range records {
		if rec.external != nil || rec.member.kind > memberBlob {
			continue
		}
		if _, sealed := sealedPositions[rec.location.position]; sealed {
			heldSealed[rec.member.digest] = struct{}{}
		} else {
			heldClear[rec.member.digest] = struct{}{}
		}
	}
	seen := make(map[int]struct{})
	for _, rec := range records {
		if rec.external != nil {
			continue
		}
		if _, sealed := sealedPositions[rec.location.position]; sealed || rec.member.kind <= memberBlob {
			continue
		}
		if _, done := seen[rec.location.position]; done {
			continue
		}
		for _, entry := range rec.member.entries {
			_, inSealed := heldSealed[entry.digest]
			_, inClear := heldClear[entry.digest]
			if inSealed && !inClear {
				seen[rec.location.position] = struct{}{}
				out.findings = append(out.findings, blobFinding{location: rec.location, code: findingSealScopeViolated})
				break
			}
		}
	}
	for _, c := range chunks {
		if _, used := referenced[c.digest]; !used {
			out.findings = append(out.findings, blobFinding{location: c.location, code: FindingUnreferencedUnit})
		}
	}
	return out
}

func rebuildState(location blobLocation, outcome rebuildOutcome, findings *[]blobFinding) blobState {
	switch outcome.kind {
	case rebuildRefused:
		*findings = append(*findings, blobFinding{location: location, code: FindingExceedsCapacity, reason: ReasonTotalRebuilt, count: outcome.count, hasCount: true})
		return blobUnchecked
	case rebuildIncomplete:
		code := FindingDamagedFrame
		if outcome.reason == ReasonChunk {
			code = FindingMissingDependency
		}
		*findings = append(*findings, blobFinding{location: location, code: code, reason: outcome.reason})
		return blobIncomplete
	}
	return blobComplete
}

// blobEntry is an entry of the blob set: a name, the shortest declared length, the
// media types in order of their encoding, and the best state.
type blobEntry struct {
	name       blobRef
	length     uint64
	mediaTypes []string
	state      blobState
}

// present reports whether the file holds the blob.
func (e blobEntry) present() bool { return e.state != blobExternal }

// blobSet is the blob entries of a fold and the locations of its length conflicts.
type blobSet struct {
	entries         []blobEntry
	lengthConflicts []blobLocation
}

func nameEncoding(name blobRef) []byte {
	return append(appendHead([]byte{0x82}, 0, name.algorithm), append([]byte{0x58, 0x20}, name.digest[:]...)...)
}

func textEncoding(text string) []byte { return append(appendHead(nil, 3, uint64(len(text))), text...) }

// makeBlobSet computes the deterministic blob entries and the locations of length
// conflicts.
func makeBlobSet(declarations []blobDeclaration) *blobSet {
	byName := make(map[blobRef][]blobDeclaration)
	var names []blobRef
	for _, declaration := range declarations {
		if _, ok := byName[declaration.name]; !ok {
			names = append(names, declaration.name)
		}
		byName[declaration.name] = append(byName[declaration.name], declaration)
	}
	slices.SortFunc(names, func(a, b blobRef) int { return bytes.Compare(nameEncoding(a), nameEncoding(b)) })
	out := &blobSet{}
	for _, name := range names {
		group := byName[name]
		shortest := group[0].length
		for _, d := range group {
			shortest = min(shortest, d.length)
		}
		var media []string
		states := make(map[blobState]struct{})
		for _, d := range group {
			if d.length != shortest {
				out.lengthConflicts = append(out.lengthConflicts, d.location)
			}
			if d.hasMedia && !slices.Contains(media, d.mediaType) {
				media = append(media, d.mediaType)
			}
			states[d.state] = struct{}{}
		}
		slices.SortFunc(media, func(a, b string) int { return bytes.Compare(textEncoding(a), textEncoding(b)) })
		state := blobExternal
		for _, candidate := range [...]blobState{blobComplete, blobUnchecked, blobIncomplete} {
			if _, ok := states[candidate]; ok {
				state = candidate
				break
			}
		}
		out.entries = append(out.entries, blobEntry{name: name, length: shortest, mediaTypes: media, state: state})
	}
	return out
}
