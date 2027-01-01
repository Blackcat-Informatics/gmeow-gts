// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"cmp"
	"slices"
)

// StreamPoint is the P7 §3.8 value for the received input point. Its saved
// records and arrival values belong to the caller.
type StreamPoint struct {
	At      uint64
	End     bool
	Result  ReadResult
	Listing []ArrivalItem
}

// forwardFrameDelta carries an immutable frame result and the current aggregate
// counters. The uncommitted-tail finding can move or disappear at a later
// boundary, so it travels separately from the permanent findings of the frame.
type forwardFrameDelta struct {
	firstSealing                       bool
	canonicalConflict                  *stepFinding
	unfoldedSuppress, unopenedSealed   bool
	unauthenticatedSuppress            uint64
	integrity                          IntegrityState
	resolution                         *KeyResolution
	resolutionAt                       int
	position                           int
	frame                              FrameResult
	arrivals                           []ArrivalItem
	transparency                       bool
	tailStart                          int
	tailCount                          uint64
	anchored, committed, authenticated uint64
	authenticity                       AuthenticityState
	end                                FileEnd
}

func (p *forwardProgress) describe(h frameHandover, segment int, trusted map[Digest]bool) forwardFrameDelta {
	wire := h.frame.item.Frame
	pos := h.frame.position
	inner := wire
	if h.checks.sealed.frame != nil {
		inner = h.checks.sealed.frame
	}
	content := h.checks.content
	_, foldedSuppress := content.foldedRecords[pos]
	wireFindings := append(frameWireFindings(h.frame.item, pos), wire.parityFindings...)
	if root := h.checks.indexRoot; root != nil {
		count, head, ok := indexContent(wire.Content)
		if !ok || count != p.commits.prefix.count-1 || head != p.head {
			wireFindings = append(wireFindings, indexFinding(pos, ReasonIndexHead))
		}
		if *root != p.commits.prefix.root() {
			wireFindings = append(wireFindings, indexFinding(pos, ReasonIndexRoot))
		}
	}
	if wire.EffectiveID != nil {
		p.head = *wire.EffectiveID
	}
	mismatch, signatures := p.observe(h.frame.item, pos, foldedSuppress && inner.Type == suppressType, trusted)
	fold := FoldRecord{Tag: FoldTagFolded}
	if reason, opaque := content.reasons[pos]; opaque {
		fold = FoldRecord{Tag: FoldTagOpaque, Reason: reason}
	} else {
		switch wire.Type {
		case commitType, indexType, parityType, snapshotType, certificationType, structuralIndexType, summaryType, statePageType, executableType, stringIndexType, sourceIndexType:
			fold.Tag = FoldTagNotContent
		}
	}
	payload := wire.Payload
	if h.checks.sealed.payload != nil {
		payload = *h.checks.sealed.payload
	}
	if mismatch.CountMismatch {
		wireFindings = append(wireFindings, stepFinding{Finding{Code: FindingCommitCountMismatch, Position: uintPointer(uint64(pos)), Count: uintPointer(mismatch.ExpectedCount)}, 13})
	}
	if mismatch.RootMismatch {
		wireFindings = append(wireFindings, stepFinding{Finding{Code: FindingCommitRootMismatch, Position: uintPointer(uint64(pos))}, 13})
	}
	var contentNotes []Finding
	for _, note := range h.checks.findings {
		note.describeItem(h.frame.item)
		contentNotes = append(contentNotes, note.Finding)
	}
	frame := FrameResult{
		Position: uint64(pos), Offset: uint64(h.frame.item.Offset), Length: uint64(h.frame.item.End - h.frame.item.Offset),
		FrameType: h.frame.item.frameType(), Link: linkState(wire.Link), Payload: payloadRecord(payload), Stored: storedState(wire.StoredMatches),
		Signatures: signatures, Fold: fold, Findings: joinFrameFindings(pos, h.checks.reader, wire.Type, wireFindings, h.checks.sealFindings, contentNotes),
		refusedBeforeContent: wire.refusedBeforeContent(),
	}
	for _, entry := range content.blobs {
		b := entry.content
		if b.member != nil && (b.member.kind == memberRecipe || b.member.kind == memberValue) {
			frame.Rebuilds = append(frame.Rebuilds, RebuildResult{State: RebuildState{Tag: RebuildTagNotRun}})
		}
		for index, m := range b.pack {
			if m.kind == memberRecipe || m.kind == memberValue {
				member := uint64(index)
				frame.Rebuilds = append(frame.Rebuilds, RebuildResult{Member: &member, State: RebuildState{Tag: RebuildTagNotRun}})
			}
		}
	}
	integrity := IntegrityIntact
	if !wire.Transparent {
		switch {
		case wire.Malformed != "" && wire.Type != parityType || frame.Link != LinkStateLinked && frame.Link != LinkStateHealed || frame.Payload.Tag == PayloadTagDamaged:
			integrity = IntegrityDamaged
		case frame.Payload.Tag == PayloadTagUnchecked || len(frame.Rebuilds) != 0:
			integrity = IntegrityIntactUnchecked
		}
		for _, finding := range frame.Findings {
			integrity = integrityAfter(integrity, finding)
		}
	}
	_, foldedRecord := content.foldedRecords[pos]
	return forwardFrameDelta{firstSealing: h.checks.firstSealing, canonicalConflict: h.checks.canonicalConflict, position: pos, frame: frame, arrivals: h.blobArrivals(segment), transparency: wire.Transparent,
		integrity: integrity, unfoldedSuppress: wire.Type == suppressType && !foldedRecord, unopenedSealed: h.checks.sealing && wire.Type == sealedType && fold.Tag == FoldTagOpaque,
		unauthenticatedSuppress: p.eligible.suppress - p.authenticated.suppress, resolution: h.checks.resolution, resolutionAt: h.checks.resolutionAt,
		tailStart: p.commits.tailStart, tailCount: p.commits.tailCount, anchored: p.anchored, committed: p.commits.committed,
		authenticated: p.authenticated.frames, authenticity: p.authenticity(), end: p.end}
}

// forwardResults accumulates handed-over observations for a consumer that wants
// full results at stream points. No streaming parser borrows its slices.
type forwardResults struct {
	priorSuppress uint64
	result        ReadResult
	listing       []ArrivalItem
	tailPosition  int
	// ordered is true while the findings of the current segment are in the order
	// of their steps.
	ordered bool
	// pendingProfile holds profile findings whose frame a pending decision still holds back.
	pendingProfile []profileNote
}

type profileNote struct {
	finding Finding
	restate bool
	onFrame bool
}

// placeProfile puts a profile finding in the list of the frame at its position, or in the
// segment's list for an item that is not a frame, at the step PROFILE CHECKS.
func (r *forwardResults) placeProfile(note profileNote) {
	f := note.finding
	s := &r.result.File.Segments[len(r.result.File.Segments)-1]
	if !note.onFrame {
		r.noteSegment(s, stepFinding{f, findingStep(f.Code, 0)})
		return
	}
	at, found := slices.BinarySearchFunc(s.Frames, *f.Position, func(frame FrameResult, p uint64) int {
		return cmp.Compare(frame.Position, p)
	})
	if !found {
		r.pendingProfile = append(r.pendingProfile, note)
		return
	}
	frame := &s.Frames[at]
	if note.restate {
		frame.Findings = slices.DeleteFunc(slices.Clone(frame.Findings), func(old Finding) bool {
			return old.Code == FindingProfileViolation && old.Subject != nil && f.Subject != nil && *old.Subject.Check == *f.Subject.Check
		})
	}
	frame.Findings = placeFindings([]stepFinding{{f, findingStep(f.Code, 0)}}, frame.Findings)
}

func newForwardResults(capacity ReadCapacity, inputs ReadInputs) forwardResults {
	capacity.Access = AccessForward
	keys := canonicalInputs(inputs)
	for i := range keys.HeldKeys {
		keys.HeldKeys[i].PublicKey = slices.Clone(keys.HeldKeys[i].PublicKey)
	}
	readers := ReadersSecondOnly
	if inputs.ReadFirstGenerationPoint != nil {
		readers = ReadersFirstAndSecond
	}
	r := ReadResult{Readers: readers, RegistryVersion: max(1, capacity.RegistryVersion), Profiles: canonicalProfiles(inputs.Profiles), Capacity: capacity, Inputs: keys,
		File: FileResult{Tag: FileTagSecondGeneration, Visible: Visibility{Complete: true}, End: EndNoCommit}}
	if inputs.Marks != nil {
		limits := *inputs.Marks
		r.Marks = &limits
	}
	return forwardResults{result: r, tailPosition: -1}
}

func (r *forwardResults) begin(s SegmentResult) {
	r.result.File.Segments = append(r.result.File.Segments, s)
	r.result.File.End = EndNoCommit
	r.tailPosition, r.ordered = -1, false
	r.priorSuppress = r.result.File.Visible.UnauthenticatedSuppress
}

func (r *forwardResults) accept(delta forwardFrameDelta) {
	file := &r.result.File
	s := &file.Segments[len(file.Segments)-1]
	s.AnchoredFrames, s.CommittedFrames, s.AuthenticatedFrames = delta.anchored, delta.committed, delta.authenticated
	s.Authenticity, file.End = delta.authenticity, delta.end
	if s.Integrity != IntegrityNotChecked {
		s.Integrity = max(s.Integrity, delta.integrity)
	}
	if delta.unfoldedSuppress {
		file.Visible.UnfoldedSuppress++
	}
	if delta.unopenedSealed {
		file.Visible.UnopenedSealed++
	}
	file.Visible.UnauthenticatedSuppress = r.priorSuppress + delta.unauthenticatedSuppress
	file.Visible.Complete = file.Visible.UnfoldedSuppress == 0 && file.Visible.UnopenedSealed == 0
	frame := delta.frame
	locate := func(pos uint64) (int, bool) {
		return slices.BinarySearchFunc(s.Frames, pos, func(f FrameResult, p uint64) int {
			switch {
			case f.Position < p:
				return -1
			case f.Position > p:
				return 1
			}
			return 0
		})
	}
	if delta.firstSealing {
		if note := delta.canonicalConflict; note != nil {
			r.noteSegment(s, *note)
			s.Integrity = IntegrityDamaged
		}
		for i := range s.Frames {
			index := &s.Frames[i]
			if index.FrameType == nil {
				continue
			}
			structural := *index.FrameType == structuralIndexType && s.RegistryVersion != nil && min(*s.RegistryVersion, r.result.RegistryVersion) >= 3
			if *index.FrameType != indexType && !structural {
				continue
			}
			if index.Fold.Tag != FoldTagOpaque {
				file.LeftOut++
			}
			// The prohibited index is not checked, so what its payload and its claims gave
			// is withdrawn. A malformed_value of an earlier check stays, and is then the
			// only one of the item (P8-28, P1-9).
			index.Findings = slices.DeleteFunc(slices.Clone(index.Findings), func(f Finding) bool {
				return f.Code == FindingIndexClaimFailed || f.Code == FindingUnknownEnumerationValue && f.Reason == ReasonUnknownFrameType ||
					f.Code == FindingMalformedValue && !index.refusedBeforeContent
			})
			index.Fold = FoldRecord{Tag: FoldTagOpaque, Reason: OpaqueMalformed}
			if !index.refusedBeforeContent {
				index.forbid()
			}
			s.Integrity = IntegrityDamaged
		}
	}
	if r.tailPosition >= 0 {
		at, _ := locate(uint64(r.tailPosition))
		s.Frames[at].Findings = slices.DeleteFunc(slices.Clone(s.Frames[at].Findings), func(f Finding) bool { return f.Code == FindingUncommittedTail })
		r.tailPosition = -1
	}
	at, _ := locate(frame.Position)
	s.Frames = slices.Insert(s.Frames, at, frame)
	if delta.transparency {
		at, _ := slices.BinarySearch(s.TransparentFrames, frame.Position)
		s.TransparentFrames = slices.Insert(s.TransparentFrames, at, frame.Position)
	}
	if delta.tailCount != 0 {
		at, _ := locate(uint64(delta.tailStart))
		finding := Finding{Code: FindingUncommittedTail, Position: uintPointer(uint64(delta.tailStart)), Count: uintPointer(delta.tailCount)}
		s.Frames[at].Findings = placeFindings([]stepFinding{{finding, 13}}, s.Frames[at].Findings)
		r.tailPosition = delta.tailStart
	}
	if frame.Fold.Tag == FoldTagOpaque {
		file.LeftOut++
	}
	if resolution := delta.resolution; resolution != nil {
		at, found := locate(uint64(delta.resolutionAt))
		if found {
			target := &s.Frames[at]
			target.Findings = slices.DeleteFunc(slices.Clone(target.Findings), func(f Finding) bool { return f.Code == FindingSegmentKeyMissing })
			target.Findings = placeFindings(keyResolutionFindings(nil, delta.resolutionAt, resolution), target.Findings)
		}
	}
	r.listing = append(r.listing, delta.arrivals...)
	waiting := r.pendingProfile
	r.pendingProfile = nil
	for _, note := range waiting {
		r.placeProfile(note)
	}
}

// forbid adds the malformed_value of forbidden_combination that the content phase gives the
// frame for the items around it.
func (f *FrameResult) forbid() {
	f.Findings = placeFindings([]stepFinding{at(FindingMalformedValue, ReasonForbiddenCombination, int(f.Position), int(f.Offset), int(f.Offset+f.Length), sealedFindingStep)}, f.Findings)
}

// misplaceCertification refuses the admitted certification of the last segment, which is the
// first item after the opener, for the items after it (P11 section 1.1, step 4).
func (r *forwardResults) misplaceCertification() {
	file := &r.result.File
	s := &file.Segments[len(file.Segments)-1]
	frame := &s.Frames[0]
	frame.Fold = FoldRecord{Tag: FoldTagOpaque, Reason: OpaqueMalformed}
	frame.forbid()
	file.LeftOut++
	s.Integrity = IntegrityDamaged
}

// Snapshot copying belongs to the consumer. The parser never copies its
// history at each boundary. Every slice and optional value exposed by a
// snapshot is independent of the live reader and previous snapshots.
func (r *forwardResults) point(at uint64, end bool) StreamPoint {
	result := r.result
	result.Marks = cloneOption(result.Marks)
	result.Profiles = slices.Clone(result.Profiles)
	result.Inputs.TrustedKeys = slices.Clone(result.Inputs.TrustedKeys)
	result.Inputs.HeldKeys = slices.Clone(result.Inputs.HeldKeys)
	for i := range result.Inputs.HeldKeys {
		k := &result.Inputs.HeldKeys[i]
		k.PublicKey = slices.Clone(k.PublicKey)
	}
	result.File.FirstGeneration = slices.Clone(result.File.FirstGeneration)
	result.File.Segments = slices.Clone(result.File.Segments)
	for i := range result.File.Segments {
		result.File.Segments[i] = copySegmentResult(result.File.Segments[i])
	}
	result.File.Findings = cloneFindings(result.File.Findings)
	result.File.ContentDigest = cloneOption(result.File.ContentDigest)
	listing := slices.Clone(r.listing)
	terms := make(map[*TermValue]*TermValue)
	for i := range listing {
		l := &listing[i]
		l.Open = slices.Clone(l.Open)
		l.Value.Frame = cloneOption(l.Value.Frame)
		l.Value.Binding = cloneBinding(l.Value.Binding)
		l.Value.Entry = cloneEntry(l.Value.Entry)
		l.Value.IndexClaim = cloneIndexClaim(l.Value.IndexClaim)
		l.Value.Term = cloneStreamTerm(l.Value.Term, terms)
		l.Value.Row = cloneOption(l.Value.Row)
		if row := l.Value.Row; row != nil {
			row.Columns = slices.Clone(row.Columns)
			row.GraphID = cloneOption(row.GraphID)
			row.Graph = cloneStreamTerm(row.Graph, terms)
			row.Terms = slices.Clone(row.Terms)
			for j, v := range row.Terms {
				row.Terms[j] = cloneStreamTerm(v, terms)
			}
		}
		l.Value.Unit = cloneOption(l.Value.Unit)
		if u := l.Value.Unit; u != nil {
			u.Bytes = slices.Clone(u.Bytes)
		}
		l.Value.Declaration = cloneOption(l.Value.Declaration)
		if d := l.Value.Declaration; d != nil {
			d.MemberKind = cloneOption(d.MemberKind)
			d.MediaType = cloneOption(d.MediaType)
			d.Entries = slices.Clone(d.Entries)
		}
	}
	return StreamPoint{At: at, End: end, Result: result, Listing: listing}
}

func copySegmentResult(s SegmentResult) SegmentResult {
	s.HeaderIdentifier = cloneOption(s.HeaderIdentifier)
	s.RegistryVersion = cloneOption(s.RegistryVersion)
	s.HashAlgorithm = cloneOption(s.HashAlgorithm)
	s.Profile = cloneOption(s.Profile)
	s.Canonical.FirstDifference = cloneOption(s.Canonical.FirstDifference)
	s.ContentDigest = cloneOption(s.ContentDigest)
	s.Frames = slices.Clone(s.Frames)
	for j := range s.Frames {
		s.Frames[j] = copyFrameResult(s.Frames[j])
	}
	s.TransparentFrames = slices.Clone(s.TransparentFrames)
	s.Findings = cloneFindings(s.Findings)
	return s
}

func copyFrameResult(f FrameResult) FrameResult {
	f.FrameType = cloneOption(f.FrameType)
	f.Stored = cloneOption(f.Stored)
	f.Signatures = slices.Clone(f.Signatures)
	f.Findings = cloneFindings(f.Findings)
	f.Rebuilds = slices.Clone(f.Rebuilds)
	for k := range f.Rebuilds {
		f.Rebuilds[k].Member = cloneOption(f.Rebuilds[k].Member)
	}
	return f
}

func cloneOption[T any](src *T) *T {
	if src == nil {
		return nil
	}
	dst := *src
	return &dst
}

func cloneFindings(src []Finding) []Finding {
	dst := slices.Clone(src)
	for i := range dst {
		f := &dst[i]
		f.Subject = cloneOption(f.Subject)
		if f.Subject != nil {
			f.Subject.Check = cloneOption(f.Subject.Check)
		}
		f.Position = cloneOption(f.Position)
		f.Offset = cloneOption(f.Offset)
		f.Length = cloneOption(f.Length)
		f.Count = cloneOption(f.Count)
	}
	return dst
}

// openingSegment constructs the unaggregated segment report at the opener.
// All byte-dependent resync and lineage observations precede this step.
func openingSegment(ordinal int, item Item, opener Opener, report OpenerResult, notes []Finding) SegmentResult {
	s := Segment{Items: []Item{item}, Opener: opener}
	registry, algorithm, profile := openerHeader(s)
	result := SegmentResult{Ordinal: uint64(ordinal), Offset: uint64(item.Offset), Length: uint64(item.End - item.Offset),
		Opener: report, RegistryVersion: registry, HashAlgorithm: algorithm, Profile: profile, HeaderIdentifier: opener.ID,
		Authenticity: AuthenticityUnauthenticated, Integrity: IntegrityIntact, Canonical: notClaimed(), Findings: notes}
	switch s.headerOutcome() {
	case openerLinksUnavailable:
		result.Integrity = IntegrityNotChecked
	case openerUnreadable:
		result.Integrity = IntegrityDamaged
	}
	if canonicalClaimed(s) {
		result.Canonical = uncheckedCanonical(UncheckedAccess).result
	}
	return result
}

// Each dictionary node is copied once even when many rows or triples share it.
func cloneStreamTerm(src *TermValue, seen map[*TermValue]*TermValue) *TermValue {
	if src == nil {
		return nil
	}
	if copy, ok := seen[src]; ok {
		return copy
	}
	dst := *src
	seen[src] = &dst
	dst.DatatypeID = cloneOption(src.DatatypeID)
	dst.Datatype = cloneStreamTerm(src.Datatype, seen)
	dst.Reference = cloneOption(src.Reference)
	dst.Scalar = cloneOption(src.Scalar)
	if dst.Scalar != nil {
		dst.Scalar.Octets = slices.Clone(dst.Scalar.Octets)
	}
	for j, child := range src.Components {
		dst.Components[j] = cloneStreamTerm(child, seen)
	}
	return &dst
}
