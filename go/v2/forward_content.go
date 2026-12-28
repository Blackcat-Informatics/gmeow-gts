// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "math"

// forwardContent retains the current dictionary cursor and fold control flags.
// The results and payloads of a decided frame belong to the consumer.
type forwardContent struct {
	graph  forwardGraph
	crypto *forwardCrypto
	formed *formedBudget
	fold   segmentFold
	// stores are the string indexes and the judged claims of every segment of the stream, in order.
	stores []*stringIndexStore
}

func (r *forwardContent) segment(ordinal int, item Item, opener Opener) {
	r.crypto.segment(opener)
	r.graph.segment(ordinal)
	segment := &Segment{Opener: opener, Items: []Item{item}}
	if r.formed == nil {
		r.formed = &formedBudget{limit: r.crypto.payloads.capacity.FormedBytesPerRead}
	}
	r.formed.scope = nil
	if segment.hostileScope(&r.crypto.payloads) != nil {
		r.formed.scope = &formedBudget{limit: r.crypto.payloads.marks.FormedBytesPerRead}
	}
	reader := max(uint64(1), r.crypto.payloads.capacity.RegistryVersion)
	r.fold = segmentFold{
		build:   &resultBuild{capacity: r.crypto.payloads.capacity, registry: reader, work: r.crypto.work},
		segment: segment, ordinal: ordinal, docDoubt: math.MaxInt, stoppedAt: -1,
		graph: newGraphContent(r.formed, opener.Registry > reader),
	}
	if min(opener.Registry, reader) >= 3 {
		r.fold.strings = &stringIndexStore{segment: ordinal, claims: newClaimStore(r.graph.dictionary)}
		r.stores = append(r.stores, r.fold.strings)
	}
}

// decidedContent contains the handover from R11/R12 plus the eligible ordinary
// signatures of R20. Its findings and frame content all concern this frame.
type decidedContent struct {
	indexRoot    *Digest
	firstSealing bool
	// canonicalConflict is the finding of a header with canonical present, at the first
	// keys or sealed frame of its segment (P8-28).
	canonicalConflict *stepFinding
	arrivals          []ArrivalItem
	sealing           bool
	reader            uint64 // The registry version of the reader.
	content           *segmentContent
	findings          []contentFinding
	sealFindings      []stepFinding
	sealed            sealedFrameOutcome
	resolution        *KeyResolution
	resolutionAt      int
}

// decide runs only after its wire frame and, for a keys frame, its layout witness
// are known. wireOrdinal is the ordinary frame ordinal assigned in physical order.
func (r *forwardContent) decide(item Item, declaration *keyDeclaration, position, next int, wireOrdinal uint64) (decidedContent, error) {
	wire := item.Frame
	fold := &r.fold
	out := decidedContent{sealing: r.crypto.payloads.capacity.RegistryVersion >= 2, reader: fold.build.registry, content: newSegmentContent(fold.segment.Opener.Registry)}
	opened := newSealedOpening()
	if out.sealing && (wire.Type == keysType || wire.Type == sealedType) {
		out.firstSealing = !fold.sealedSegment
		if header := fold.segment.Items[0]; out.firstSealing && fold.segment.Opener.Canonical != 0 {
			note := at(FindingMalformedValue, ReasonForbiddenCombination, 0, header.Offset, header.End, sealedFindingStep)
			out.canonicalConflict = &note
		}
		fold.sealedSegment = true
	}
	var previous int
	if r.crypto.table != nil {
		previous = len(r.crypto.table.entries)
	}
	sealed, err := r.crypto.open(item, declaration, position, next, wireOrdinal, fold.stopped, func(at int, key KeyResolution) {
		out.resolutionAt = at
		out.resolution = &key
	})
	if err != nil {
		return decidedContent{}, err
	}
	out.sealed = sealed
	if index, ok := sealedKeyIndex(item); ok && r.crypto.table != nil {
		if out.resolution != nil && out.resolution.Status == KeyNotHeld {
			use, _ := r.crypto.table.uses.get(index)
			use.missing = true
			r.crypto.table.uses.set(index, use)
		} else if use, _ := r.crypto.table.uses.get(index); use.missing {
			out.resolutionAt = use.first
			out.resolution = &KeyResolution{Status: KeyNotHeld, SealedFrames: use.count}
		}
	}
	if wire.Type == keysType && r.crypto.table != nil {
		opened.applied[position] = len(r.crypto.table.entries) > previous
		for _, issue := range wire.RecipientIssues {
			found := fold.build.frameFinding(fold.ordinal, position, FindingMalformedValue, reasonCode(issue.Reason))
			found.Offset, found.Length = uintPointer(uint64(item.Offset)), uintPointer(uint64(item.End-item.Offset))
			out.sealFindings = append(out.sealFindings, stepFinding{found.Finding, sealedFindingStep})
		}
	}
	opened.hold(position, sealed)
	if sealed.finding.Code != 0 {
		found := sealed.finding
		found.Position = uintPointer(uint64(position))
		if statesExtent(found.Code) {
			found.Offset, found.Length = uintPointer(uint64(item.Offset)), uintPointer(uint64(item.End-item.Offset))
		}
		out.sealFindings = append(out.sealFindings, stepFinding{found, sealedFindingStep})
	}
	fold.out, fold.findings, fold.opened, fold.table = out.content, &out.findings, opened, r.crypto.table
	err = fold.foldDecided(frameAt{position: position, frame: wire}, wireOrdinal)
	fold.out, fold.findings, fold.opened, fold.table = nil, nil, nil, nil
	fold.segment.foldedSuppressItems = nil
	if err != nil {
		return decidedContent{}, err
	}
	r.graph.observe(&out, fold.ordinal, position)
	if wire.isIndex() && !fold.sealedSegment && envelopeHolds(wire) && wire.Link != Broken && wire.Payload.State == Verified &&
		checkIndexPayload(wire.Payload.Decoded, fold.segment.Opener.Registry, fold.build.registry, wire.structural, fold.stopped) == nil {
		claims, root := readForwardIndex(wire.Payload.Decoded, wire.structural, fold.ordinal, position)
		out.arrivals = append(out.arrivals, claims...)
		out.indexRoot = &root
	}
	return out, nil
}
