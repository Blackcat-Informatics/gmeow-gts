// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "slices"

// wireFileFindings are the findings of the file that the wire domains produce
// (python/src/gts/v2/findings.py, `framing_findings`, and the file findings of
// python/src/gts/v2/content.py): the generation dispatch, the framing failures, the
// stop at items_per_read and the failed read.
func (b *resultBuild) wireFileFindings() []stepFinding {
	data := b.wire.data
	var out []stepFinding
	switch b.wire.Dispatch {
	case Empty:
		out = append(out, stepFinding{Finding{Code: FindingEmptyInput}, 1})
	case NotThisFormat, UnsupportedGeneration, FirstGeneration:
		// A first generation input is a read of the first generation reader only
		// where the reader claims both generations; otherwise it is refused.
		code := FindingNotThisFormat
		if b.wire.Dispatch != NotThisFormat {
			code = FindingUnsupportedGeneration
		}
		if end, reason := itemEnd(data, 0); reason == "" {
			out = append(out, stepFinding{Finding{
				Code: code, Offset: uintPointer(0), Length: uintPointer(uint64(end)),
			}, 1})
		}
	}
	type span struct {
		code        FindingCode
		offset, end int
	}
	var spans []span
	add := func(reason Reason, offset, end int) {
		switch reason {
		case TornTail:
			spans = append(spans, span{FindingTornTail, offset, end})
		case UndelimitableInput:
			spans = append(spans, span{FindingUndelimitableInput, offset, end})
		}
	}
	if gap := b.wire.PrefixGap; gap != nil {
		add(gap.Reason, gap.Offset, gap.Offset+gap.Length)
	}
	for _, s := range b.wire.Segments {
		if gap := s.FramingGap; gap != nil {
			add(gap.Reason, gap.Offset, gap.Offset+gap.Length)
		}
		for _, item := range s.Items {
			if item.Kind == DamagedRegion {
				spans = append(spans, span{FindingUndelimitableInput, item.Offset, item.End})
			}
		}
	}
	// The incomplete last item of a read that failed is the failed read, not a torn tail.
	if b.inputs.ReadFailure == nil || b.wire.Stop != TornTail {
		add(b.wire.Stop, b.wire.StopOffset, len(data))
	}
	seen := make(map[span]bool)
	for _, s := range spans {
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, stepFinding{Finding{
			Code: s.code, Offset: uintPointer(uint64(s.offset)), Length: uintPointer(uint64(s.end - s.offset)),
		}, 2})
	}
	if failure := b.inputs.ReadFailure; failure != nil {
		out = append(out, stepFinding{Finding{
			Code: FindingReadFailed, Offset: uintPointer(failure.Offset), Length: uintPointer(failure.Length),
		}, 2})
	}
	if b.wire.Stop == NestingDepth {
		out = append(out, stepFinding{Finding{Code: FindingExceedsCapacity, Reason: ReasonNestingDepth, Offset: uintPointer(uint64(b.wire.StopOffset)), Length: uintPointer(1), Count: uintPointer(nestingLimit + 1)}, 2})
	}
	if b.wire.Stop == ItemLimit {
		out = append(out, stepFinding{Finding{
			Code: FindingExceedsCapacity, Reason: ReasonItemCount,
			Offset: uintPointer(uint64(b.wire.StopOffset)), Length: uintPointer(uint64(len(data) - b.wire.StopOffset)),
			Count: uintPointer(b.capacity.ItemsPerRead + 1),
		}, 2})
	}
	// The refusal of a scan candidate of a first item that is no opener stands in the
	// list of the file, before any item (P7 section 1.4, ORDER).
	if r := b.wire.ResyncRefusal; r != nil {
		out = append(out, stepFinding{Finding{
			Code: FindingExceedsCapacity, Reason: ReasonTotalDecoded, Position: uintPointer(0),
			Offset: uintPointer(uint64(r.Offset)), Length: uintPointer(uint64(r.Length)), Count: uintPointer(r.Count),
		}, 7})
	}
	return out
}

// wireSegmentFindings are the findings of segment index that no frame holds and that
// the wire domains produce (python/src/gts/v2/findings.py, `segment_findings`): the
// findings of the opener, of the lineage, of the items that are not frames and of the
// claims of the closing items.
func (b *resultBuild) wireSegmentFindings(index int) []stepFinding {
	s := b.wire.Segments[index]
	var out []stepFinding
	outcome := s.headerOutcome()
	if outcome == openerUnreadable {
		item := s.Items[0]
		out = append(out, at(FindingMalformedValue, reasonCode(item.Reason), 0, item.Offset, item.End, 3))
	} else {
		if s.Opener.Registry > b.registry {
			out = append(out, stepFinding{Finding{Code: FindingUnsupportedRegistryVersion}, 3})
		}
		out = append(out, b.lineageFindings(index)...)
	}
	out = append(out, b.refusalFindings(s)...)
	for _, found := range b.parity(index).findings {
		if found.Position == nil {
			out = append(out, found)
		}
	}
	if outcome != openerReadable {
		return out
	}
	// A declared profile that the reader does not implement is not checked (P7 section 6,
	// item 3). The checks of an implemented profile are not run by this reader.
	if s.Opener.Profile != 0 && !slices.ContainsFunc(b.inputs.Profiles, func(p ProfileChecks) bool { return p.Profile == s.Opener.Profile }) {
		out = append(out, stepFinding{Finding{
			Code:    FindingProfileNotChecked,
			Subject: &Subject{Kind: SubjectProfile, Value: s.Opener.Profile},
		}, findingStep(FindingProfileNotChecked, 0)})
	}
	for position, item := range s.Items {
		switch item.Kind {
		case OpaqueItem:
			if item.Reason == UnknownItemKind {
				out = append(out, stepFinding{Finding{
					Code: FindingUnknownEnumerationValue, Reason: ReasonUnknownItemKind,
					Subject:  &Subject{Kind: SubjectItemKind, Value: b.itemKind(item)},
					Position: uintPointer(uint64(position)),
				}, 4})
			} else if item.Reason != "" {
				out = append(out, at(FindingMalformedValue, reasonCode(item.Reason), position, item.Offset, item.End, 4))
			}
		case OffsetsItem, LocatorItem, SnapshotLocatorItem:
			switch {
			case item.Reason != "":
				out = append(out, at(FindingMalformedValue, reasonCode(item.Reason), position, item.Offset, item.End, 4))
			case item.ClosingClaimFailure != "":
				out = append(out, stepFinding{Finding{
					Code: FindingIndexClaimFailed, Reason: reasonCode(item.ClosingClaimFailure),
					Position: uintPointer(uint64(position)),
				}, findingStep(FindingIndexClaimFailed, 0)})
			}
		}
	}
	return out
}

// refusalFindings are the exceeds_capacity findings of the resync openers and parity
// candidates that the total decoded length refused (P1 "Finding a resync item where
// framing is lost"; P5 section 7.2), each at the position of the item in which the
// candidate begins, or the position the next item would have.
func (b *resultBuild) refusalFindings(s Segment) []stepFinding {
	type refusal struct {
		offset, length int
		count          uint64
	}
	var refusals []refusal
	for _, r := range [...]*ResyncRefusal{s.ResyncRefusal, s.ParityRefusal} {
		if r != nil {
			refusals = append(refusals, refusal{r.Offset, r.Length, r.Count})
		}
	}
	var out []stepFinding
	for _, r := range refusals {
		position := 0
		for _, item := range s.Items {
			if item.End <= r.offset {
				position++
			}
		}
		out = append(out, stepFinding{Finding{
			Code: FindingExceedsCapacity, Reason: ReasonTotalDecoded,
			Position: uintPointer(uint64(position)), Offset: uintPointer(uint64(r.offset)),
			Length: uintPointer(uint64(r.length)), Count: uintPointer(r.count),
		}, 7})
	}
	return out
}

// itemKind is the kind number of an item that is not a header, resync item or frame:
// element 1 of its array, which the classifier read as a uint.
func (b *resultBuild) itemKind(item Item) uint64 {
	body := b.wire.data[item.Offset:item.End]
	h, _ := readHead(body, 0)
	kind, _ := readHead(body, h.end)
	return kind.value
}

// wireFrameFindings are the findings of the frame at position of segment index that
// the wire checks give it (python/src/gts/v2/findings.py, `frame_findings`): the
// envelope, the link, the payload, the stored check and the signatures. A parity
// frame has its own findings and none of these.
func (b *resultBuild) wireFrameFindings(index, position int) []stepFinding {
	out := frameWireFindings(b.wire.Segments[index].Items[position], position)
	for _, found := range b.parity(index).findings {
		if found.Position != nil && *found.Position == uint64(position) {
			out = append(out, found)
		}
	}
	return out
}

func frameWireFindings(item Item, position int) []stepFinding {
	frame := item.Frame
	var out []stepFinding
	if frame.Type != parityType {
		malformed := frame.Malformed
		if malformed != "" {
			step := 4
			if malformed == CodecConstraint {
				step = 7
			}
			out = append(out, at(FindingMalformedValue, reasonCode(malformed), position, item.Offset, item.End, step))
		}
		switch {
		case malformed == "" && frame.Link == Broken:
			out = append(out, at(FindingChainBreak, 0, position, item.Offset, item.End, 5))
		case frame.Link == Healed:
			out = append(out, at(FindingHealedLink, 0, position, item.Offset, item.End, 5))
		}
		payload := frame.Payload
		switch {
		case payload.State == Damaged && slices.Contains([]Reason{DecodeFailed, DecodedLength, PayloadDigest, ReferenceTarget}, payload.Reason):
			out = append(out, at(FindingDamagedFrame, reasonCode(payload.Reason), position, item.Offset, item.End, 7))
		case frame.inherited:
			// The original target finding identifies the refusal (P1-40c).
		case payload.State == Unchecked && slices.Contains([]Reason{StoredSize, DecodedSize, TotalDecoded, NestingDepth}, payload.Reason):
			found := at(FindingExceedsCapacity, reasonCode(payload.Reason), position, item.Offset, item.End, 7)
			found.Count = uintPointer(payload.Count)
			out = append(out, found)
		case payload.State == Unchecked && payload.Reason == UnknownCodec:
			out = append(out, stepFinding{Finding{
				Code: FindingUnknownEnumerationValue, Reason: ReasonUnknownCodec,
				Subject:  &Subject{Kind: SubjectCodec, Value: frame.codecSubject},
				Position: uintPointer(uint64(position)),
			}, 7})
		}
		if frame.StoredMatches != nil && !*frame.StoredMatches {
			out = append(out, at(FindingStoredCheckMismatch, 0, position, item.Offset, item.End, 6))
		}
	}
	for _, signature := range frame.Signatures {
		code := FindingSignatureInvalid
		switch signature.Status {
		case SignatureValid:
			continue
		case SignatureUnverified:
			code = FindingSignatureUnverified
		}
		out = append(out, stepFinding{Finding{
			Code: code, Reason: signatureReasonCodes[signature.Reason],
			Subject:  &Subject{Kind: SubjectSignatureAlgorithm, Value: signature.Algorithm},
			Position: uintPointer(uint64(position)),
		}, 20})
	}
	return out
}

// lineageFindings are the findings of the lineage of segment index (P1, "Lineage"):
// the comparison of the lineage of the opener with the segment before it.
func (b *resultBuild) lineageFindings(index int) []stepFinding {
	s := b.wire.Segments[index]
	declared := s.Opener.Lineage
	switch {
	case declared == nil:
		if index == 0 {
			return nil
		}
		return []stepFinding{{Finding{Code: FindingLineageBegins}, 3}}
	case s.Opener.ID == nil:
		return nil
	case index == 0:
		return []stepFinding{{Finding{Code: FindingLineageMismatch, Reason: ReasonOrdinal}, 3}}
	}
	previous := b.wire.Segments[index-1]
	if previous.Items[0].Reason != "" || previous.Head == nil {
		return nil
	}
	var out []stepFinding
	if string(declared.PreviousHead) != string(previous.Head[:]) {
		out = append(out, stepFinding{Finding{Code: FindingLineageMismatch, Reason: ReasonHead}, 3})
	}
	if before := previous.Opener.Lineage; before != nil && (before.Ordinal == ^uint64(0) || declared.Ordinal != before.Ordinal+1) {
		out = append(out, stepFinding{Finding{Code: FindingLineageMismatch, Reason: ReasonOrdinal}, 3})
	}
	return out
}
