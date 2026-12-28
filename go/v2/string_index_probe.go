// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "bytes"

// StringEvidence is what a read retains for the P7 section 3.9b probe: the admitted
// string indexes with the verdict of their comparison, bound to the exact input.
type StringEvidence struct {
	indexes      []*stringIndex
	data         []byte
	digest       *Digest
	literalLimit uint64
	registry     uint64
	// claims are the verdicts on the summaries and the source indexes, by segment.
	claims [][]indexClaim
}

// StringIndexTarget is the target tuple of a probe: an occurrence by ordinary position
// and pack member, with the name and length of its unit.
type StringIndexTarget struct {
	Position uint64
	Member   *uint64
	Name     BlobName
	Length   uint64
}

// StringIndexSelection is the plan of a probe: the decision, the target as given, the
// identifier of the index when it is reported, and the signer of an exclusion.
type StringIndexSelection struct {
	Decision StringDecision
	Target   StringIndexTarget
	Index    *Digest
	Signer   *Digest
}

// StringEvidence returns the string indexes of this read, or nil when the read kept
// none: a reader below registry version 3, or a read whose evidence was not retained.
func (r ReadResult) StringEvidence() *StringEvidence { return r.strings }

func collectStringEvidence(stores []*stringIndexStore, capacity ReadCapacity, data []byte, digest *Digest) *StringEvidence {
	if capacity.RegistryVersion < 3 {
		return nil
	}
	evidence := &StringEvidence{literalLimit: capacity.DecodedBytesPerFrame, registry: capacity.RegistryVersion, data: data, digest: digest}
	evidence.claims = make([][]indexClaim, len(stores))
	for i, store := range stores {
		if store != nil {
			evidence.indexes = append(evidence.indexes, store.indexes...)
			evidence.claims[i] = store.claims.claims
		}
	}
	return evidence
}

// SelectStringIndex probes one occurrence with the retained evidence of result (P7
// section 3.9b). data is the exact immutable input that the read consumed. No target
// body is read, no signature is checked and no key outside the evidence is used. Any
// evidence that does not bind to data, to the segment or to the target gives unknown
// with no identifier.
func SelectStringIndex(data []byte, result ReadResult, segment int, target StringIndexTarget, literal []byte, probeLimit uint64) StringIndexSelection {
	unknown := StringIndexSelection{Decision: StringUnknown, Target: target}
	evidence := result.strings
	if evidence == nil || evidence.registry != 3 || result.RegistryVersion != 3 || segment < 0 || segment >= len(result.File.Segments) {
		return unknown
	}
	switch {
	case evidence.data != nil:
		if !bytes.Equal(evidence.data, data) {
			return unknown
		}
	case evidence.digest == nil || unitDigest(data) != *evidence.digest:
		return unknown
	}
	for _, index := range evidence.indexes {
		b := index.binding
		if index.segment != segment || b.target != target.Position || !sameMember(b.member, target.Member) {
			continue
		}
		if b.name != target.Name || b.length != target.Length {
			return unknown
		}
		signer := firstSigner(result.File.Segments[segment], index.ordinary)
		decision, reported := index.probe(literal, probeLimit, evidence.literalLimit, signer)
		plan := StringIndexSelection{Decision: decision, Target: target}
		if reported {
			identifier := index.identifier
			plan.Index = &identifier
		}
		if decision == StringExclude {
			plan.Signer = signer
		}
		return plan
	}
	return unknown
}

func sameMember(a, b *uint64) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}

// firstSigner is the key identifier of the first authenticated signature, in frame and
// signature order, that covers the index from the first ordinary frame.
func firstSigner(segment SegmentResult, ordinary int) *Digest {
	for _, frame := range segment.Frames {
		for _, signature := range frame.Signatures {
			if signature.Authenticated && signature.CoverageFirst == 0 && signature.CoverageEnd > uint64(ordinary) {
				key := signature.KeyID
				return &key
			}
		}
	}
	return nil
}
