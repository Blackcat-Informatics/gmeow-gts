// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "slices"

// This file ports python/src/gts/v2/canonical_records.py: the canonical bindings and
// suppress frames (P3 sections 11.3 and 11.4; P7 section 4.3, step 7).

// recordEncoder writes the records of a fold under the identifiers of its dictionary.
type recordEncoder struct {
	ground []groundTerm
	ids    map[int]uint64
}

// slot is the wire slot of a pool term: the pair of 1 and its identifier.
func (e recordEncoder) slot(ref int) []byte {
	return encArray(encUint(1), encUint(e.ids[ref]))
}

// leaf is the wire slot of a leaf: a named term, or the pair that names a blank node,
// or the triple of leaves that names a triple of the fold.
func (e recordEncoder) leaf(leaf leafRef) []byte {
	if !leaf.ground {
		return e.slot(leaf.index)
	}
	term := e.ground[leaf.index]
	if term.blank {
		return encArray(encUint(2), encArray(encBytes(term.frame[:]), encBytes([]byte(term.label))))
	}
	return encArray(encUint(3), encArray(e.leaf(term.subject), e.slot(term.predicate), e.leaf(term.object)))
}

// referentRecord is the record of a referent.
func referentRecord(r referent) []byte {
	switch r.kind {
	case referentBlob:
		return encArray(encUint(1), encArray(encUint(r.algorithm), encBytes(r.digest[:])))
	case referentFrame:
		return encArray(encUint(2), encBytes(r.digest[:]))
	}
	return encArray(encUint(3), encBytes(r.digest[:]))
}

// binding is the entry of a binding.
func (e recordEncoder) binding(term leafRef, r referent) []byte {
	return encArray(e.leaf(term), referentRecord(r))
}

// suppression is the entry of a suppression record.
func (e recordEncoder) suppression(s resolvedSuppression) []byte {
	kind := encUint(uint64(s.kind))
	switch s.kind {
	case suppressBlob:
		return encArray(kind, encArray(encUint(s.referent.algorithm), encBytes(s.referent.digest[:])))
	case suppressBinding:
		return encArray(kind, e.binding(s.terms[0], s.referent))
	case suppressQuad, suppressReifierBinding, suppressAnnotation:
		var fields [][]byte
		for _, term := range s.terms[:s.termCount] {
			fields = append(fields, e.leaf(term))
		}
		graph := encArray(encUint(1))
		if s.hasGraph {
			graph = encArray(encUint(2), e.leaf(s.graph))
		}
		return encArray(kind, encArray(append(fields, graph)...))
	}
	return encArray(kind, e.leaf(s.terms[0]))
}

// canonicalRecordFrames is the sorted bindings frames followed by the suppress frames.
func canonicalRecordFrames(records *recordFold, ids map[int]uint64) []encodedFrame {
	encoder := recordEncoder{ground: records.ground, ids: ids}
	var out []encodedFrame
	for _, kind := range []uint64{bindingsFrameType, suppressFrameType} {
		entries := make(map[string]struct{})
		if kind == bindingsFrameType {
			for _, binding := range records.bindings {
				entries[string(encoder.binding(binding.term, binding.referent))] = struct{}{}
			}
		} else {
			for _, entry := range records.suppression {
				entries[string(encoder.suppression(entry))] = struct{}{}
			}
		}
		sorted := make([]string, 0, len(entries))
		for entry := range entries {
			sorted = append(sorted, entry)
		}
		slices.Sort(sorted)
		for start := 0; start < len(sorted); start += canonicalRowsPerFrame {
			batch := sorted[start:min(start+canonicalRowsPerFrame, len(sorted))]
			payload := appendHead(nil, 4, uint64(len(batch)))
			for _, entry := range batch {
				payload = append(payload, entry...)
			}
			out = append(out, encodedFrame{kind: kind, content: encArray(encUint(uint64(len(batch)))), payload: payload})
		}
	}
	return out
}
