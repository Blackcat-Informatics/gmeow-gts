// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"slices"
)

// This file is the writing half of python/src/gts/v2/compaction.py `_write`: the items
// of the canonical file of a fold (P7 section 4.3, steps 2 to 12) and their stored
// bytes (steps 13 to 15).

// plannedFrame is an ordinary frame of the canonical file before its storage: its
// frame type, content record and decoded payload, and the identifier that the chain
// of step 10 gives it.
type plannedFrame struct {
	kind    uint64
	content []byte
	payload []byte
	id      Digest
}

// compactPlan is the canonical file of a fold up to the storage choice: the header, and
// the ordinary frames in order, the commit and the index last. Its items are a function
// of the fold and of the profile alone (the head claim, P7 section 4.1).
type compactPlan struct {
	header []byte
	opener Digest
	frames []plannedFrame
}

// plan forms the items of steps 2 to 12 of P7 section 4.3 over the fold of the source,
// the bytes of its present blobs and the profile of the header.
func (s *compactionSource) plan(verified map[blobRef][]byte, profile uint64) (*compactPlan, error) {
	fold := s.fold
	graph := newPositionedGraph(fold, s.positions)
	blobFrames, err := canonicalBlobFrames(fold.blobs, verified)
	if err != nil {
		return nil, err
	}
	writer, err := NewSegmentWriter(SegmentOptions{Profile: profile, Canonical: true})
	if err != nil {
		return nil, err
	}
	plan := &compactPlan{header: writer.Bytes(), opener: writer.Head()}
	var leaves prefixRange
	leaves.push(plan.opener)
	head := plan.opener
	claims := newCanonicalClaims()
	emit := func(encoded encodedFrame) {
		identity := plannedIdentity(encoded.kind, encoded.content, encoded.payload)
		id := frameID(head, identity)
		plan.frames = append(plan.frames, plannedFrame{kind: encoded.kind, content: encoded.content, payload: encoded.payload, id: id})
		leaves.push(id)
		head = id
		claims.add(encoded)
	}
	for _, group := range [][]encodedFrame{
		canonicalValueFrames(graph.valueOctets),
		blobFrames,
		graph.frames(),
		canonicalRecordFrames(fold.records, graph.termIDs),
	} {
		for _, encoded := range group {
			emit(encoded)
		}
	}
	root := leaves.root()
	commit := encodedFrame{kind: commitType, content: encArray(encUint(leaves.count-1), encBytes(root[:])), payload: []byte{}}
	emit(commit)
	root = leaves.root()
	index := encodedFrame{
		kind:    indexType,
		content: encArray(encUint(leaves.count-1), encBytes(head[:])),
		payload: claims.payload(uint64(len(fold.graph.lines.lines)), recordCount(fold), uint64(len(s.positions)), root, s.digest),
	}
	// The index claims nothing about itself: it is emitted without being counted.
	identity := plannedIdentity(index.kind, index.content, index.payload)
	plan.frames = append(plan.frames, plannedFrame{kind: index.kind, content: index.content, payload: index.payload, id: frameID(head, identity)})
	return plan, nil
}

// plannedIdentity is the identity preimage of a frame: its frame type, critical and
// transparent flags, content record, decoded length and payload digest (P1, "Every
// preimage, typed").
func plannedIdentity(kind uint64, content, payload []byte) []byte {
	return slices.Concat(plannedFields(kind, content, payload)...)
}

// plannedFields are the six identity fields of a frame, each as its encoding.
func plannedFields(kind uint64, content, payload []byte) [][]byte {
	payloadID := hash("gts2 payload", payload)
	return [][]byte{
		appendHead(nil, 0, kind),
		{boolByte(kind < commitType)},
		{boolByte(kind == parityType)},
		content,
		appendHead(nil, 0, uint64(len(payload))),
		appendByteString(nil, payloadID[:]),
	}
}

// file stores the plan (step 13), places the parity frames (step 14) and writes the
// offsets item and the locator (step 15), and returns the bytes of the canonical file.
// A build that does not hold the reference encoder of P7 section 4.4 stores every frame
// plain: its file makes the head claim only, and the storage level of a reader that
// holds the encoder reports it differs.
func (p *compactPlan) file(encode storageEncoder) ([]byte, error) {
	items := [][]byte{p.header}
	anchors := []Digest{{}}
	closing := -1
	for _, frame := range p.frames {
		if frame.kind == indexType {
			closing = len(items)
		}
		fields := append(plannedFields(frame.kind, frame.content, frame.payload), nil, nil, appendByteString(nil, frame.id[:]))
		encoded, err := canonicalStoredFrame(fields, frame.payload, noSignatures, encode)
		if err != nil {
			return nil, err
		}
		items = append(items, encoded)
		anchors = append(anchors, frame.id)
	}
	placed, index := placeParity(items, anchors, p.opener, closing)
	return assembleFile(placed, index), nil
}
