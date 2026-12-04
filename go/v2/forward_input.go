// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

type wirePart uint8

const (
	otherPart wirePart = iota
	framePrefix
	frameTypePart
	criticalPart
	transparentPart
	contentPart
	lengthPart
	digestPart
	storagePart
	payloadPart
	identifierPart
	signaturesPart
)

// forwardInput delimits each wire item and the fields of an ordinary frame.
// A fragment is borrowed for one call. Its logical part and byte range stay the
// same for all chunk sizes. The physical caller owns recovery and terminal state.
type forwardInput struct {
	framer           itemFramer
	part             wirePart
	at, start, count uint64
	limit            uint64
	depth            int
}

type forwardPiece struct {
	part                wirePart
	start, end          uint64 // offsets of this item and the end of this fragment
	bytes               []byte
	fieldDone, itemDone bool
	reason              Reason
}

// next consumes a non-empty piece through a field boundary, an item boundary, a
// framing failure, or the end of the supplied chunk. A terminal refusal consumes
// its deciding byte.
func (r *forwardInput) next(chunk []byte) forwardPiece {
	piece := forwardPiece{part: r.part, start: r.start, end: r.at}
	if len(chunk) == 0 {
		return piece
	}
	if r.count == r.limit {
		r.at++
		piece.end, piece.bytes, piece.reason = r.at, chunk[:1], ItemLimit
		return piece
	}
	depth := r.depth
	switch {
	case r.at == r.start && chunk[0] == 0x8b:
		r.part, piece.part = framePrefix, framePrefix
		chunk = chunk[:1]
	case r.part == framePrefix:
		chunk = chunk[:1]
	case r.part >= frameTypePart && depth > 0:
		// Each field is one child of the eleven-element outer frame.
		depth--
	}
	n, reason := r.framer.advance(chunk, depth)
	r.at += uint64(n)
	piece.end, piece.bytes = r.at, chunk[:n]
	if reason == NestingDepth || reason == UndelimitableInput {
		piece.reason = reason
		return piece
	}
	if r.part == framePrefix && r.at == r.start+2 {
		if chunk[0] == 2 {
			r.part = frameTypePart
			r.framer = itemFramer{}
		} else {
			r.part = otherPart
		}
		return piece
	}
	if reason == TornTail {
		return piece
	}
	piece.fieldDone = r.part >= frameTypePart
	piece.itemDone = r.part == otherPart || r.part == signaturesPart
	r.framer = itemFramer{}
	if piece.itemDone {
		r.part, r.start = otherPart, r.at
		r.count++
	} else {
		r.part++
	}
	return piece
}
