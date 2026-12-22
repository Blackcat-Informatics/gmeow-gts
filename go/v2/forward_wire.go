// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"github.com/zeebo/blake3"
	"math"
)

// wireCapture delimits physical items while computing frame fields and keeping
// only the prefix which the resync search is permitted to revisit. The data
// given to next may be overwritten after it returns.
type wireCapture struct {
	lengths                       []uint64
	meta                          *metadataCapture
	input                         forwardInput
	capacity, prefixLimit, reader uint64
	prefix                        []byte
	frame                         *frameCapture
}

func newWireCapture(capacity ReadCapacity) wireCapture {
	return wireCapture{
		input:       forwardInput{limit: capacity.ItemsPerRead, depth: capacity.depthLimit()},
		capacity:    capacity.StoredBytesPerFrame,
		reader:      capacity.RegistryVersion,
		prefixLimit: min(capacity.StoredBytesPerFrame, math.MaxUint64-resyncMax) + resyncMax,
	}
}

type wireObservation struct {
	headBefore *Digest
	meta       *metadataCapture
	healed     bool
	past       *blake3.Hasher
	start, end uint64
	prefix     []byte
	fields     *frameFields
}

func (o wireObservation) keptWhole() bool { return uint64(len(o.prefix)) == o.end-o.start }

// next returns a physical boundary or the reason framing halted. It consumes
// at most one field fragment. The caller can act at this input point before any
// subsequent item in the same supplied chunk is examined.
func (w *wireCapture) next(data []byte, segment uint64, primary, alternative *Digest) (int, *wireObservation, Reason) {
	piece := w.input.next(data)
	n := len(piece.bytes)
	if piece.part == otherPart && len(piece.bytes) != 0 && w.frame == nil {
		if w.meta == nil {
			w.meta = &metadataCapture{lengths: w.lengths, reader: w.reader}
		}
		w.meta.feed(piece.bytes)
	}
	w.prefix = keepPrefix(w.prefix, piece.bytes, w.prefixLimit)
	if piece.reason != "" {
		return n, nil, piece.reason
	}
	if piece.part >= frameTypePart {
		if w.frame == nil {
			w.frame = newFrameCapture(w.capacity, segment, w.reader, primary, alternative)
		}
		w.frame.feed(piece)
	}
	if !piece.itemDone {
		return n, nil, ""
	}
	o := &wireObservation{start: piece.start, end: piece.end, prefix: w.prefix}
	if w.frame != nil {
		o.fields = &w.frame.fields

	}
	o.meta = w.meta
	if o.meta != nil {
		o.meta.lengths = nil
	}
	w.prefix, w.frame, w.meta = nil, nil, nil
	return n, o, ""
}
